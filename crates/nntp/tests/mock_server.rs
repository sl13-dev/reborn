use reborn_core::Secret;
use reborn_nntp::{Article, NntpConfig, NntpConnection, NntpError, check_connection};
use reborn_testkit::nntp_server::{Fault, MockNntp, MockNntpConfig};

fn cfg(m: &MockNntp) -> NntpConfig {
    NntpConfig::new("127.0.0.1", m.addr.port(), false).with_credentials("user", Secret::new("pass"))
}

fn article(id: &str) -> Article {
    let data = b"hello world".repeat(100);
    let mut body = Vec::new();
    reborn_yenc::encode_part(
        &data,
        &reborn_yenc::PartHeader {
            name: "f.bin",
            part: 1,
            total: 1,
            file_size: data.len() as u64,
            offset: 0,
            file_crc32: None,
            line_len: 128,
        },
        &mut body,
    )
    .unwrap();
    Article::new(
        "poster <p@reborn.invalid>",
        &["alt.binaries.test".into()],
        "s yEnc (1/1)",
        id,
        body,
    )
    .unwrap()
}

#[tokio::test]
async fn post_stat_body_roundtrip() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    assert!(c.info.authenticated);
    assert_eq!(c.info.post_capability(), Some(true));
    c.post(&article("one@reborn.invalid")).await.unwrap();
    assert!(c.stat("one@reborn.invalid").await.unwrap());
    assert!(!c.stat("missing@reborn.invalid").await.unwrap());
    let body = c.body("one@reborn.invalid").await.unwrap();
    let d = reborn_yenc::decode_part(&body).unwrap();
    assert_eq!(d.data, b"hello world".repeat(100));
    assert!(matches!(
        c.body("missing@reborn.invalid").await,
        Err(NntpError::NotFound)
    ));
    // duplicate Message-ID is rejected, as on real servers
    assert!(matches!(
        c.post(&article("one@reborn.invalid")).await,
        Err(NntpError::PostRejected { code: 441, .. })
    ));
    c.quit().await;
}

#[tokio::test]
async fn bad_credentials() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    let bad = NntpConfig::new("127.0.0.1", m.addr.port(), false)
        .with_credentials("user", Secret::new("wrong"));
    let e = NntpConnection::connect(&bad).await.err().unwrap();
    assert!(matches!(e, NntpError::AuthFailed { code: 481, .. }));
    assert!(e.is_account_problem());
    assert!(!e.is_transient());
}

#[tokio::test]
async fn posting_not_permitted_detected_without_posting() {
    let m = MockNntp::start(MockNntpConfig {
        posting_allowed: false,
        greeting: 201,
        ..Default::default()
    })
    .await;
    let check = check_connection(&cfg(&m)).await.unwrap();
    assert!(check.authenticated);
    assert_eq!(check.posting_allowed, Some(false));
    assert_eq!(
        m.state
            .posts_received
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    assert!(matches!(
        c.post(&article("x@y")).await,
        Err(NntpError::PostingNotPermitted)
    ));
}

#[tokio::test]
async fn ambiguous_post_is_reported_and_reconcilable() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    m.push_faults([Some(Fault::AcceptThenDrop)]);
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    let e = c.post(&article("amb@reborn.invalid")).await.unwrap_err();
    assert!(matches!(e, NntpError::AmbiguousPost));
    assert!(e.is_transient());
    // reconnect and reconcile: the article exists, so no re-post is needed
    let mut c2 = NntpConnection::connect(&cfg(&m)).await.unwrap();
    assert!(c2.stat("amb@reborn.invalid").await.unwrap());

    m.push_faults([Some(Fault::DropBeforeStore)]);
    let e = c2.post(&article("lost@reborn.invalid")).await.unwrap_err();
    assert!(matches!(e, NntpError::AmbiguousPost));
    let mut c3 = NntpConnection::connect(&cfg(&m)).await.unwrap();
    assert!(
        !c3.stat("lost@reborn.invalid").await.unwrap(),
        "not stored: must be re-posted"
    );
}

#[tokio::test]
async fn server_rejections_are_classified() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    m.push_faults([
        Some(Fault::Reject(441, "too many posts, slow down".into())),
        Some(Fault::Reject(441, "binary content not allowed".into())),
    ]);
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    let e1 = c.post(&article("r1@x")).await.unwrap_err();
    assert!(
        e1.is_transient(),
        "rate limit should be retried with backoff"
    );
    let e2 = c.post(&article("r2@x")).await.unwrap_err();
    assert!(!e2.is_transient(), "content rejection is permanent");
}

#[tokio::test]
async fn refuses_plaintext_to_remote_hosts() {
    let c = NntpConfig::new("news.example.com", 119, false);
    assert!(matches!(
        NntpConnection::connect(&c).await,
        Err(NntpError::InsecurePlaintext)
    ));
}

#[tokio::test]
async fn tls_validates_certificates() {
    let m = MockNntp::start(MockNntpConfig {
        tls: true,
        ..Default::default()
    })
    .await;
    // trusted via the private CA: works
    let mut good = NntpConfig::new("localhost", m.addr.port(), true)
        .with_credentials("user", Secret::new("pass"));
    good.ca_pem = m.ca_pem.clone();
    let mut c = NntpConnection::connect(&good).await.unwrap();
    c.post(&article("tls@reborn.invalid")).await.unwrap();
    // not trusted (system store does not know the self-signed cert): must fail
    let untrusted = NntpConfig::new("localhost", m.addr.port(), true)
        .with_credentials("user", Secret::new("pass"));
    assert!(matches!(
        NntpConnection::connect(&untrusted).await,
        Err(NntpError::Tls(_))
    ));
    // hostname mismatch must fail even with the right CA
    let mut wrong_name = NntpConfig::new("127.0.0.1", m.addr.port(), true);
    wrong_name.ca_pem = m.ca_pem.clone();
    assert!(matches!(
        NntpConnection::connect(&wrong_name).await,
        Err(NntpError::Tls(_))
    ));
}

#[tokio::test]
async fn stat_all_reports_each_article_in_order_across_connections() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    let mut ids = Vec::new();
    for i in 0..1_200 {
        let id = format!("a{i}@reborn.invalid");
        if i % 7 != 3 {
            c.post(&article(&id)).await.unwrap();
        }
        ids.push(id);
    }
    let flags = c
        .stat_pipelined(&ids[..5].iter().map(String::as_str).collect::<Vec<_>>())
        .await
        .unwrap();
    assert_eq!(flags, vec![true, true, true, false, true]);
    c.quit().await;
    let flags = reborn_nntp::availability::stat_all(&cfg(&m), &ids, 4)
        .await
        .unwrap();
    assert_eq!(flags.len(), 1_200);
    for (i, f) in flags.iter().enumerate() {
        assert_eq!(*f, i % 7 != 3, "article {i}");
    }
    assert!(
        reborn_nntp::availability::stat_all(&cfg(&m), &[], 4)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn accepted_but_lost_articles_are_missing_on_stat() {
    let m = MockNntp::start(MockNntpConfig::default()).await;
    m.state
        .faults
        .lock()
        .unwrap()
        .push_back(Some(Fault::AcceptButLose));
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    c.post(&article("lost@reborn.invalid")).await.unwrap();
    assert!(!c.stat("lost@reborn.invalid").await.unwrap());
    c.quit().await;
}

#[tokio::test]
async fn connect_allows_unsupported_capabilities_500() {
    let m = MockNntp::start(MockNntpConfig {
        advertise_capabilities: false,
        ..Default::default()
    })
    .await;
    let mut c = NntpConnection::connect(&cfg(&m)).await.unwrap();
    assert!(c.info.capabilities.is_empty());
    assert_eq!(c.info.post_capability(), None);
    c.post(&article("nocaps@reborn.invalid")).await.unwrap();
    assert!(c.stat("nocaps@reborn.invalid").await.unwrap());
    c.quit().await;
}

#[tokio::test]
async fn connect_propagates_network_and_timeout_errors_during_capabilities() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    enum CapFault {
        Drop,
        Stall,
        ServiceUnavailable,
    }

    async fn spawn_stub(fault: CapFault) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write.write_all(b"200 ready\r\n").await.unwrap();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            assert!(line.eq_ignore_ascii_case("CAPABILITIES\r\n"), "{line:?}");
            match fault {
                CapFault::Drop => {}
                CapFault::Stall => {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
                CapFault::ServiceUnavailable => {
                    let _ = write.write_all(b"400 closing connection\r\n").await;
                }
            }
        });
        port
    }

    // Immediate EOF during CAPABILITIES must fail instead of returning a dead socket.
    let drop_port = spawn_stub(CapFault::Drop).await;
    let drop_cfg = NntpConfig::new("127.0.0.1", drop_port, false);
    assert!(matches!(
        NntpConnection::connect(&drop_cfg).await,
        Err(NntpError::Io(_))
    ));

    // Timeout during CAPABILITIES must fail instead of leaving a desynchronized socket.
    let stall_port = spawn_stub(CapFault::Stall).await;
    let mut stall_cfg = NntpConfig::new("127.0.0.1", stall_port, false);
    stall_cfg.io_timeout_secs = 1;
    assert!(matches!(
        NntpConnection::connect(&stall_cfg).await,
        Err(NntpError::Timeout)
    ));

    // 400 during CAPABILITIES must surface as ServiceUnavailable.
    let busy_port = spawn_stub(CapFault::ServiceUnavailable).await;
    let busy_cfg = NntpConfig::new("127.0.0.1", busy_port, false);
    assert!(matches!(
        NntpConnection::connect(&busy_cfg).await,
        Err(NntpError::ServiceUnavailable { code: 400, .. })
    ));
}
