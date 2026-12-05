//! Tests against a local mock Newznab indexer (no real indexer needed).

use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use reborn_core::Secret;
use reborn_indexers::evaluate::{CandidateFacts, SourceFacts};
use reborn_indexers::*;
use reborn_providers::net_guard::NetPolicy;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

const KEY: &str = "mock-indexer-key";

#[derive(Default)]
struct St {
    hits: AtomicU32,
    base: std::sync::Mutex<String>,
}

const NZB: &str = r#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file poster="p" date="1" subject="&quot;holiday.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1030000" number="1">x@y</segment></segments></file></nzb>"#;
const NZB_WITH_DOCTYPE: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<!DOCTYPE nzb PUBLIC \"-//newzBin//DTD NZB 1.1//EN\" \"http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd\">\n",
    "<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\"><file poster=\"p\" date=\"1\" subject=\"&quot;holiday.mkv&quot; yEnc (1/1)\"><groups><group>alt.binaries.test</group></groups><segments><segment bytes=\"1030000\" number=\"1\">x@y</segment></segments></file></nzb>",
);
const NZB_HOSTILE_DTD: &str = r#"<?xml version="1.0"?><!DOCTYPE nzb [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file poster="&xxe;" date="1" subject="s"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1" number="1">x@y</segment></segments></file></nzb>"#;

async fn api(State(st): State<Arc<St>>, Query(q): Query<HashMap<String, String>>) -> Response {
    st.hits.fetch_add(1, Ordering::SeqCst);
    if q.get("apikey").map(String::as_str) != Some(KEY) {
        return r#"<?xml version="1.0"?><error code="100" description="Incorrect user credentials"/>"#.into_response();
    }
    let base = st.base.lock().unwrap().clone();
    match q.get("t").map(String::as_str) {
        Some("caps") => r#"<?xml version="1.0"?><caps><server title="mock"/><searching><search available="yes"/></searching></caps>"#.into_response(),
        Some("search") => {
            let term = q.get("q").cloned().unwrap_or_default();
            if term == "xxe" {
                return r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss><channel><item><title>&x;</title></item></channel></rss>"#.into_response();
            }
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/"><channel>
<item><title>Holiday &amp; Friends</title><guid>abc123</guid><link>{base}/api?t=get&amp;id=abc123&amp;apikey={KEY}</link>
<pubDate>Sat, 28 Nov 2026 10:00:00 +0000</pubDate>
<enclosure url="{base}/api?t=get&amp;id=abc123&amp;apikey={KEY}" length="1030000" type="application/x-nzb"/>
<newznab:attr name="category" value="2000"/><newznab:attr name="size" value="1030000"/></item>
<item><title>Other</title><guid>zzz</guid><newznab:attr name="size" value="5"/></item>
</channel></rss>"#
            )
            .into_response()
        }
        Some("get") => match q.get("id").map(String::as_str) {
            Some("doctype") => NZB_WITH_DOCTYPE.into_response(),
            Some("xxe") => NZB_HOSTILE_DTD.into_response(),
            _ => NZB.into_response(),
        },
        _ => (StatusCode::BAD_REQUEST, "bad").into_response(),
    }
}

async fn start() -> (String, Arc<St>) {
    let st = Arc::new(St::default());
    let app = Router::new()
        .route("/api", get(api))
        .with_state(Arc::clone(&st));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    *st.base.lock().unwrap() = base.clone();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    (base, st)
}

fn cfg(base: &str, key: &str, rpm: u32) -> IndexerConfig {
    IndexerConfig {
        name: "mock".into(),
        api_url: format!("{base}/api"),
        api_key: Secret::new(key),
        priority: 0,
        max_requests_per_minute: rpm,
        timeout_secs: 5,
        enabled: true,
    }
}

#[tokio::test]
async fn search_fetch_and_evaluate() {
    let (base, _) = start().await;
    let c = NewznabClient::new(cfg(&base, KEY, 10), NetPolicy::LOCAL_TESTING).unwrap();
    c.caps().await.unwrap();
    let r = c.search("holiday").await.unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].title, "Holiday & Friends");
    assert_eq!(r[0].size, Some(1_030_000));
    assert_eq!(r[0].category.as_deref(), Some("2000"));
    let nzb = c.fetch_nzb(&r[0]).await.unwrap();
    assert_eq!(nzb.files.len(), 1);
    // name + size => probable at most; never auto-reused
    let src = SourceFacts {
        name: "holiday.mkv".into(),
        size: Some(1_000_000),
        sha256: None,
    };
    let cand = CandidateFacts {
        name: "holiday.mkv".into(),
        size: Some(nzb.total_bytes()),
        size_is_exact: false,
        ..Default::default()
    };
    let m = evaluate_candidate(&src, &cand);
    assert_eq!(m, MatchLevel::Probable);
    assert!(!m.auto_reusable());
    // candidate debug output must not leak the key embedded in the NZB URL? It does contain it:
    // ensure our redaction handles it for logs.
    assert!(!reborn_core::redact(r[0].nzb_url.as_ref().unwrap()).contains(KEY));
}

#[tokio::test]
async fn bad_key_and_rate_limits() {
    let (base, st) = start().await;
    let bad = NewznabClient::new(cfg(&base, "wrong", 10), NetPolicy::LOCAL_TESTING).unwrap();
    assert!(matches!(bad.caps().await, Err(IndexerError::Auth(_))));
    let c = NewznabClient::new(cfg(&base, KEY, 2), NetPolicy::LOCAL_TESTING).unwrap();
    c.search("a").await.unwrap();
    c.search("b").await.unwrap();
    let before = st.hits.load(Ordering::SeqCst);
    assert!(matches!(
        c.search("c").await,
        Err(IndexerError::RateLimited(_))
    ));
    assert_eq!(
        st.hits.load(Ordering::SeqCst),
        before,
        "limit enforced locally, no request sent"
    );
}

#[tokio::test]
async fn hostile_xml_rejected_and_errors_isolated() {
    let (base, _) = start().await;
    let c = NewznabClient::new(cfg(&base, KEY, 10), NetPolicy::LOCAL_TESTING).unwrap();
    assert!(matches!(
        c.search("xxe").await,
        Err(IndexerError::Invalid(..))
    ));
    // one failing indexer does not break the aggregated search
    let good = NewznabClient::new(cfg(&base, KEY, 10), NetPolicy::LOCAL_TESTING).unwrap();
    let mut broken_cfg = cfg(&base, "wrong", 10);
    broken_cfg.name = "broken".into();
    let broken = NewznabClient::new(broken_cfg, NetPolicy::LOCAL_TESTING).unwrap();
    let (cands, errs) = search_all(&[good, broken], "holiday").await;
    assert_eq!(cands.len(), 2);
    assert_eq!(errs.len(), 1);
}

#[tokio::test]
async fn strict_policy_and_secret_handling() {
    let (base, _) = start().await;
    assert!(matches!(
        NewznabClient::new(cfg(&base, KEY, 10), NetPolicy::STRICT),
        Err(IndexerError::Blocked(..))
    ));
    let j = serde_json::to_string(&cfg(&base, KEY, 10)).unwrap();
    assert!(!j.contains(KEY), "API key is never serialized");
}

#[tokio::test]
async fn fetch_nzb_accepts_standard_doctype_and_rejects_entity_dtd() {
    let (base, _) = start().await;
    let c = NewznabClient::new(cfg(&base, KEY, 10), NetPolicy::LOCAL_TESTING).unwrap();
    let standard = Candidate {
        indexer: "mock".into(),
        title: "Standard".into(),
        guid: "doctype".into(),
        size: Some(1_030_000),
        category: Some("2000".into()),
        pub_date: None,
        nzb_url: Some(format!("{base}/api?t=get&id=doctype&apikey={KEY}")),
    };
    let nzb = c.fetch_nzb(&standard).await.unwrap();
    assert_eq!(nzb.files.len(), 1);

    let hostile = Candidate {
        guid: "xxe".into(),
        nzb_url: Some(format!("{base}/api?t=get&id=xxe&apikey={KEY}")),
        ..standard
    };
    assert!(matches!(
        c.fetch_nzb(&hostile).await,
        Err(IndexerError::Invalid(..))
    ));
}
