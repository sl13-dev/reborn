//! Open Newznab API (`GET /api`) over HTTP: search by TMDB id, season and
//! episode, download, unverified entries hidden, and the per-IP limit.

use reborn_coordinator::media::{Kind, MediaMeta};
use reborn_coordinator::tmdb::{Fetched, TitleInfo, Wanted};
use reborn_coordinator::{api, serve, store};

struct Srv {
    base: String,
    _dir: tempfile::TempDir,
    _task: tokio::task::JoinHandle<()>,
}

fn nzb(tag: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file poster="p" date="1" subject="&quot;{tag}.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1000" number="1">{tag}@x</segment></segments></file></nzb>"#
    )
}

/// Publishes one NZB with its media; `confirm` makes it visible.
fn publish(
    s: &store::Store,
    dir: &std::path::Path,
    tag: &str,
    meta: MediaMeta,
    now: i64,
    confirm: bool,
) -> String {
    let confidence = if confirm { "probable" } else { "unverified" };
    let id = s
        .import_nzb(&nzb(tag), "manual_import", None, confidence, dir, now)
        .unwrap();
    let row = s
        .catalog_in(None, None, None, 1000)
        .unwrap()
        .into_iter()
        .find(|r| r.nzb_id == id)
        .unwrap();
    s.set_catalog_meta(row.id, meta).unwrap();
    id
}

fn series(tmdb_id: i64, season: i64, episode: i64, quality: &str) -> MediaMeta {
    MediaMeta {
        kind: Kind::Series,
        tmdb_id,
        season: Some(season),
        episode: Some(episode),
        quality: quality.into(),
        audio: "esp,eng".into(),
    }
}

async fn start() -> (Srv, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let nzb_dir = dir.path().join("nzb");
    let st = store::Store::open(&dir.path().join("c.db"), store::QueueSettings::default()).unwrap();
    let ids = vec![
        publish(&st, &nzb_dir, "a", series(137, 2, 8, "HD"), 1_000, true),
        publish(&st, &nzb_dir, "b", series(137, 2, 9, "1080p"), 2_000, true),
        publish(&st, &nzb_dir, "c", series(137, 3, 1, "SD"), 3_000, true),
        publish(
            &st,
            &nzb_dir,
            "d",
            MediaMeta {
                kind: Kind::Movie,
                tmdb_id: 603,
                season: None,
                episode: None,
                quality: "4k".into(),
                audio: "esp".into(),
            },
            4_000,
            true,
        ),
        // not reviewed: never listed
        publish(&st, &nzb_dir, "e", series(137, 2, 8, "HD"), 5_000, false),
    ];
    st.tmdb_save(
        Wanted::Title {
            kind: Kind::Series,
            id: 137,
        },
        Fetched::Title(TitleInfo {
            title: "W.I.T.C.H.".into(),
            year: Some(2004),
            overview: None,
            poster_path: None,
            runtime_mins: None,
        }),
        10,
    )
    .unwrap();
    let salt = [7u8; 16];
    let state = api::state(
        st,
        api::AppConfig {
            nzb_dir,
            admin_password_hash: api::hash_password(&salt, "pw"),
            admin_salt: salt,
            secure_cookies: false,
            trust_proxy: false,
            offline_after_secs: 300,
            recommended: Default::default(),
            telegram: Default::default(),
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = serve(l, state).await;
    });
    (
        Srv {
            base,
            _dir: dir,
            _task: task,
        },
        ids,
    )
}

async fn get(base: &str, query: &str) -> (u16, String) {
    reborn_core::tls::install_default_provider();
    let r = reqwest::get(format!("{base}/api?{query}")).await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

fn count_items(x: &str) -> usize {
    x.matches("<item>").count()
}

#[tokio::test]
async fn open_newznab_api() {
    let (s, ids) = start().await;

    let (code, caps) = get(&s.base, "t=caps").await;
    assert_eq!(code, 200);
    assert!(caps.contains("<tv-search available=\"yes\" supportedParams=\"q,tmdbid,season,ep\"/>"));

    // one episode, by TMDB id + season + episode; apikey is ignored
    let (_, x) = get(
        &s.base,
        "t=tvsearch&tmdbid=137&season=2&ep=8&apikey=anything",
    )
    .await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(
        x.contains("<title>W.I.T.C.H. (2004) S02E08 HD [esp,eng]</title>"),
        "{x}"
    );
    assert!(x.contains(&format!("{}/api?t=get&amp;id={}", s.base, ids[0])));
    assert!(x.contains("total=\"1\""));

    // whole season, newest first; the whole show
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=137&season=S02").await;
    assert_eq!(count_items(&x), 2);
    assert!(x.find(&ids[1]).unwrap() < x.find(&ids[0]).unwrap());
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=137").await;
    assert_eq!(count_items(&x), 3);

    // category filter (HD = 5040 holds HD and 1080p)
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=137&cat=5040").await;
    assert_eq!(count_items(&x), 2);

    // films, by id; by title (series only have one)
    let (_, x) = get(&s.base, "t=movie&tmdbid=603").await;
    assert_eq!(count_items(&x), 1);
    assert!(x.contains("<newznab:attr name=\"category\" value=\"2045\"/>"));
    let (_, x) = get(&s.base, "t=search&q=w.i.t.c").await;
    assert_eq!(count_items(&x), 3);

    // ids we do not index return nothing rather than everything
    let (_, x) = get(&s.base, "t=movie&imdbid=tt0133093").await;
    assert_eq!(count_items(&x), 0);

    // latest, paginated; the unverified NZB is never listed
    let (_, x) = get(&s.base, "t=search&limit=2&offset=1").await;
    assert_eq!(count_items(&x), 2);
    assert!(x.contains("offset=\"1\" total=\"4\""));
    let (_, x) = get(&s.base, "t=search").await;
    assert!(!x.contains(&ids[4]));

    // download
    reborn_core::tls::install_default_provider();
    let r = reqwest::get(format!("{}/api?t=get&id={}", s.base, ids[0]))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/x-nzb");
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    assert!(r.text().await.unwrap().contains("a.mkv"));

    // errors in Newznab form
    let (_, x) = get(&s.base, "t=get&id=zzzzzz").await;
    assert!(x.contains("code=\"300\""));
    let (_, x) = get(&s.base, "t=nope").await;
    assert!(x.contains("code=\"202\""));

    // per-IP limit
    let mut limited = false;
    for _ in 0..api::PUBLIC_API_PER_MINUTE {
        if get(&s.base, "t=caps").await.0 == 429 {
            limited = true;
            break;
        }
    }
    assert!(limited, "the open API must be rate limited");
}

async fn serve_store(st: store::Store, dir: tempfile::TempDir, nzb_dir: std::path::PathBuf) -> Srv {
    let salt = [7u8; 16];
    let state = api::state(
        st,
        api::AppConfig {
            nzb_dir,
            admin_password_hash: api::hash_password(&salt, "pw"),
            admin_salt: salt,
            secure_cookies: false,
            trust_proxy: false,
            offline_after_secs: 300,
            recommended: Default::default(),
            telegram: Default::default(),
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = serve(l, state).await;
    });
    Srv {
        base,
        _dir: dir,
        _task: task,
    }
}

#[tokio::test]
async fn newznab_cat_filter_searches_past_1000_entries() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("c.db");
    let nzb_dir = dir.path().join("nzb");
    let st = store::Store::open(&db_path, store::QueueSettings::default()).unwrap();

    // Two older movies buried beneath 1,050 newer TV episodes.
    let old_hd = publish(
        &st,
        &nzb_dir,
        "oldhd",
        MediaMeta {
            kind: Kind::Movie,
            tmdb_id: 603,
            season: None,
            episode: None,
            quality: "1080p".into(),
            audio: "esp".into(),
        },
        100,
        true,
    );
    let old_uhd = publish(
        &st,
        &nzb_dir,
        "olduhd",
        MediaMeta {
            kind: Kind::Movie,
            tmdb_id: 604,
            season: None,
            episode: None,
            quality: "4k".into(),
            audio: "esp".into(),
        },
        101,
        true,
    );

    // Seed 1,050 newer confirmed TV episodes in one transaction.
    {
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 0..1_050_i64 {
            let id = format!("tvnzb{i:06}");
            let pub_at = 2_000 + i;
            tx.execute(
                "INSERT INTO nzbs (id, provenance, state, size, xml_sha256, created_at)
                 VALUES (?1, 'manual_import', 'complete', 500, '00', ?2)",
                rusqlite::params![id, pub_at],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO catalog_files (nzb_id, original_name, publish_name, size, provenance,
                    confidence, published_at, kind, tmdb_id, season, episode, quality, audio)
                 VALUES (?1, ?2, ?2, 1000, 'manual_import', 'confirmed', ?3, 'series', 137, 1, ?4, '1080p', 'esp')",
                rusqlite::params![id, format!("ep{i}.mkv"), pub_at, i + 1],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let s = serve_store(st, dir, nzb_dir).await;

    // Older movies beyond the newest 1,000 items remain visible when filtering by cat=.
    let (_, x) = get(&s.base, "t=search&cat=2000").await;
    assert_eq!(count_items(&x), 2, "{x}");
    assert!(x.contains("total=\"2\""), "{x}");
    assert!(x.contains(&old_hd), "{x}");
    assert!(x.contains(&old_uhd), "{x}");

    let (_, x) = get(&s.base, "t=search&cat=2045").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("total=\"1\""), "{x}");
    assert!(x.contains(&old_uhd), "{x}");

    let (_, x) = get(&s.base, "t=search&cat=2040").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("total=\"1\""), "{x}");
    assert!(x.contains(&old_hd), "{x}");

    // Pagination and total work past 1,000 for TV sub-categories too.
    let (_, x) = get(&s.base, "t=search&cat=5040&limit=10&offset=1045").await;
    assert_eq!(count_items(&x), 5, "{x}");
    assert!(x.contains("offset=\"1045\" total=\"1050\""), "{x}");

    // Unsupported categories match nothing.
    let (_, x) = get(&s.base, "t=search&cat=7000").await;
    assert_eq!(count_items(&x), 0, "{x}");
    assert!(x.contains("total=\"0\""), "{x}");
}

#[tokio::test]
async fn newznab_multi_media_and_multi_file_grouping() {
    let dir = tempfile::tempdir().unwrap();
    let nzb_dir = dir.path().join("nzb");
    let st = store::Store::open(&dir.path().join("c.db"), store::QueueSettings::default()).unwrap();

    // External NZB with 2 distinct files (1,000 + 2,000 = 3,000 bytes) linked
    // to 3 episodes in external_nzb_media (6 catalog_files rows for 1 nzb_id).
    let guid = "11111111-2222-3333-4444-555555555555";
    st.enqueue_external_nzbs(
        &[store::ExternalNzbInput {
            guid: guid.into(),
            title: "Season 1 pack".into(),
            source: Some("test".into()),
            media: vec![
                series(137, 1, 1, "1080p"),
                series(137, 1, 2, "1080p"),
                series(137, 1, 3, "1080p"),
            ],
        }],
        1_000,
    )
    .unwrap();
    let pack_xml = r#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
      <file poster="p" date="1" subject="&quot;ep1.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1000" number="1">p1@x</segment></segments></file>
      <file poster="p" date="1" subject="&quot;ep2.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="2000" number="1">p2@x</segment></segments></file>
    </nzb>"#;
    let pack_id = st
        .persist_external_nzb(guid, pack_xml, &nzb_dir, 1_000)
        .unwrap();
    let sha = "a".repeat(64);
    for row in st
        .catalog_in(None, None, None, 100)
        .unwrap()
        .into_iter()
        .filter(|r| r.nzb_id == pack_id)
    {
        st.review_catalog(row.id, true, Some(&sha), 1_001).unwrap();
    }

    // Multi-season external NZB (S01E01 + S02E01) must omit both season and episode when queried broadly.
    let multi_season_guid = "22222222-3333-4444-5555-666666666666";
    st.enqueue_external_nzbs(
        &[store::ExternalNzbInput {
            guid: multi_season_guid.into(),
            title: "Complete collection".into(),
            source: Some("test".into()),
            media: vec![series(999, 1, 1, "1080p"), series(999, 2, 1, "1080p")],
        }],
        1_100,
    )
    .unwrap();
    let ms_id = st
        .persist_external_nzb(multi_season_guid, &nzb("ms"), &nzb_dir, 1_100)
        .unwrap();
    for row in st
        .catalog_in(None, None, None, 100)
        .unwrap()
        .into_iter()
        .filter(|r| r.nzb_id == ms_id)
    {
        st.review_catalog(row.id, true, Some(&sha), 1_101).unwrap();
    }

    // Normal 2-file movie NZB where both distinct files have equal size (1,500 + 1,500 = 3,000).
    let two_file_xml = r#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
      <file poster="p" date="1" subject="&quot;part1.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1500" number="1">m1@x</segment></segments></file>
      <file poster="p" date="1" subject="&quot;part2.mkv&quot; yEnc (1/1)"><groups><group>alt.binaries.test</group></groups><segments><segment bytes="1500" number="1">m2@x</segment></segments></file>
    </nzb>"#;
    let movie_id = st
        .import_nzb(
            two_file_xml,
            "manual_import",
            None,
            "probable",
            &nzb_dir,
            1_200,
        )
        .unwrap();
    for row in st
        .catalog_in(None, None, None, 100)
        .unwrap()
        .into_iter()
        .filter(|r| r.nzb_id == movie_id)
    {
        st.set_catalog_meta(
            row.id,
            MediaMeta {
                kind: Kind::Movie,
                tmdb_id: 603,
                season: None,
                episode: None,
                quality: "1080p".into(),
                audio: "esp".into(),
            },
        )
        .unwrap();
    }

    st.tmdb_save(
        Wanted::Title {
            kind: Kind::Series,
            id: 137,
        },
        Fetched::Title(TitleInfo {
            title: "W.I.T.C.H.".into(),
            year: Some(2004),
            overview: None,
            poster_path: None,
            runtime_mins: None,
        }),
        10,
    )
    .unwrap();
    st.tmdb_save(
        Wanted::Episode {
            id: 137,
            season: 1,
            episode: 1,
        },
        Fetched::Episode(Some("Pilot".into())),
        10,
    )
    .unwrap();
    st.tmdb_save(
        Wanted::Episode {
            id: 137,
            season: 1,
            episode: 2,
        },
        Fetched::Episode(Some("Second".into())),
        10,
    )
    .unwrap();

    let s = serve_store(st, dir, nzb_dir).await;

    // Whole-season lookup on multi-episode external NZB: deduplicated size (3000, not 9000),
    // keeps S01, omits arbitrary episode & tvtitle.
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=137&season=1").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("<size>3000</size>"), "{x}");
    assert!(
        x.contains("<title>W.I.T.C.H. (2004) S01 1080p [esp,eng]</title>"),
        "{x}"
    );
    assert!(
        x.contains("<newznab:attr name=\"season\" value=\"S01\"/>"),
        "{x}"
    );
    assert!(!x.contains("name=\"episode\""), "{x}");
    assert!(!x.contains("name=\"tvtitle\""), "{x}");

    // Single-episode lookup narrows to S01E02: keeps exact episode, tvtitle, and deduplicated size.
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=137&season=1&ep=2").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("<size>3000</size>"), "{x}");
    assert!(
        x.contains("<title>W.I.T.C.H. (2004) S01E02 1080p [esp,eng]</title>"),
        "{x}"
    );
    assert!(
        x.contains("<newznab:attr name=\"episode\" value=\"E02\"/>"),
        "{x}"
    );
    assert!(
        x.contains("<newznab:attr name=\"tvtitle\" value=\"Second\"/>"),
        "{x}"
    );

    // Multi-season NZB omits both season and episode on broad lookup, size not multiplied.
    let (_, x) = get(&s.base, "t=tvsearch&tmdbid=999").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("<size>1000</size>"), "{x}");
    assert!(!x.contains("name=\"season\""), "{x}");
    assert!(!x.contains("name=\"episode\""), "{x}");

    // Multi-file movie with two distinct files of identical size sums both (3000, not 1500).
    let (_, x) = get(&s.base, "t=movie&tmdbid=603").await;
    assert_eq!(count_items(&x), 1, "{x}");
    assert!(x.contains("<size>3000</size>"), "{x}");
}
