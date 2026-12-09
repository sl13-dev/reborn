//! Downloading files back from Usenet using an NZB, in streaming fashion.
//!
//! Used to verify a publication end-to-end (SHA-256 of the reconstructed
//! bytes vs. the original) and as a minimal reference downloader. Segments
//! are fetched (optionally in parallel with NNTP pipelining), decoded,
//! CRC-checked by the yEnc decoder, verified for offset continuity, hashed and
//! optionally written to `out` in strict segment order with bounded RAM
//! (`connections * pipeline` decoded parts at most).

use futures::stream::{self, StreamExt};
use reborn_core::ResumableSha256;
use reborn_nntp::{NntpConfig, NntpConnection, NntpError};
use reborn_nzb::{NzbFile, Segment};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Default number of pipelined `BODY` commands per download connection.
pub const DEFAULT_DOWNLOAD_PIPELINE: usize = 2;
/// Default number of pipelined `STAT` commands per availability connection.
pub const DEFAULT_STAT_PIPELINE: usize = 16;

/// Concurrency and pipelining parameters for [`download_file_with_options`]
/// and [`check_availability_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadOptions {
    pub connections: usize,
    pub pipeline: usize,
}

impl DownloadOptions {
    /// Single connection, one command at a time.
    pub const fn sequential() -> Self {
        Self {
            connections: 1,
            pipeline: 1,
        }
    }

    /// Parallel download using `connections` NNTP sockets and the default
    /// `BODY` pipeline depth.
    pub fn with_connections(connections: usize) -> Self {
        Self {
            connections: connections.clamp(1, 100),
            pipeline: DEFAULT_DOWNLOAD_PIPELINE,
        }
    }

    /// Parallel `STAT` availability check using `connections` NNTP sockets.
    pub fn for_availability(connections: usize) -> Self {
        Self {
            connections: connections.clamp(1, 100),
            pipeline: DEFAULT_STAT_PIPELINE,
        }
    }

    fn normalized(self) -> Self {
        Self {
            connections: self.connections.clamp(1, 100),
            pipeline: self.pipeline.clamp(1, 64),
        }
    }
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self::sequential()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("usenet: {0}")]
    Nntp(#[from] NntpError),
    #[error("segment {segment} is missing on the server")]
    Missing { segment: u32 },
    #[error("segment {segment} is corrupt: {reason}")]
    Corrupt { segment: u32, reason: String },
    #[error("write failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    /// Name from the yEnc header (the published name).
    pub name: String,
    pub size: u64,
    pub sha256: String,
    /// Article bytes fetched (for traffic accounting).
    pub bytes_fetched: u64,
}

/// Downloads and verifies every segment of `file` sequentially on one
/// connection. For multi-connection pipelined downloads, see
/// [`download_file_with_options`].
pub async fn download_file(
    nntp: &NntpConfig,
    file: &NzbFile,
    out: Option<&mut (dyn AsyncWrite + Unpin + Send)>,
) -> Result<DownloadedFile, VerifyError> {
    download_file_with_options(nntp, file, out, DownloadOptions::sequential()).await
}

/// Downloads and verifies every segment of `file` using up to
/// `options.connections` parallel NNTP connections, each pipelining up to
/// `options.pipeline` `BODY` commands, while writing and hashing in strict
/// segment order.
pub async fn download_file_with_options(
    nntp: &NntpConfig,
    file: &NzbFile,
    mut out: Option<&mut (dyn AsyncWrite + Unpin + Send)>,
    options: DownloadOptions,
) -> Result<DownloadedFile, VerifyError> {
    let options = options.normalized();
    let mut segs: Vec<Segment> = file.segments.clone();
    segs.sort_by_key(|s| s.number);

    // Prefer the quoted name in the NZB subject over yEnc `name=`, which may
    // be randomized per article in strong obfuscation mode.
    let mut name = file
        .subject
        .split_once('"')
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(n, _)| n.trim())
        .filter(|n| !n.is_empty())
        .unwrap_or("")
        .to_string();

    if segs.is_empty() {
        let sha = ResumableSha256::new();
        if let Some(w) = out.as_mut() {
            w.flush().await?;
        }
        return Ok(DownloadedFile {
            name,
            size: 0,
            sha256: sha.finalize_hex(),
            bytes_fetched: 0,
        });
    }

    let pool = Arc::new(ConnPool::new(nntp.clone()));
    let batches: Vec<Vec<Segment>> = segs
        .chunks(options.pipeline)
        .map(<[Segment]>::to_vec)
        .collect();
    let concurrency = options.connections.min(batches.len()).max(1);

    let mut fetched_batches = stream::iter(batches)
        .map(|batch| {
            let pool = Arc::clone(&pool);
            async move { fetch_and_decode_batch(&pool, batch).await }
        })
        .buffered(concurrency);

    let mut sha = ResumableSha256::new();
    let mut expected_offset = 0u64;
    let mut declared_size = None;
    let mut fetched = 0u64;

    let result: Result<(), VerifyError> = async {
        while let Some(batch_res) = fetched_batches.next().await {
            let parts = batch_res?;
            for (seg_num, raw_len, part) in parts {
                fetched += raw_len;
                if part.offset != expected_offset {
                    return Err(VerifyError::Corrupt {
                        segment: seg_num,
                        reason: format!("offset {} but expected {expected_offset}", part.offset),
                    });
                }
                if *declared_size.get_or_insert(part.file_size) != part.file_size {
                    return Err(VerifyError::Corrupt {
                        segment: seg_num,
                        reason: "inconsistent file size".into(),
                    });
                }
                if name.is_empty() {
                    name = part.name.clone();
                }
                sha.update(&part.data);
                if let Some(w) = out.as_mut() {
                    w.write_all(&part.data).await?;
                }
                expected_offset += part.data.len() as u64;
            }
        }
        if let Some(w) = out.as_mut() {
            w.flush().await?;
        }
        if declared_size.unwrap_or(0) != expected_offset {
            return Err(VerifyError::Corrupt {
                segment: 0,
                reason: "file is incomplete".into(),
            });
        }
        Ok(())
    }
    .await;

    // Drop the buffered stream first so any in-flight tasks release pooled
    // sockets, then cleanly QUIT every idle connection.
    drop(fetched_batches);
    pool.quit_all().await;
    result?;

    Ok(DownloadedFile {
        name,
        size: expected_offset,
        sha256: sha.finalize_hex(),
        bytes_fetched: fetched,
    })
}

/// Cheap availability check (`STAT` every segment). This proves articles
/// exist, **not** that their content is correct: never use it as an
/// identity/integrity verification.
pub async fn check_availability(
    nntp: &NntpConfig,
    file: &NzbFile,
) -> Result<(u64, u64), NntpError> {
    check_availability_with_options(nntp, file, DownloadOptions::for_availability(1)).await
}

/// Like [`check_availability`], using up to `options.connections` parallel
/// NNTP connections and pipelined `STAT` batches of size `options.pipeline`.
pub async fn check_availability_with_options(
    nntp: &NntpConfig,
    file: &NzbFile,
    options: DownloadOptions,
) -> Result<(u64, u64), NntpError> {
    let options = options.normalized();
    let total = file.segments.len() as u64;
    if file.segments.is_empty() {
        return Ok((0, 0));
    }
    let pool = Arc::new(ConnPool::new(nntp.clone()));
    let batches: Vec<Vec<String>> = file
        .segments
        .chunks(options.pipeline)
        .map(|chunk| chunk.iter().map(|s| s.message_id.clone()).collect())
        .collect();
    let concurrency = options.connections.min(batches.len()).max(1);

    let mut stat_batches = stream::iter(batches)
        .map(|ids| {
            let pool = Arc::clone(&pool);
            async move { stat_batch(&pool, ids).await }
        })
        .buffer_unordered(concurrency);

    let mut present = 0u64;
    let mut err = None;
    while let Some(res) = stat_batches.next().await {
        match res {
            Ok(n) => present += n,
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    drop(stat_batches);
    pool.quit_all().await;
    if let Some(e) = err {
        return Err(e);
    }
    Ok((present, total))
}

struct ConnPool {
    config: NntpConfig,
    idle: Mutex<Vec<NntpConnection>>,
}

impl ConnPool {
    fn new(config: NntpConfig) -> Self {
        Self {
            config,
            idle: Mutex::new(Vec::new()),
        }
    }

    async fn take(&self) -> Result<NntpConnection, NntpError> {
        if let Some(conn) = self.idle.lock().unwrap().pop() {
            return Ok(conn);
        }
        NntpConnection::connect(&self.config).await
    }

    fn put(&self, conn: NntpConnection) {
        self.idle.lock().unwrap().push(conn);
    }

    async fn quit_all(&self) {
        let conns = std::mem::take(&mut *self.idle.lock().unwrap());
        for conn in conns {
            conn.quit().await;
        }
    }
}

async fn fetch_and_decode_batch(
    pool: &ConnPool,
    batch: Vec<Segment>,
) -> Result<Vec<(u32, u64, reborn_yenc::DecodedPart)>, VerifyError> {
    let mut conn = pool.take().await?;
    let raw_bodies: Vec<(u32, Vec<u8>)> = if batch.len() > 1 {
        let ids: Vec<&str> = batch.iter().map(|s| s.message_id.as_str()).collect();
        match conn.body_pipelined(&ids).await {
            Ok(results) if results.len() == batch.len() => {
                let mut out = Vec::with_capacity(batch.len());
                let mut failed_idx = None;
                for (i, (seg, res)) in batch.iter().zip(results).enumerate() {
                    match res {
                        Ok(body) => out.push((seg.number, body)),
                        Err(NntpError::NotFound) => {
                            pool.put(conn);
                            return Err(VerifyError::Missing {
                                segment: seg.number,
                            });
                        }
                        Err(_) => {
                            failed_idx = Some(i);
                            break;
                        }
                    }
                }
                if let Some(start) = failed_idx {
                    // Recover the remaining segments sequentially with retries.
                    for seg in &batch[start..] {
                        let body = fetch_one_with_retries(&mut conn, &pool.config, seg).await?;
                        out.push((seg.number, body));
                    }
                }
                out
            }
            Ok(_) | Err(_) => {
                // Connection dropped or server does not support pipelining cleanly:
                // reconnect and fetch the batch sequentially with retries.
                conn.quit().await;
                conn = NntpConnection::connect(&pool.config).await?;
                let mut out = Vec::with_capacity(batch.len());
                for seg in &batch {
                    let body = fetch_one_with_retries(&mut conn, &pool.config, seg).await?;
                    out.push((seg.number, body));
                }
                out
            }
        }
    } else {
        let seg = &batch[0];
        let body = fetch_one_with_retries(&mut conn, &pool.config, seg).await?;
        vec![(seg.number, body)]
    };
    pool.put(conn);

    let mut decoded = Vec::with_capacity(raw_bodies.len());
    for (seg_num, body) in raw_bodies {
        let raw_len = body.len() as u64;
        let part = reborn_yenc::decode_part(&body).map_err(|e| VerifyError::Corrupt {
            segment: seg_num,
            reason: e.to_string(),
        })?;
        decoded.push((seg_num, raw_len, part));
    }
    Ok(decoded)
}

async fn fetch_one_with_retries(
    conn: &mut NntpConnection,
    config: &NntpConfig,
    seg: &Segment,
) -> Result<Vec<u8>, VerifyError> {
    match conn.body_with_retries(config, &seg.message_id).await {
        Ok(b) => Ok(b),
        Err(NntpError::NotFound) => Err(VerifyError::Missing {
            segment: seg.number,
        }),
        Err(e) => Err(e.into()),
    }
}

async fn stat_batch(pool: &ConnPool, ids: Vec<String>) -> Result<u64, NntpError> {
    let mut conn = pool.take().await?;
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let present = if refs.len() > 1 {
        match conn.stat_pipelined(&refs).await {
            Ok(flags) if flags.len() == refs.len() => {
                flags.into_iter().filter(|&ok| ok).count() as u64
            }
            Ok(_) | Err(_) => {
                conn.quit().await;
                conn = NntpConnection::connect(&pool.config).await?;
                let mut n = 0u64;
                for id in &refs {
                    if conn.stat(id).await? {
                        n += 1;
                    }
                }
                n
            }
        }
    } else {
        u64::from(conn.stat(refs[0]).await?)
    };
    pool.put(conn);
    Ok(present)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reborn_core::Secret;
    use reborn_nntp::Article;
    use reborn_testkit::nntp_server::{MockNntp, MockNntpConfig};
    use std::sync::atomic::Ordering;

    async fn seed_nzb_file(
        cfg: &NntpConfig,
        data: &[u8],
        part_size: usize,
        name: &str,
    ) -> (NzbFile, String) {
        let mut conn = NntpConnection::connect(cfg).await.unwrap();
        let total = data.len().div_ceil(part_size);
        let mut segments = Vec::with_capacity(total);
        for (idx, chunk) in data.chunks(part_size).enumerate() {
            let part = (idx + 1) as u32;
            let offset = (idx * part_size) as u64;
            let mut body = Vec::new();
            reborn_yenc::encode_part(
                chunk,
                &reborn_yenc::PartHeader {
                    name,
                    part,
                    total: total as u32,
                    file_size: data.len() as u64,
                    offset,
                    file_crc32: None,
                    line_len: reborn_yenc::DEFAULT_LINE_LEN,
                },
                &mut body,
            )
            .unwrap();
            let message_id = format!("verify-{name}-{part}@mock.example");
            let article = Article::new(
                "poster@mock.example",
                &["alt.binaries.test".into()],
                &format!("\"{name}\" ({part}/{total})"),
                &message_id,
                body,
            )
            .unwrap();
            conn.post(&article).await.unwrap();
            segments.push(Segment {
                bytes: chunk.len() as u64,
                number: part,
                message_id,
            });
        }
        conn.quit().await;

        let mut sha = ResumableSha256::new();
        sha.update(data);
        (
            NzbFile {
                poster: "poster@mock.example".into(),
                date: 1_700_000_000,
                subject: format!("[1/1] - \"{name}\" yEnc (1/{total})"),
                groups: vec!["alt.binaries.test".into()],
                segments,
            },
            sha.finalize_hex(),
        )
    }

    #[tokio::test]
    async fn parallel_download_rebuilds_exact_bytes_and_respects_connection_cap() {
        let server = MockNntp::start(MockNntpConfig::default()).await;
        let cfg = NntpConfig::new("127.0.0.1", server.addr.port(), false)
            .with_credentials("user", Secret::new("pass"));

        let payload: Vec<u8> = (0..180_000u32)
            .map(|i| (i.wrapping_mul(37) % 251) as u8)
            .collect();
        let (mut nzb_file, expected_sha) = seed_nzb_file(&cfg, &payload, 10_000, "movie.mkv").await;
        // Shuffle segment order to ensure parallel downloader restores exact order.
        nzb_file.segments.reverse();

        server
            .state
            .max_concurrent_connections
            .store(0, Ordering::SeqCst);

        let mut rebuilt = Vec::new();
        let downloaded = download_file_with_options(
            &cfg,
            &nzb_file,
            Some(&mut rebuilt),
            DownloadOptions {
                connections: 4,
                pipeline: 3,
            },
        )
        .await
        .unwrap();

        assert_eq!(downloaded.name, "movie.mkv");
        assert_eq!(downloaded.size, payload.len() as u64);
        assert_eq!(downloaded.sha256, expected_sha);
        assert_eq!(rebuilt, payload);
        assert!(
            server
                .state
                .max_concurrent_connections
                .load(Ordering::SeqCst)
                <= 4
        );
    }

    #[tokio::test]
    async fn parallel_download_reports_missing_and_corrupt_segments() {
        let server = MockNntp::start(MockNntpConfig::default()).await;
        let cfg = NntpConfig::new("127.0.0.1", server.addr.port(), false)
            .with_credentials("user", Secret::new("pass"));

        let payload: Vec<u8> = (0..64_000u32).map(|i| (i % 239) as u8).collect();
        let (nzb_file, _) = seed_nzb_file(&cfg, &payload, 8_000, "clip.mkv").await;

        // A missing article returns VerifyError::Missing for that exact segment.
        let mut broken = nzb_file.clone();
        broken.segments[3].message_id = "does-not-exist@mock.example".into();
        let err = download_file_with_options(
            &cfg,
            &broken,
            None,
            DownloadOptions {
                connections: 2,
                pipeline: 2,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, VerifyError::Missing { segment: 4 }));

        // Corrupt a stored article's payload byte to trigger yEnc CRC failure.
        let target_id = &nzb_file.segments[5].message_id;
        {
            let mut articles = server.state.articles.lock().unwrap();
            let body = articles.get_mut(target_id).unwrap().body.as_mut().unwrap();
            if let Some(pos) = body.windows(7).position(|w| w == b"=ypart ") {
                let data_start = body[pos..].iter().position(|&b| b == b'\n').unwrap() + pos + 1;
                body[data_start] ^= 0x01;
            }
        }
        let err = download_file_with_options(
            &cfg,
            &nzb_file,
            None,
            DownloadOptions {
                connections: 3,
                pipeline: 2,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, VerifyError::Corrupt { segment: 6, .. }));
    }

    #[tokio::test]
    async fn parallel_check_availability_counts_present_and_missing_segments() {
        let server = MockNntp::start(MockNntpConfig::default()).await;
        let cfg = NntpConfig::new("127.0.0.1", server.addr.port(), false)
            .with_credentials("user", Secret::new("pass"));

        let payload = vec![0xABu8; 50_000];
        let (mut nzb_file, _) = seed_nzb_file(&cfg, &payload, 5_000, "check.bin").await;
        assert_eq!(
            check_availability_with_options(&cfg, &nzb_file, DownloadOptions::for_availability(3))
                .await
                .unwrap(),
            (10, 10)
        );

        nzb_file.segments[2].message_id = "missing-a@mock.example".into();
        nzb_file.segments[7].message_id = "missing-b@mock.example".into();
        assert_eq!(
            check_availability_with_options(
                &cfg,
                &nzb_file,
                DownloadOptions {
                    connections: 3,
                    pipeline: 3,
                },
            )
            .await
            .unwrap(),
            (8, 10)
        );
    }
}
