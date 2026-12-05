//! Local checkpoint store (SQLite, WAL).
//!
//! Persists only metadata: file records, planned/confirmed segments with
//! their Message-IDs, and the hash state at the last contiguous confirmed
//! segment boundary. File content is never written to disk.
//!
//! Invariants:
//! * A segment's Message-ID is written (status `planned`) **before** it is
//!   posted, so after any crash we know which IDs may exist on the server.
//! * `confirmed_contiguous = k` means segments `0..k` are confirmed and
//!   `sha_state` / `crc_state` describe exactly the bytes of those segments.
//! * Segments are never deleted; if the source changed, rows are moved to
//!   `orphan_segments` (they may still exist on Usenet).

use reborn_core::Sha256State;
use reborn_obfuscate::ObfuscationSeed;
use reborn_providers::Validators;
use rusqlite::{Connection, OptionalExtension, params};
use rusqlite_migration::{M, Migrations};
use std::path::Path;
use std::sync::{Arc, Mutex};

const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE files (
    file_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    file_index INTEGER NOT NULL,
    original_name TEXT NOT NULL,
    original_path TEXT NOT NULL DEFAULT '[]',
    publish_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    segment_size INTEGER NOT NULL,
    total_segments INTEGER NOT NULL,
    validators TEXT,
    confirmed_contiguous INTEGER NOT NULL DEFAULT 0,
    sha_state TEXT,
    crc_state INTEGER,
    sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN ('in_progress','complete','failed')),
    resets INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX files_job ON files(job_id);
CREATE TABLE segments (
    file_id TEXT NOT NULL REFERENCES files(file_id),
    idx INTEGER NOT NULL,
    message_id TEXT NOT NULL UNIQUE,
    offset INTEGER NOT NULL,
    len INTEGER NOT NULL,
    crc32 INTEGER NOT NULL,
    article_bytes INTEGER,
    status TEXT NOT NULL CHECK (status IN ('planned','confirmed')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (file_id, idx)
);
CREATE TABLE orphan_segments (
    file_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    message_id TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"#,
    // D32: random poster identity per job, reused on retries and resumes.
    r#"
CREATE TABLE job_identity (
    job_id TEXT PRIMARY KEY,
    poster TEXT NOT NULL,
    message_id_domain TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"#,
    // D36: private per-job seed for deterministic per-article obfuscation and
    // container metadata sanitization across retries and resumes.
    r#"
ALTER TABLE job_identity ADD COLUMN obfuscation_seed TEXT;
"#,
    // D37: persisted PAR 2.0 volume sets per (parent file, reset generation)
    // so retries and resumes rebuild or recover PAR2 volumes and warnings.
    r#"
CREATE TABLE par2_sets (
    parent_file_id TEXT NOT NULL REFERENCES files(file_id),
    parent_resets INTEGER NOT NULL,
    volume_file_ids TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'in_progress'
        CHECK (state IN ('in_progress','complete','skipped','capped_omitted')),
    capped INTEGER NOT NULL DEFAULT 0,
    redundancy_percent INTEGER NOT NULL DEFAULT 0,
    max_ram_bytes INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (parent_file_id, parent_resets)
);
"#,
    // Streaming container probe metadata captured before sanitization.
    r#"
ALTER TABLE files ADD COLUMN media_info TEXT;
"#,
    // Fast 3-window content fingerprint (head/mid/tail 64 KiB + size).
    r#"
ALTER TABLE files ADD COLUMN sample_hash TEXT;
"#,
];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("migration error: {0}")]
    Migration(#[from] rusqlite_migration::Error),
    #[error("corrupt record: {0}")]
    Corrupt(String),
    #[error("conflicting record: {0}")]
    Conflict(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub file_id: String,
    pub job_id: String,
    pub file_index: usize,
    pub original_name: String,
    pub original_path: Vec<String>,
    pub publish_name: String,
    pub size: u64,
    pub segment_size: u64,
    pub total_segments: u64,
    pub validators: Option<Validators>,
    pub confirmed_contiguous: u64,
    pub sha_state: Option<Sha256State>,
    pub crc_state: Option<u32>,
    pub sha256: Option<String>,
    pub sample_hash: Option<String>,
    pub status: FileStatus,
    pub resets: u32,
    pub media_info: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    InProgress,
    Complete,
    Failed,
}

impl FileStatus {
    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "in_progress" => FileStatus::InProgress,
            "complete" => FileStatus::Complete,
            "failed" => FileStatus::Failed,
            o => return Err(StoreError::Corrupt(format!("status {o}"))),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Par2SetState {
    InProgress,
    Complete,
    Skipped,
    CappedOmitted,
}

impl Par2SetState {
    fn as_str(self) -> &'static str {
        match self {
            Par2SetState::InProgress => "in_progress",
            Par2SetState::Complete => "complete",
            Par2SetState::Skipped => "skipped",
            Par2SetState::CappedOmitted => "capped_omitted",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "in_progress" => Par2SetState::InProgress,
            "complete" => Par2SetState::Complete,
            "skipped" => Par2SetState::Skipped,
            "capped_omitted" => Par2SetState::CappedOmitted,
            o => return Err(StoreError::Corrupt(format!("par2 state {o}"))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Par2SetRecord {
    pub volume_file_ids: Vec<String>,
    pub state: Par2SetState,
    pub capped: bool,
    pub redundancy_percent: u8,
    pub max_ram_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentRecord {
    pub idx: u64,
    pub message_id: String,
    pub offset: u64,
    pub len: u64,
    pub crc32: u32,
    pub article_bytes: Option<u64>,
    pub confirmed: bool,
}

/// `From:` header and Message-ID domain used for every article of one job.
///
/// Chosen at random for each job (never a fixed value shared by all
/// uploads, which would link them together) and persisted so that a retried
/// or resumed job keeps posting under the same identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosterIdentity {
    pub poster: String,
    pub message_id_domain: String,
    pub obfuscation_seed: ObfuscationSeed,
}

impl PosterIdentity {
    pub fn random() -> Self {
        let message_id_domain = reborn_core::ids::random_domain();
        Self {
            poster: reborn_core::ids::random_poster(&message_id_domain),
            message_id_domain,
            obfuscation_seed: ObfuscationSeed::random(),
        }
    }
}

/// Thread-safe handle. Methods are synchronous; async callers should use
/// [`CheckpointStore::run`] to execute them off the async runtime threads.
#[derive(Clone)]
pub struct CheckpointStore {
    conn: Arc<Mutex<Connection>>,
}

fn now() -> i64 {
    reborn_core::now_unix()
}

impl CheckpointStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, StoreError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let migrations = Migrations::new(MIGRATIONS.iter().map(|m| M::up(m)).collect());
        migrations.to_latest(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs a store operation on the blocking thread pool.
    pub async fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&CheckpointStore) -> Result<R, StoreError> + Send + 'static,
    ) -> Result<R, StoreError> {
        let s = self.clone();
        tokio::task::spawn_blocking(move || f(&s))
            .await
            .expect("checkpoint task panicked")
    }

    /// Inserts the record if absent and returns the stored one. An existing
    /// record keeps its publish name (identifiers persist across retries).
    pub fn get_or_create_file(&self, rec: &FileRecord) -> Result<FileRecord, StoreError> {
        let conn = self.conn.lock().unwrap();
        let t = now();
        conn.execute(
            "INSERT INTO files (file_id, job_id, file_index, original_name, original_path, publish_name, size,
                segment_size, total_segments, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'in_progress', ?10, ?10)
             ON CONFLICT(file_id) DO NOTHING",
            params![
                rec.file_id,
                rec.job_id,
                rec.file_index as i64,
                rec.original_name,
                serde_json::to_string(&rec.original_path).unwrap(),
                rec.publish_name,
                rec.size as i64,
                rec.segment_size as i64,
                rec.total_segments as i64,
                t
            ],
        )?;
        let stored = Self::load_file(&conn, &rec.file_id)?
            .ok_or_else(|| StoreError::Corrupt("file vanished".into()))?;
        if stored.size != rec.size || stored.segment_size != rec.segment_size {
            return Err(StoreError::Conflict(format!(
                "file {} already recorded with size {} / segment {}",
                rec.file_id, stored.size, stored.segment_size
            )));
        }
        Ok(stored)
    }

    /// Returns the job's stored poster identity, storing `candidate` first if
    /// the job has none yet (first file of a new job, or a job started
    /// before identities were recorded).
    pub fn job_identity(
        &self,
        job_id: &str,
        candidate: &PosterIdentity,
    ) -> Result<PosterIdentity, StoreError> {
        let conn = self.conn.lock().unwrap();
        let seed_hex = candidate.obfuscation_seed.to_hex();
        conn.execute(
            "INSERT INTO job_identity (job_id, poster, message_id_domain, obfuscation_seed, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(job_id) DO NOTHING",
            params![
                job_id,
                candidate.poster,
                candidate.message_id_domain,
                seed_hex,
                now()
            ],
        )?;
        // Backfill rows created before migration 3.
        conn.execute(
            "UPDATE job_identity SET obfuscation_seed = ?1
             WHERE job_id = ?2 AND obfuscation_seed IS NULL",
            params![seed_hex, job_id],
        )?;
        let (poster, message_id_domain, stored_seed): (String, String, Option<String>) =
            conn.query_row(
                "SELECT poster, message_id_domain, obfuscation_seed FROM job_identity WHERE job_id = ?1",
                [job_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let obfuscation_seed = stored_seed
            .as_deref()
            .ok_or_else(|| StoreError::Corrupt("missing obfuscation_seed".into()))
            .and_then(|h| {
                ObfuscationSeed::from_hex(h)
                    .map_err(|e| StoreError::Corrupt(format!("obfuscation_seed: {e}")))
            })?;
        Ok(PosterIdentity {
            poster,
            message_id_domain,
            obfuscation_seed,
        })
    }

    pub fn file(&self, file_id: &str) -> Result<Option<FileRecord>, StoreError> {
        Self::load_file(&self.conn.lock().unwrap(), file_id)
    }

    pub fn files_of_job(&self, job_id: &str) -> Result<Vec<FileRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut st =
            conn.prepare("SELECT file_id FROM files WHERE job_id = ?1 ORDER BY file_index")?;
        let ids: Vec<String> = st
            .query_map([job_id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        ids.iter()
            .filter_map(|id| Self::load_file(&conn, id).transpose())
            .collect()
    }

    fn load_file(conn: &Connection, file_id: &str) -> Result<Option<FileRecord>, StoreError> {
        let row = conn
            .query_row(
                "SELECT file_id, job_id, file_index, original_name, original_path, publish_name, size, segment_size,
                        total_segments, validators, confirmed_contiguous, sha_state, crc_state, sha256, status, resets, media_info, sample_hash
                 FROM files WHERE file_id = ?1",
                [file_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<i64>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, String>(14)?,
                        r.get::<_, i64>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                    ))
                },
            )
            .optional()?;
        let Some(r) = row else { return Ok(None) };
        let corrupt = |w: &str| StoreError::Corrupt(w.to_string());
        Ok(Some(FileRecord {
            file_id: r.0,
            job_id: r.1,
            file_index: r.2 as usize,
            original_name: r.3,
            original_path: serde_json::from_str(&r.4).map_err(|_| corrupt("original_path"))?,
            publish_name: r.5,
            size: r.6 as u64,
            segment_size: r.7 as u64,
            total_segments: r.8 as u64,
            validators: r
                .9
                .map(|v| serde_json::from_str(&v))
                .transpose()
                .map_err(|_| corrupt("validators"))?,
            confirmed_contiguous: r.10 as u64,
            sha_state: r
                .11
                .map(|v| serde_json::from_str(&v))
                .transpose()
                .map_err(|_| corrupt("sha_state"))?,
            crc_state: r.12.map(|c| c as u32),
            sha256: r.13,
            sample_hash: r.17,
            status: FileStatus::parse(&r.14)?,
            resets: r.15 as u32,
            media_info: r.16,
        }))
    }

    pub fn set_validators(&self, file_id: &str, v: &Validators) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "UPDATE files SET validators = ?2, updated_at = ?3 WHERE file_id = ?1",
            params![file_id, serde_json::to_string(v).unwrap(), now()],
        )?;
        Ok(())
    }

    pub fn segment(&self, file_id: &str, idx: u64) -> Result<Option<SegmentRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT idx, message_id, offset, len, crc32, article_bytes, status FROM segments
                 WHERE file_id = ?1 AND idx = ?2",
                params![file_id, idx as i64],
                seg_from_row,
            )
            .optional()?)
    }

    pub fn segments(&self, file_id: &str) -> Result<Vec<SegmentRecord>, StoreError> {
        self.segments_from(file_id, 0)
    }

    /// Loads segments for `file_id` starting at `start_idx` (inclusive),
    /// skipping any already-confirmed prefix that `read_loop` will not inspect.
    pub fn segments_from(
        &self,
        file_id: &str,
        start_idx: u64,
    ) -> Result<Vec<SegmentRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare_cached(
            "SELECT idx, message_id, offset, len, crc32, article_bytes, status FROM segments
             WHERE file_id = ?1 AND idx >= ?2 ORDER BY idx",
        )?;
        let rows = st
            .query_map(params![file_id, start_idx as i64], seg_from_row)?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Records the Message-ID a segment will be posted under. Idempotent:
    /// if the segment is already planned, the existing row is returned.
    pub fn plan_segment(
        &self,
        file_id: &str,
        seg: &SegmentRecord,
    ) -> Result<SegmentRecord, StoreError> {
        let conn = self.conn.lock().unwrap();
        let inserted = {
            let mut st = conn.prepare_cached(
                "INSERT INTO segments (file_id, idx, message_id, offset, len, crc32, status, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'planned', ?7) ON CONFLICT(file_id, idx) DO NOTHING",
            )?;
            st.execute(params![
                file_id,
                seg.idx as i64,
                seg.message_id,
                seg.offset as i64,
                seg.len as i64,
                seg.crc32 as i64,
                now()
            ])?
        };
        if inserted == 1 {
            return Ok(SegmentRecord {
                idx: seg.idx,
                message_id: seg.message_id.clone(),
                offset: seg.offset,
                len: seg.len,
                crc32: seg.crc32,
                article_bytes: None,
                confirmed: false,
            });
        }
        let mut st = conn.prepare_cached(
            "SELECT idx, message_id, offset, len, crc32, article_bytes, status FROM segments
             WHERE file_id = ?1 AND idx = ?2",
        )?;
        st.query_row(params![file_id, seg.idx as i64], seg_from_row)
            .map_err(Into::into)
    }

    pub fn confirm_segment(
        &self,
        file_id: &str,
        idx: u64,
        article_bytes: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare_cached(
            "UPDATE segments SET status = 'confirmed', article_bytes = ?3, updated_at = ?4
             WHERE file_id = ?1 AND idx = ?2",
        )?;
        let n = st.execute(params![file_id, idx as i64, article_bytes as i64, now()])?;
        if n != 1 {
            return Err(StoreError::Corrupt(format!(
                "confirming unknown segment {idx}"
            )));
        }
        Ok(())
    }

    /// Atomically confirms a batch of posted segments and optionally advances
    /// the contiguous checkpoint in a single SQLite transaction.
    pub fn confirm_and_advance_batch(
        &self,
        file_id: &str,
        confirmed: &[(u64, u64)],
        checkpoint: Option<(u64, &Sha256State, u32)>,
    ) -> Result<(), StoreError> {
        if confirmed.is_empty() && checkpoint.is_none() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let t = now();
        if !confirmed.is_empty() {
            let mut st = tx.prepare_cached(
                "UPDATE segments SET status = 'confirmed', article_bytes = ?3, updated_at = ?4
                 WHERE file_id = ?1 AND idx = ?2",
            )?;
            for &(idx, article_bytes) in confirmed {
                let n = st.execute(params![file_id, idx as i64, article_bytes as i64, t])?;
                if n != 1 {
                    return Err(StoreError::Corrupt(format!(
                        "confirming unknown segment {idx}"
                    )));
                }
            }
        }
        if let Some((contiguous, sha, crc)) = checkpoint {
            let mut st = tx.prepare_cached(
                "UPDATE files SET confirmed_contiguous = ?2, sha_state = ?3, crc_state = ?4, updated_at = ?5
                 WHERE file_id = ?1 AND confirmed_contiguous <= ?2",
            )?;
            st.execute(params![
                file_id,
                contiguous as i64,
                serde_json::to_string(sha).unwrap(),
                crc as i64,
                t,
            ])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Records that segments `0..contiguous` are confirmed and stores the
    /// hash states covering exactly those bytes.
    pub fn advance_checkpoint(
        &self,
        file_id: &str,
        contiguous: u64,
        sha: &Sha256State,
        crc: u32,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare_cached(
            "UPDATE files SET confirmed_contiguous = ?2, sha_state = ?3, crc_state = ?4, updated_at = ?5
             WHERE file_id = ?1 AND confirmed_contiguous <= ?2",
        )?;
        st.execute(params![
            file_id,
            contiguous as i64,
            serde_json::to_string(sha).unwrap(),
            crc as i64,
            now()
        ])?;
        Ok(())
    }

    /// Persists streaming container probe metadata early (as soon as headers
    /// are parsed) so a mid-file crash or Range resume never loses it.
    pub fn set_file_media_info(
        &self,
        file_id: &str,
        media_info_json: &str,
    ) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "UPDATE files SET media_info = ?2, updated_at = ?3 WHERE file_id = ?1",
            params![file_id, media_info_json, now()],
        )?;
        Ok(())
    }

    pub fn complete_file(&self, file_id: &str, sha256: &str) -> Result<(), StoreError> {
        self.complete_file_with_par2_and_media(file_id, sha256, None, None)
    }

    /// Atomically marks `file_id` complete and (optionally) records its planned
    /// or skipped PAR 2.0 set in the same SQLite transaction so a crash cannot
    /// leave a completed parent without its recovery plan.
    pub fn complete_file_with_par2(
        &self,
        file_id: &str,
        sha256: &str,
        par2: Option<(u32, &Par2SetRecord)>,
    ) -> Result<(), StoreError> {
        self.complete_file_with_par2_and_media(file_id, sha256, par2, None)
    }

    pub fn complete_file_with_par2_and_media(
        &self,
        file_id: &str,
        sha256: &str,
        par2: Option<(u32, &Par2SetRecord)>,
        media_info_json: Option<&str>,
    ) -> Result<(), StoreError> {
        self.complete_file_full(file_id, sha256, None, par2, media_info_json)
    }

    pub fn complete_file_full(
        &self,
        file_id: &str,
        sha256: &str,
        sample_hash: Option<&str>,
        par2: Option<(u32, &Par2SetRecord)>,
        media_info_json: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let (total, confirmed): (i64, i64) = tx.query_row(
            "SELECT total_segments, (SELECT COUNT(*) FROM segments WHERE file_id = ?1 AND status = 'confirmed')
             FROM files WHERE file_id = ?1",
            [file_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if total != confirmed {
            return Err(StoreError::Conflict(format!(
                "only {confirmed}/{total} segments confirmed"
            )));
        }
        let t = now();
        tx.execute(
            "UPDATE files SET status = 'complete', sha256 = ?2, sample_hash = COALESCE(?3, sample_hash),
                confirmed_contiguous = total_segments, media_info = COALESCE(?4, media_info), updated_at = ?5
             WHERE file_id = ?1",
            params![file_id, sha256, sample_hash, media_info_json, t],
        )?;
        if let Some((parent_resets, set)) = par2 {
            let json = serde_json::to_string(&set.volume_file_ids)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?;
            tx.execute(
                "INSERT INTO par2_sets
                    (parent_file_id, parent_resets, volume_file_ids, state, capped, redundancy_percent, max_ram_bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(parent_file_id, parent_resets) DO UPDATE SET
                    volume_file_ids = excluded.volume_file_ids,
                    state = excluded.state,
                    capped = excluded.capped,
                    redundancy_percent = excluded.redundancy_percent,
                    max_ram_bytes = excluded.max_ram_bytes",
                params![
                    file_id,
                    parent_resets as i64,
                    json,
                    set.state.as_str(),
                    i64::from(set.capped),
                    i64::from(set.redundancy_percent),
                    set.max_ram_bytes as i64,
                    t,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn fail_file(&self, file_id: &str) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "UPDATE files SET status = 'failed', updated_at = ?2 WHERE file_id = ?1",
            params![file_id, now()],
        )?;
        Ok(())
    }

    /// The source changed (or cannot be resumed safely): keep the old
    /// Message-IDs as orphans and start the file over with fresh IDs.
    /// Returns the number of orphaned segments.
    pub fn reset_file(&self, file_id: &str, reason: &str) -> Result<u64, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let t = now();
        let n = tx.execute(
            "INSERT INTO orphan_segments (file_id, idx, message_id, status, reason, created_at)
             SELECT file_id, idx, message_id, status, ?2, ?3 FROM segments WHERE file_id = ?1",
            params![file_id, reason, t],
        )?;
        tx.execute("DELETE FROM segments WHERE file_id = ?1", [file_id])?;
        // Orphan only the exact PAR2 volume file IDs recorded for this parent
        // (never SQL LIKE, which treats `_`/`%` as wildcards and folds ASCII case).
        let mut vol_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        {
            let mut st =
                tx.prepare("SELECT volume_file_ids FROM par2_sets WHERE parent_file_id = ?1")?;
            let rows = st.query_map([file_id], |r| r.get::<_, String>(0))?;
            for row in rows {
                let json = row?;
                let ids: Vec<String> = serde_json::from_str(&json)
                    .map_err(|e| StoreError::Corrupt(format!("par2_sets: {e}")))?;
                vol_ids.extend(ids);
            }
        }
        let mut n_par2 = 0usize;
        for vid in &vol_ids {
            n_par2 += tx.execute(
                "INSERT INTO orphan_segments (file_id, idx, message_id, status, reason, created_at)
                 SELECT file_id, idx, message_id, status, ?2, ?3 FROM segments WHERE file_id = ?1",
                params![vid, reason, t],
            )?;
            tx.execute("DELETE FROM segments WHERE file_id = ?1", [vid])?;
            tx.execute("DELETE FROM files WHERE file_id = ?1", [vid])?;
        }
        tx.execute("DELETE FROM par2_sets WHERE parent_file_id = ?1", [file_id])?;
        tx.execute(
            "UPDATE files SET confirmed_contiguous = 0, sha_state = NULL, crc_state = NULL, sha256 = NULL, sample_hash = NULL,
                validators = NULL, media_info = NULL, status = 'in_progress', resets = resets + 1, updated_at = ?2 WHERE file_id = ?1",
            params![file_id, t],
        )?;
        tx.commit()?;
        Ok((n + n_par2) as u64)
    }

    /// Persists the PAR 2.0 volume set state for `(parent_file_id, parent_resets)`.
    pub fn record_par2_set(
        &self,
        parent_file_id: &str,
        parent_resets: u32,
        set: &Par2SetRecord,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(&set.volume_file_ids)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        self.conn.lock().unwrap().execute(
            "INSERT INTO par2_sets
                (parent_file_id, parent_resets, volume_file_ids, state, capped, redundancy_percent, max_ram_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(parent_file_id, parent_resets) DO UPDATE SET
                volume_file_ids = excluded.volume_file_ids,
                state = excluded.state,
                capped = excluded.capped,
                redundancy_percent = excluded.redundancy_percent,
                max_ram_bytes = excluded.max_ram_bytes",
            params![
                parent_file_id,
                parent_resets as i64,
                json,
                set.state.as_str(),
                i64::from(set.capped),
                i64::from(set.redundancy_percent),
                set.max_ram_bytes as i64,
                now(),
            ],
        )?;
        Ok(())
    }

    /// Marks the PAR 2.0 volume set for `(parent_file_id, parent_resets)` as complete.
    pub fn complete_par2_set(
        &self,
        parent_file_id: &str,
        parent_resets: u32,
    ) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "UPDATE par2_sets SET state = 'complete' WHERE parent_file_id = ?1 AND parent_resets = ?2",
            params![parent_file_id, parent_resets as i64],
        )?;
        Ok(())
    }

    /// Returns the stored PAR 2.0 set record for `(parent_file_id, parent_resets)`,
    /// or `None` if no PAR 2.0 set was recorded for that generation.
    pub fn par2_set(
        &self,
        parent_file_id: &str,
        parent_resets: u32,
    ) -> Result<Option<Par2SetRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i64, i64, i64)> = conn
            .query_row(
                "SELECT volume_file_ids, state, capped, redundancy_percent, max_ram_bytes
                 FROM par2_sets
                 WHERE parent_file_id = ?1 AND parent_resets = ?2",
                params![parent_file_id, parent_resets as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((json, state, capped, pct, ram)) => {
                let volume_file_ids: Vec<String> = serde_json::from_str(&json)
                    .map_err(|e| StoreError::Corrupt(format!("par2_sets: {e}")))?;
                Ok(Some(Par2SetRecord {
                    volume_file_ids,
                    state: Par2SetState::parse(&state)?,
                    capped: capped != 0,
                    redundancy_percent: u8::try_from(pct)
                        .map_err(|_| StoreError::Corrupt(format!("par2 pct {pct}")))?,
                    max_ram_bytes: u64::try_from(ram)
                        .map_err(|_| StoreError::Corrupt(format!("par2 ram {ram}")))?,
                }))
            }
        }
    }

    /// Returns `true` when `file_ids` is non-empty and every entry exists in
    /// `files` with status `complete`.
    pub fn all_files_complete(&self, file_ids: &[String]) -> Result<bool, StoreError> {
        if file_ids.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().unwrap();
        for vid in file_ids {
            let status: Option<String> = conn
                .query_row("SELECT status FROM files WHERE file_id = ?1", [vid], |r| {
                    r.get(0)
                })
                .optional()?;
            if status.as_deref() != Some("complete") {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn orphan_message_ids(&self, file_id: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT message_id FROM orphan_segments WHERE file_id = ?1")?;
        Ok(st
            .query_map([file_id], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
    }
}

fn seg_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SegmentRecord> {
    Ok(SegmentRecord {
        idx: r.get::<_, i64>(0)? as u64,
        message_id: r.get(1)?,
        offset: r.get::<_, i64>(2)? as u64,
        len: r.get::<_, i64>(3)? as u64,
        crc32: r.get::<_, i64>(4)? as u32,
        article_bytes: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        confirmed: r.get::<_, String>(6)? == "confirmed",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec() -> FileRecord {
        FileRecord {
            file_id: "f1".into(),
            job_id: "j1".into(),
            file_index: 0,
            original_name: "a.bin".into(),
            original_path: vec![],
            publish_name: "pub1".into(),
            size: 2000,
            segment_size: 1000,
            total_segments: 2,
            validators: None,
            confirmed_contiguous: 0,
            sha_state: None,
            crc_state: None,
            sha256: None,
            sample_hash: None,
            status: FileStatus::InProgress,
            resets: 0,
            media_info: None,
        }
    }

    fn seg(idx: u64, id: &str) -> SegmentRecord {
        SegmentRecord {
            idx,
            message_id: id.into(),
            offset: idx * 1000,
            len: 1000,
            crc32: 7,
            article_bytes: None,
            confirmed: false,
        }
    }

    #[test]
    fn publish_name_and_message_ids_persist() {
        let s = CheckpointStore::open_in_memory().unwrap();
        let a = s.get_or_create_file(&rec()).unwrap();
        let mut again = rec();
        again.publish_name = "different".into();
        let b = s.get_or_create_file(&again).unwrap();
        assert_eq!(a.publish_name, "pub1");
        assert_eq!(b.publish_name, "pub1", "publish name must survive retries");

        let p = s.plan_segment("f1", &seg(0, "m0@x")).unwrap();
        let p2 = s.plan_segment("f1", &seg(0, "other@x")).unwrap();
        assert_eq!(p.message_id, "m0@x");
        assert_eq!(p2.message_id, "m0@x", "message-id must survive retries");
    }

    #[test]
    fn completion_requires_all_segments() {
        let s = CheckpointStore::open_in_memory().unwrap();
        s.get_or_create_file(&rec()).unwrap();
        s.plan_segment("f1", &seg(0, "m0@x")).unwrap();
        s.plan_segment("f1", &seg(1, "m1@x")).unwrap();
        s.confirm_segment("f1", 0, 1100).unwrap();
        assert!(s.complete_file("f1", "abc").is_err());
        s.confirm_segment("f1", 1, 1100).unwrap();
        s.complete_file("f1", "abc").unwrap();
        assert_eq!(s.file("f1").unwrap().unwrap().status, FileStatus::Complete);
    }

    #[test]
    fn reset_orphans_segments() {
        let s = CheckpointStore::open_in_memory().unwrap();
        s.get_or_create_file(&rec()).unwrap();
        s.plan_segment("f1", &seg(0, "m0@x")).unwrap();
        s.confirm_segment("f1", 0, 1).unwrap();
        assert_eq!(s.reset_file("f1", "source changed").unwrap(), 1);
        assert!(s.segments("f1").unwrap().is_empty());
        assert_eq!(
            s.orphan_message_ids("f1").unwrap(),
            vec!["m0@x".to_string()]
        );
        assert_eq!(s.file("f1").unwrap().unwrap().resets, 1);
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.db");
        {
            let s = CheckpointStore::open(&p).unwrap();
            s.get_or_create_file(&rec()).unwrap();
            s.plan_segment("f1", &seg(0, "m0@x")).unwrap();
            let sha = reborn_core::ResumableSha256::new().snapshot();
            s.advance_checkpoint("f1", 1, &sha, 99).unwrap();
        }
        let s = CheckpointStore::open(&p).unwrap();
        let f = s.file("f1").unwrap().unwrap();
        assert_eq!(f.confirmed_contiguous, 1);
        assert_eq!(f.crc_state, Some(99));
        assert_eq!(s.segment("f1", 0).unwrap().unwrap().message_id, "m0@x");
    }

    #[test]
    fn job_identity_is_chosen_once_per_job_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.db");
        let first = PosterIdentity::random();
        {
            let s = CheckpointStore::open(&p).unwrap();
            assert_eq!(s.job_identity("j1", &first).unwrap(), first);
            // A later candidate for the same job is ignored.
            assert_eq!(
                s.job_identity("j1", &PosterIdentity::random()).unwrap(),
                first
            );
        }
        let s = CheckpointStore::open(&p).unwrap();
        assert_eq!(
            s.job_identity("j1", &PosterIdentity::random()).unwrap(),
            first,
            "survives reopen (resume after restart)"
        );
        let other = s.job_identity("j2", &PosterIdentity::random()).unwrap();
        assert_ne!(other.poster, first.poster);
        assert_ne!(other.message_id_domain, first.message_id_domain);
    }

    #[test]
    fn database_from_previous_version_is_upgraded_keeping_rows() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.db");
        {
            // Schema as created by releases before D32 (first migration only).
            let mut conn = Connection::open(&p).unwrap();
            Migrations::new(vec![M::up(MIGRATIONS[0])])
                .to_latest(&mut conn)
                .unwrap();
            let r = rec();
            let path_json = serde_json::to_string(&r.original_path).unwrap();
            conn.execute(
                "INSERT INTO files (file_id, job_id, file_index, original_name, original_path, publish_name,
                                    size, segment_size, total_segments, status, resets, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'in_progress', 0, 0, 0)",
                params![
                    r.file_id,
                    r.job_id,
                    r.file_index as i64,
                    r.original_name,
                    path_json,
                    r.publish_name,
                    r.size as i64,
                    r.segment_size as i64,
                    r.total_segments as i64,
                ],
            )
            .unwrap();
            let s = CheckpointStore {
                conn: Arc::new(Mutex::new(conn)),
            };
            s.plan_segment("f1", &seg(0, "m0@x")).unwrap();
        }
        let s = CheckpointStore::open(&p).unwrap();
        assert_eq!(
            s.file("f1").unwrap().unwrap().publish_name,
            rec().publish_name
        );
        assert_eq!(s.segment("f1", 0).unwrap().unwrap().message_id, "m0@x");
        let id = PosterIdentity::random();
        assert_eq!(s.job_identity("j1", &id).unwrap(), id);
    }

    #[test]
    fn database_from_d32_backfills_obfuscation_seed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.db");
        {
            // Schema as created by D32 (migrations 0 and 1, no obfuscation_seed column).
            let mut conn = Connection::open(&p).unwrap();
            Migrations::new(vec![M::up(MIGRATIONS[0]), M::up(MIGRATIONS[1])])
                .to_latest(&mut conn)
                .unwrap();
            conn.execute(
                "INSERT INTO job_identity (job_id, poster, message_id_domain, created_at)
                 VALUES ('j1', 'abc@xyz.net', 'xyz.net', 1)",
                [],
            )
            .unwrap();
        }
        let s = CheckpointStore::open(&p).unwrap();
        let candidate = PosterIdentity::random();
        let loaded = s.job_identity("j1", &candidate).unwrap();
        assert_eq!(loaded.poster, "abc@xyz.net");
        assert_eq!(loaded.message_id_domain, "xyz.net");
        assert_eq!(loaded.obfuscation_seed, candidate.obfuscation_seed);
        // Subsequent calls keep the backfilled seed.
        assert_eq!(
            s.job_identity("j1", &PosterIdentity::random()).unwrap(),
            loaded
        );
    }

    #[test]
    fn reset_file_does_not_touch_other_files_with_like_wildcards() {
        let s = CheckpointStore::open_in_memory().unwrap();
        let mut r1 = rec();
        r1.file_id = "episode_1".into();
        let mut r2 = rec();
        r2.file_id = "episodeA1".into();
        s.get_or_create_file(&r1).unwrap();
        s.get_or_create_file(&r2).unwrap();
        let vid1 = "episode_1:r0:par2:a.par2".to_string();
        let vid2 = "episodeA1:r0:par2:b.par2".to_string();
        let mut v1 = rec();
        v1.file_id = vid1.clone();
        v1.total_segments = 1;
        let mut v2 = rec();
        v2.file_id = vid2.clone();
        v2.total_segments = 1;
        s.get_or_create_file(&v1).unwrap();
        s.get_or_create_file(&v2).unwrap();
        s.plan_segment(&vid1, &seg(0, "p1@x")).unwrap();
        s.confirm_segment(&vid1, 0, 100).unwrap();
        s.complete_file(&vid1, "sha_v1").unwrap();
        s.plan_segment(&vid2, &seg(0, "p2@x")).unwrap();
        s.confirm_segment(&vid2, 0, 100).unwrap();
        s.complete_file(&vid2, "sha_v2").unwrap();
        s.record_par2_set(
            "episode_1",
            0,
            &Par2SetRecord {
                volume_file_ids: vec![vid1.clone()],
                state: Par2SetState::Complete,
                capped: false,
                redundancy_percent: 5,
                max_ram_bytes: 128 << 20,
            },
        )
        .unwrap();
        s.record_par2_set(
            "episodeA1",
            0,
            &Par2SetRecord {
                volume_file_ids: vec![vid2.clone()],
                state: Par2SetState::Complete,
                capped: false,
                redundancy_percent: 5,
                max_ram_bytes: 128 << 20,
            },
        )
        .unwrap();

        s.reset_file("episode_1", "changed").unwrap();

        assert!(s.file(&vid1).unwrap().is_none());
        assert_eq!(s.orphan_message_ids(&vid1).unwrap(), vec!["p1@x"]);
        // Sibling whose ID matches SQL LIKE `episode_1:r%` must stay intact.
        assert_eq!(s.file(&vid2).unwrap().unwrap().status, FileStatus::Complete);
        assert_eq!(s.segments(&vid2).unwrap().len(), 1);
        assert!(s.orphan_message_ids(&vid2).unwrap().is_empty());
        assert_eq!(
            s.par2_set("episodeA1", 0).unwrap().unwrap().state,
            Par2SetState::Complete
        );
    }
}
