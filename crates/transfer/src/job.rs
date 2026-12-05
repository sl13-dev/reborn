//! A job = all files behind one link → one NZB (+ private manifest).

use crate::checkpoint::Par2SetState;
use crate::control::{Progress, TransferControl};
use crate::engine::{Engine, FileInput, FileOutcome, TransferError, total_segments};
use crate::naming::{MANIFEST_FORMAT, Manifest, ManifestFile};
use reborn_nzb::{Nzb, NzbFile, NzbState};
use reborn_par2::{Par2Config, Par2Volume};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct JobOutcome {
    pub nzb: Nzb,
    pub nzb_state: NzbState,
    /// Maps published names to original names and SHA-256. Private.
    pub manifest: Manifest,
    pub files: Vec<FileOutcome>,
    /// PAR 2.0 index and recovery volumes included in `nzb.files`.
    pub par2_files: Vec<NzbFile>,
    /// Machine-readable warnings (e.g. [`crate::naming::COLLISION_WARNING`]).
    pub warnings: Vec<String>,
}

/// Transfers the files of a job sequentially. `progress[i]` tracks file `i`.
/// The NZB is only marked complete when every segment of every file (and any
/// generated PAR 2.0 volumes) has been confirmed by the server.
pub async fn transfer_job(
    engine: &Engine,
    job_id: &str,
    files: Vec<FileInput>,
    control: &TransferControl,
    progress: &[Arc<Progress>],
) -> Result<JobOutcome, TransferError> {
    let result = transfer_job_inner(engine, job_id, files, control, progress).await;
    if !engine.has_shared_pool() {
        engine.pool.close_all().await;
    }
    result
}

async fn transfer_job_inner(
    engine: &Engine,
    job_id: &str,
    files: Vec<FileInput>,
    control: &TransferControl,
    progress: &[Arc<Progress>],
) -> Result<JobOutcome, TransferError> {
    if files.is_empty() {
        return Err(TransferError::Config("job has no files".into()));
    }
    if progress.len() != files.len() {
        return Err(TransferError::Internal(
            "progress slots must match files".into(),
        ));
    }
    let names: Vec<&str> = files.iter().map(|f| f.original_name.as_str()).collect();
    let mut warnings = vec![];
    if crate::naming::collision_risk(&names) {
        warnings.push(crate::naming::COLLISION_WARNING.to_string());
    }
    let mut outcomes = Vec::with_capacity(files.len());
    let mut par2_files = Vec::new();
    let mut push_warning = |w: &str| {
        if !warnings.iter().any(|existing| existing == w) {
            warnings.push(w.to_string());
        }
    };
    for (i, f) in files.into_iter().enumerate() {
        if control.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        let source = Arc::clone(&f.source);
        let file_count = f.file_count;
        let mut outcome = engine
            .transfer_file(f, control, Arc::clone(&progress[i]))
            .await?;
        if outcome.par2_skipped {
            push_warning(crate::naming::PAR2_SKIPPED_WARNING);
        }
        if outcome.par2_capped {
            push_warning(crate::naming::PAR2_CAPPED_WARNING);
        }
        // Immediately post and drop PAR2 volumes for this file so recovery RAM
        // is freed before moving on to the next file.
        let parent_id = outcome.record.file_id.clone();
        let resets = outcome.record.resets;
        let volumes = std::mem::take(&mut outcome.par2_volumes);
        if !volumes.is_empty() {
            // The planned PAR2 set was already recorded atomically with the
            // parent file's completion in `complete_file_with_par2`.
            let items: Vec<(String, Par2Volume)> = volumes
                .into_iter()
                .map(|vol| {
                    let vid = format!("{parent_id}:r{resets}:par2:{}", vol.file_name);
                    (vid, vol)
                })
                .collect();
            let posted = post_par2_volumes(engine, job_id, items, control, &progress[i]).await?;
            par2_files.extend(posted);
            let pid = parent_id.clone();
            engine
                .store
                .run(move |s| s.complete_par2_set(&pid, resets))
                .await?;
        } else {
            // Retry/resume of an already-completed parent file (or a file whose
            // PAR2 set was skipped/omitted): inspect the persisted PAR2 set so
            // retries never drop volumes or lose warnings.
            let pid = parent_id.clone();
            if let Some(set) = engine.store.run(move |s| s.par2_set(&pid, resets)).await? {
                if set.capped {
                    push_warning(crate::naming::PAR2_CAPPED_WARNING);
                }
                match set.state {
                    Par2SetState::Complete => {
                        let rebuilt = engine
                            .rebuild_par2_nzb_files(job_id, &set.volume_file_ids)
                            .await?;
                        par2_files.extend(rebuilt);
                    }
                    Par2SetState::Skipped => {
                        push_warning(crate::naming::PAR2_SKIPPED_WARNING);
                    }
                    Par2SetState::CappedOmitted => {
                        push_warning(crate::naming::PAR2_CAPPED_WARNING);
                    }
                    Par2SetState::InProgress => {
                        let ids = set.volume_file_ids.clone();
                        let all_done = engine
                            .store
                            .run(move |s| s.all_files_complete(&ids))
                            .await?;
                        if all_done {
                            // Crash occurred after the last volume finished
                            // posting but before `complete_par2_set` ran.
                            let pid = parent_id.clone();
                            engine
                                .store
                                .run(move |s| s.complete_par2_set(&pid, resets))
                                .await?;
                            let rebuilt = engine
                                .rebuild_par2_nzb_files(job_id, &set.volume_file_ids)
                                .await?;
                            par2_files.extend(rebuilt);
                        } else {
                            // Posting was interrupted partway through the PAR2
                            // volumes: deterministically regenerate them from
                            // the verified source and resume posting (completed
                            // volumes are skipped and partial volumes use STAT).
                            let par2_cfg = Par2Config {
                                redundancy_percent: set.redundancy_percent,
                                max_ram_bytes: set.max_ram_bytes,
                            };
                            let regenerated = engine
                                .regenerate_par2_volumes(
                                    &outcome.record,
                                    file_count,
                                    par2_cfg,
                                    source,
                                    control,
                                )
                                .await?;
                            let regen_ids: Vec<String> = regenerated
                                .iter()
                                .map(|v| format!("{parent_id}:r{resets}:par2:{}", v.file_name))
                                .collect();
                            if regen_ids != set.volume_file_ids {
                                return Err(TransferError::Internal(
                                    "regenerated PAR2 volume list differs from persisted plan"
                                        .into(),
                                ));
                            }
                            let items: Vec<(String, Par2Volume)> =
                                regen_ids.into_iter().zip(regenerated).collect();
                            let posted =
                                post_par2_volumes(engine, job_id, items, control, &progress[i])
                                    .await?;
                            par2_files.extend(posted);
                            let pid = parent_id.clone();
                            engine
                                .store
                                .run(move |s| s.complete_par2_set(&pid, resets))
                                .await?;
                        }
                    }
                }
            }
        }
        outcomes.push(outcome);
    }
    // No `title` meta: the NZB must not reveal the original name.
    let mut nzb_files: Vec<NzbFile> = outcomes.iter().map(|o| o.nzb_file.clone()).collect();
    nzb_files.extend(par2_files.iter().cloned());
    let nzb = Nzb {
        meta: vec![],
        files: nzb_files,
    };
    nzb.validate()
        .map_err(|e| TransferError::Internal(e.to_string()))?;
    let manifest = Manifest {
        format: MANIFEST_FORMAT.into(),
        job_id: job_id.to_string(),
        created_at: reborn_core::now_unix(),
        files: outcomes
            .iter()
            .map(|o| ManifestFile {
                publish_name: o.record.publish_name.clone(),
                original_name: o.record.original_name.clone(),
                path: o.record.original_path.clone(),
                size: o.record.size,
                sha256: o.record.sha256.clone().unwrap_or_default(),
            })
            .collect(),
    };
    Ok(JobOutcome {
        nzb,
        nzb_state: NzbState::Complete,
        manifest,
        files: outcomes,
        par2_files,
        warnings,
    })
}

/// Posts PAR 2.0 volumes over the engine's warm NNTP pool, scheduling volumes
/// concurrently behind a `Semaphore(nntp_connections)` so small volumes never
/// wait on slower siblings while total active posters strictly stay within the
/// account's connection budget.
async fn post_par2_volumes(
    engine: &Engine,
    job_id: &str,
    items: Vec<(String, Par2Volume)>,
    control: &TransferControl,
    upload_sink: &Arc<Progress>,
) -> Result<Vec<NzbFile>, TransferError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    // PAR2 volumes always run with `split = None` after the main file's
    // download has already finished, so single-account engines can schedule
    // them concurrently even on NZB jobs.
    let can_schedule = engine.accounts.len() == 1 && engine.cfg.nntp_connections > 1;
    if !can_schedule || items.len() == 1 {
        let mut out = Vec::with_capacity(items.len());
        for (vid, vol) in items {
            if control.is_cancelled() {
                return Err(TransferError::Cancelled);
            }
            let nzb_file = engine
                .transfer_par2_volume(vid, job_id, vol, control, Arc::clone(upload_sink))
                .await?;
            out.push(nzb_file);
        }
        return Ok(out);
    }

    use futures::stream::{FuturesUnordered, StreamExt};
    let max_conns = engine.cfg.nntp_connections;
    let seg_size = engine.cfg.segment_size;
    let sem = Arc::new(tokio::sync::Semaphore::new(max_conns));
    let batch_control = control.child();
    let count = items.len();
    let mut results: Vec<Option<NzbFile>> = vec![None; count];
    let mut first_err: Option<TransferError> = None;
    let mut in_flight = FuturesUnordered::new();

    for (orig_idx, (vid, vol)) in items.into_iter().enumerate() {
        if batch_control.is_cancelled() {
            break;
        }
        let need = (total_segments(vol.len(), seg_size) as usize)
            .min(max_conns)
            .max(1) as u32;
        // Acquire permits while draining completed siblings so freed permits
        // are recycled immediately without wave barriers.
        let permit = loop {
            if let Ok(p) = Arc::clone(&sem).try_acquire_many_owned(need) {
                break Some(p);
            }
            tokio::select! {
                p = Arc::clone(&sem).acquire_many_owned(need) => {
                    break p.ok();
                }
                done = in_flight.next(), if !in_flight.is_empty() => {
                    if let Some((idx, res)) = done {
                        match res {
                            Ok(f) => results[idx] = Some(f),
                            Err(e) => {
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                                batch_control.cancel();
                                break None;
                            }
                        }
                    }
                }
                _ = batch_control.token().cancelled() => break None,
            }
        };
        let Some(permit) = permit else {
            break;
        };
        let ctl = batch_control.clone();
        let sink = Arc::clone(upload_sink);
        in_flight.push(async move {
            let res = engine
                .transfer_par2_volume(vid, job_id, vol, &ctl, sink)
                .await;
            drop(permit);
            (orig_idx, res)
        });
    }

    // Drain every started sibling cleanly so each one flushes its SQLite
    // collector and sends QUIT cleanly on error/cancellation.
    while let Some((idx, res)) = in_flight.next().await {
        match res {
            Ok(f) => results[idx] = Some(f),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                batch_control.cancel();
            }
        }
    }

    if let Some(e) = first_err {
        return Err(e);
    }
    if control.is_cancelled() {
        return Err(TransferError::Cancelled);
    }
    Ok(results
        .into_iter()
        .map(|o| o.expect("every PAR2 volume completed"))
        .collect())
}
