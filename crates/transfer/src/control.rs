//! Pause / resume / cancel for a running transfer, plus live progress.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct TransferControl {
    cancel: CancellationToken,
    paused_tx: Arc<watch::Sender<bool>>,
    paused_rx: watch::Receiver<bool>,
    upload_lease: Option<(Arc<AtomicI64>, CancellationToken)>,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferControl {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            cancel: CancellationToken::new(),
            paused_tx: Arc::new(tx),
            paused_rx: rx,
            upload_lease: None,
        }
    }

    /// Also stop on the lease's wall-clock deadline, including after suspend.
    /// A renewal may advance this deadline while the transfer is running.
    pub fn with_upload_lease(mut self, deadline: Arc<AtomicI64>, lost: CancellationToken) -> Self {
        self.cancel = lost.child_token();
        self.upload_lease = Some((deadline, lost));
        self
    }

    /// Stops reading new data; posts already in flight finish. State is
    /// checkpointed, so a paused transfer survives a restart.
    pub fn pause(&self) {
        let _ = self.paused_tx.send(true);
    }

    pub fn resume(&self) {
        let _ = self.paused_tx.send(false);
    }

    pub fn is_paused(&self) -> bool {
        *self.paused_rx.borrow()
    }

    /// Stops the transfer: no new articles are posted after this call
    /// returns (in-flight POSTs may still complete on the server).
    /// Used for user cancellation and when the coordinator lease is lost.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        if let Some((deadline, lost)) = &self.upload_lease
            && reborn_core::now_unix() >= deadline.load(Ordering::Acquire)
        {
            lost.cancel();
        }
        self.cancel.is_cancelled()
    }

    pub fn token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Derives a child control sharing the same pause state whose cancellation
    /// is triggered by either the parent or the child independently.
    pub fn child(&self) -> Self {
        Self {
            cancel: self.cancel.child_token(),
            paused_tx: Arc::clone(&self.paused_tx),
            paused_rx: self.paused_rx.clone(),
            upload_lease: self.upload_lease.clone(),
        }
    }

    /// Resolves when not paused (or when cancelled).
    pub async fn wait_while_paused(&self) {
        let mut rx = self.paused_rx.clone();
        loop {
            if !*rx.borrow_and_update() || self.cancel.is_cancelled() {
                return;
            }
            tokio::select! {
                r = rx.changed() => if r.is_err() { return },
                _ = self.cancel.cancelled() => return,
            }
        }
    }
}

/// Lock-free counters readable by the UI / coordinator reporter.
#[derive(Default, Debug)]
pub struct Progress {
    pub total_bytes: AtomicU64,
    pub total_segments: AtomicU64,
    pub bytes_downloaded: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub bytes_confirmed: AtomicU64,
    pub segments_confirmed: AtomicU64,
    pub segments_skipped: AtomicU64,
    pub post_retries: AtomicU64,
    /// NNTP connections currently open for this file.
    pub connections_open: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ProgressSnapshot {
    pub total_bytes: u64,
    pub total_segments: u64,
    pub bytes_downloaded: u64,
    pub bytes_uploaded: u64,
    pub bytes_confirmed: u64,
    pub segments_confirmed: u64,
    pub segments_skipped: u64,
    pub post_retries: u64,
    #[serde(default)]
    pub connections_open: u64,
}

impl Progress {
    pub fn snapshot(&self) -> ProgressSnapshot {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ProgressSnapshot {
            total_bytes: l(&self.total_bytes),
            total_segments: l(&self.total_segments),
            bytes_downloaded: l(&self.bytes_downloaded),
            bytes_uploaded: l(&self.bytes_uploaded),
            bytes_confirmed: l(&self.bytes_confirmed),
            segments_confirmed: l(&self.segments_confirmed),
            segments_skipped: l(&self.segments_skipped),
            post_retries: l(&self.post_retries),
            connections_open: l(&self.connections_open),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_deadline_cancels_the_lease_and_all_transfer_children() {
        let lost = CancellationToken::new();
        let deadline = Arc::new(AtomicI64::new(reborn_core::now_unix() + 60));
        let control = TransferControl::new().with_upload_lease(deadline.clone(), lost.clone());
        let child = control.child();
        assert!(!child.is_cancelled());
        deadline.store(reborn_core::now_unix(), Ordering::Release);
        assert!(child.is_cancelled());
        assert!(control.is_cancelled());
        assert!(lost.is_cancelled());
    }
}
