//! Opt-in lease for a posting account shared by several workers.

use crate::{coordinated::CoordinatorClient, runner::WorkerContext};
use reborn_protocol::{SHARED_UPLOAD_LEASE_SECS, SharedUploadGrant, SharedUploadRequest};
use std::sync::{
    Arc,
    atomic::{AtomicU16, Ordering},
};
use std::time::Duration;
use tokio::{task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;

const POLL: Duration = Duration::from_secs(12);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
// Measure from the request's start and leave time for cancellation and TCP
// teardown before the coordinator may reassign an expired grant.
const VALID_FOR: Duration = Duration::from_secs(SHARED_UPLOAD_LEASE_SECS - 45);

struct Active {
    connections: u16,
    target: Arc<AtomicU16>,
    lost: CancellationToken,
    renewal: JoinHandle<()>,
}

impl Active {
    async fn stop(mut self) {
        self.renewal.abort();
        let _ = (&mut self.renewal).await;
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.renewal.abort();
    }
}

pub(crate) struct SharedUpload {
    request: SharedUploadRequest,
    active: Option<Active>,
    unavailable_reported: bool,
}

impl SharedUpload {
    pub(crate) fn new(ctx: &WorkerContext) -> Option<Self> {
        let group = ctx.config.shared_upload_group.clone()?;
        let profile = ctx.config.active_profile()?;
        Some(Self {
            request: SharedUploadRequest {
                group,
                session: reborn_core::ids::random_token()[..32].to_owned(),
                generation: 0,
                account_connections: profile.max_connections as u16,
                local_connections: profile.connections() as u16,
                resize: true,
                released: true,
            },
            active: None,
            unavailable_reported: false,
        })
    }

    pub(crate) async fn prepare(
        &mut self,
        ctx: &WorkerContext,
        client: &Arc<CoordinatorClient>,
    ) -> Option<(usize, CancellationToken)> {
        if let Some(active) = &self.active
            && !active.lost.is_cancelled()
            && active.target.load(Ordering::Relaxed) == active.connections
        {
            return Some((usize::from(active.connections), active.lost.clone()));
        }
        self.request.generation += 1;
        let mut req = self.request.clone();
        if let Some(active) = self.active.take() {
            let lost = active.lost.clone();
            req.released = active.lost.is_cancelled()
                || active.target.load(Ordering::Relaxed) < active.connections;
            active.stop().await;
            req.released |= lost.is_cancelled();
        }
        if req.released {
            ctx.nntp_pool.close_all().await;
        }
        let sent = Instant::now();
        let grant = match request(client, &req, RPC_TIMEOUT).await {
            Some(grant) => grant,
            None => {
                ctx.nntp_pool.close_all().await;
                if !self.unavailable_reported {
                    tracing::warn!(
                        "shared upload grant unavailable; waiting without claiming jobs"
                    );
                    self.unavailable_reported = true;
                }
                return None;
            }
        };
        self.unavailable_reported = false;
        let lost = CancellationToken::new();
        let target = Arc::new(AtomicU16::new(grant.target));
        let connections = grant.connections;
        req.resize = false;
        req.released = false;
        let client = client.clone();
        let (renew_target, renew_lost) = (target.clone(), lost.clone());
        let pool = ctx.nntp_pool.clone();
        let renewal = tokio::spawn(async move {
            let mut deadline = sent + VALID_FOR;
            loop {
                tokio::time::sleep_until((Instant::now() + POLL).min(deadline)).await;
                let sent = Instant::now();
                let remaining = deadline.saturating_duration_since(sent);
                if remaining.is_zero() {
                    break;
                }
                if let Some(grant) = request(&client, &req, RPC_TIMEOUT.min(remaining)).await {
                    if grant.connections != connections {
                        break;
                    }
                    renew_target.store(grant.target, Ordering::Relaxed);
                    deadline = sent + VALID_FOR;
                }
            }
            renew_lost.cancel();
            pool.close_all().await;
        });
        self.active = Some(Active {
            connections,
            target,
            lost: lost.clone(),
            renewal,
        });
        Some((usize::from(connections), lost))
    }

    pub(crate) async fn withdraw(&mut self, ctx: &WorkerContext, client: &CoordinatorClient) {
        let Some(active) = self.active.take() else {
            return;
        };
        active.stop().await;
        ctx.nntp_pool.close_all().await;
        self.request.generation += 1;
        let req = SharedUploadRequest {
            local_connections: 0,
            ..self.request.clone()
        };
        let _ = request(client, &req, RPC_TIMEOUT).await;
    }
}

async fn request(
    client: &CoordinatorClient,
    req: &SharedUploadRequest,
    timeout: Duration,
) -> Option<SharedUploadGrant> {
    match tokio::time::timeout(timeout, client.shared_upload(req)).await {
        Ok(Ok(grant))
            if grant.connections <= req.local_connections
                && grant.target <= req.local_connections =>
        {
            Some(grant)
        }
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "shared upload grant unavailable");
            None
        }
        _ => None,
    }
}
