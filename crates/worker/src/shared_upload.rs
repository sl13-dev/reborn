//! Opt-in lease for a posting account shared by several workers.

use crate::{
    coordinated::{CoordError, CoordinatorClient},
    runner::WorkerContext,
};
use reborn_protocol::{
    SHARED_UPLOAD_LEASE_SECS, SharedUploadGrant, SharedUploadRequest, WorkerStatus,
};
use std::sync::{
    Arc,
    atomic::{AtomicI64, AtomicU16, Ordering},
};
use std::time::Duration;
use tokio::{task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;

const POLL: Duration = Duration::from_secs(12);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
// Measure from the request's start and leave time for cancellation and TCP
// teardown before the coordinator may reassign an expired grant.
const VALID_FOR: Duration = Duration::from_secs(SHARED_UPLOAD_LEASE_SECS - 45);

#[derive(Clone)]
pub(crate) struct Grant {
    pub connections: usize,
    pub deadline: Arc<AtomicI64>,
    pub lost: CancellationToken,
}

impl Grant {
    pub fn is_lost(&self) -> bool {
        if reborn_core::now_unix() >= self.deadline.load(Ordering::Acquire) {
            self.lost.cancel();
        }
        self.lost.is_cancelled()
    }
}

struct Active {
    grant: Grant,
    target: Arc<AtomicU16>,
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
    registered: bool,
    last_error: Option<String>,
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
                local_connections: ctx.job_connections(profile) as u16,
                resize: true,
                released: true,
            },
            active: None,
            registered: false,
            last_error: None,
        })
    }

    pub(crate) async fn prepare(
        &mut self,
        ctx: &WorkerContext,
        client: &Arc<CoordinatorClient>,
    ) -> Option<Grant> {
        if let Some(active) = &self.active
            && !active.grant.is_lost()
            && usize::from(active.target.load(Ordering::Relaxed)) == active.grant.connections
        {
            return Some(active.grant.clone());
        }
        self.request.generation += 1;
        let mut req = self.request.clone();
        if let Some(active) = self.active.take() {
            let previous = active.grant.clone();
            req.released = previous.is_lost()
                || usize::from(active.target.load(Ordering::Relaxed)) < previous.connections;
            active.stop().await;
            req.released |= previous.is_lost();
        }
        if req.released {
            ctx.nntp_pool.close_all().await;
        }
        let sent = Instant::now();
        let wall = wall_deadline();
        self.registered = true;
        let grant = match request(client, &req, RPC_TIMEOUT).await {
            Ok(grant) => grant,
            Err(error) => {
                ctx.nntp_pool.close_all().await;
                let detail = match error {
                    CoordError::HttpStatus(404) => "Coordinator does not support shared uploads".into(),
                    CoordError::HttpStatus(400) => "Shared upload configuration rejected. Check that the account limit matches the other workers".into(),
                    CoordError::HttpStatus(409) => "Waiting for the previous shared upload session to release its grant".into(),
                    error => format!("Shared upload grant unavailable: {error}"),
                };
                if self.last_error.as_ref() != Some(&detail) {
                    tracing::warn!(%detail);
                    ctx.status
                        .record_error(crate::status::ErrorKind::Coordinator, &detail, true);
                    self.last_error = Some(detail.clone());
                    let _ = tokio::time::timeout(
                        RPC_TIMEOUT,
                        client.status(WorkerStatus::Paused, Some(detail)),
                    )
                    .await;
                }
                return None;
            }
        };
        if self.last_error.take().is_some() {
            ctx.status.clear_error();
            let _ = tokio::time::timeout(RPC_TIMEOUT, client.status(WorkerStatus::Available, None))
                .await;
        }
        let target = Arc::new(AtomicU16::new(grant.target));
        let connections = grant.connections;
        let grant = Grant {
            connections: usize::from(connections),
            deadline: Arc::new(AtomicI64::new(wall)),
            lost: CancellationToken::new(),
        };
        req.resize = false;
        req.released = false;
        let client = client.clone();
        let (renew_target, lease) = (target.clone(), grant.clone());
        let pool = ctx.nntp_pool.clone();
        let renewal = tokio::spawn(async move {
            let mut deadline = sent + VALID_FOR;
            loop {
                tokio::select! {
                    _ = lease.lost.cancelled() => break,
                    _ = tokio::time::sleep_until((Instant::now() + POLL).min(deadline)) => {}
                }
                let sent = Instant::now();
                let remaining = deadline.saturating_duration_since(sent);
                if remaining.is_zero() || lease.is_lost() {
                    break;
                }
                let wall = wall_deadline();
                match request(&client, &req, RPC_TIMEOUT.min(remaining)).await {
                    Ok(grant) if grant.connections == connections && !lease.is_lost() => {
                        renew_target.store(grant.target, Ordering::Relaxed);
                        lease.deadline.store(wall, Ordering::Release);
                        deadline = sent + VALID_FOR;
                    }
                    Ok(_)
                    | Err(CoordError::Unauthorized | CoordError::HttpStatus(400 | 404 | 409)) => {
                        break;
                    }
                    Err(_) => {}
                }
            }
            lease.lost.cancel();
            pool.close_all().await;
        });
        self.active = Some(Active {
            grant: grant.clone(),
            target,
            renewal,
        });
        Some(grant)
    }

    pub(crate) async fn withdraw(&mut self, ctx: &WorkerContext, client: &CoordinatorClient) {
        if !std::mem::take(&mut self.registered) {
            return;
        }
        if let Some(active) = self.active.take() {
            active.stop().await;
        }
        ctx.nntp_pool.close_all().await;
        self.request.generation += 1;
        let req = SharedUploadRequest {
            local_connections: 0,
            ..self.request.clone()
        };
        let _ = request(client, &req, RPC_TIMEOUT).await;
    }
}

fn wall_deadline() -> i64 {
    reborn_core::now_unix() + VALID_FOR.as_secs() as i64
}

async fn request(
    client: &CoordinatorClient,
    req: &SharedUploadRequest,
    timeout: Duration,
) -> Result<SharedUploadGrant, CoordError> {
    let grant = tokio::time::timeout(timeout, client.shared_upload(req))
        .await
        .map_err(|_| CoordError::Http("shared upload request timed out".into()))??;
    if grant.connections > req.local_connections || grant.target > req.local_connections {
        return Err(CoordError::Http("invalid shared upload grant".into()));
    }
    Ok(grant)
}
