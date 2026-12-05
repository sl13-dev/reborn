//! Coordinated mode: the worker pulls jobs from a self-hosted coordinator.
//!
//! What the coordinator can and cannot do (by construction of the protocol):
//! * it sends links and *recommended* limits; the worker applies
//!   `min(local, recommended)`, so a coordinator can only lower limits;
//! * it never receives AllDebrid/Usenet credentials, download URLs or local
//!   paths, and has no way to make the worker run commands or read files;
//! * joining requires the user's explicit consent and can be undone at any
//!   time ([`leave`]).

use crate::runner::{RunObserver, WorkerContext, WorkerError};
use crate::schedule::Availability;
use crate::secrets::names;
use reborn_core::{ByteRate, Secret};
use reborn_protocol as proto;
use reborn_transfer::TransferControl;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Debug, thiserror::Error)]
pub enum CoordError {
    #[error("coordinator URL must use HTTPS (plain HTTP is only accepted for localhost)")]
    Insecure,
    #[error("invalid coordinator URL")]
    BadUrl,
    #[error("coordinator rejected the credentials (token revoked or invalid)")]
    Unauthorized,
    #[error("coordinator error: {0}")]
    Http(String),
    #[error("coordinator error: HTTP {0}")]
    HttpStatus(u16),
    #[error("not joined to a coordinator")]
    NotJoined,
    #[error("consent is required to join a coordinator")]
    NoConsent,
}

fn validate_url(raw: &str) -> Result<url::Url, CoordError> {
    let u = url::Url::parse(raw.trim()).map_err(|_| CoordError::BadUrl)?;
    if !u.username().is_empty() || u.password().is_some() || u.host_str().is_none() {
        return Err(CoordError::BadUrl);
    }
    let loopback = matches!(
        u.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    );
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err(CoordError::Insecure),
    }
}

pub struct CoordinatorClient {
    http: reqwest::Client,
    base: String,
    token: Secret,
}

impl CoordinatorClient {
    pub fn new(base: &str, token: Secret) -> Result<Self, CoordError> {
        let u = validate_url(base)?;
        reborn_core::tls::install_default_provider();
        let tls =
            reborn_core::tls::client_config(None).map_err(|e| CoordError::Http(e.to_string()))?;
        let http = reqwest::Client::builder()
            .user_agent(reborn_providers::http::USER_AGENT)
            .tls_backend_preconfigured(Arc::unwrap_or_clone(tls))
            .https_only(u.scheme() == "https")
            // A coordinator is usually on the user's LAN/home server: private
            // addresses are allowed here, but redirects are not followed.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| CoordError::Http(e.to_string()))?;
        Ok(Self {
            http,
            base: u.as_str().trim_end_matches('/').to_string(),
            token,
        })
    }

    async fn post<B: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        auth: bool,
    ) -> Result<Option<R>, CoordError> {
        let mut req = self
            .http
            .post(format!("{}/api/v1/worker/{path}", self.base))
            .json(body);
        if auth {
            req = req.bearer_auth(self.token.expose());
        }
        let r = req
            .send()
            .await
            .map_err(|e| CoordError::Http(reborn_core::redact(&e.without_url().to_string())))?;
        match r.status().as_u16() {
            200 => r
                .json()
                .await
                .map(Some)
                .map_err(|_| CoordError::Http("invalid coordinator response".into())),
            204 => Ok(None),
            401 | 403 => Err(CoordError::Unauthorized),
            s => Err(CoordError::HttpStatus(s)),
        }
    }

    pub async fn status(
        &self,
        status: proto::WorkerStatus,
        detail: Option<String>,
    ) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>("status", &proto::StatusRequest { status, detail }, true)
            .await
            .map(|_| ())
    }

    pub(crate) async fn shared_upload(
        &self,
        req: &proto::SharedUploadRequest,
    ) -> Result<proto::SharedUploadGrant, CoordError> {
        self.post("shared-upload", req, true)
            .await?
            .ok_or_else(|| CoordError::Http("no shared upload grant response".into()))
    }

    async fn release_shared_upload_assignment(
        &self,
        req: &proto::ReleaseAssignmentRequest,
    ) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>("shared-upload/release-assignment", req, true)
            .await
            .map(|_| ())
    }

    /// Aggregate network figures (queue, active collaborators, today's totals).
    pub(crate) async fn replica_poll(
        &self,
        req: &proto::ReplicaPoll,
    ) -> Result<proto::ReplicaPollResponse, CoordError> {
        self.post("replica/poll", req, true)
            .await?
            .ok_or_else(|| CoordError::Http("no replica poll response".into()))
    }

    pub(crate) async fn replica_report(
        &self,
        req: &proto::ReplicaReport,
    ) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>("replica/report", req, true)
            .await
            .map(|_| ())
    }

    pub async fn overview(&self) -> Result<proto::NetworkOverview, CoordError> {
        let r = self
            .http
            .get(format!("{}/api/v1/worker/overview", self.base))
            .bearer_auth(self.token.expose())
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| CoordError::Http(reborn_core::redact(&e.without_url().to_string())))?;
        match r.status().as_u16() {
            200 => r
                .json()
                .await
                .map_err(|_| CoordError::Http("invalid coordinator response".into())),
            401 | 403 => Err(CoordError::Unauthorized),
            // Older coordinators do not have this endpoint.
            s => Err(CoordError::Http(format!("HTTP {s}"))),
        }
    }

    /// Shares the nick shown to other collaborators (`None` = anonymous).
    pub async fn set_profile(&self, nick: Option<&str>) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>(
            "profile",
            &proto::ProfileRequest {
                nick: nick.map(str::to_string),
            },
            true,
        )
        .await
        .map(|_| ())
    }

    /// Collaborators, ranking and catalog progress shown on Home.
    /// `Ok(None)`: the coordinator is older and does not offer it.
    pub async fn community(&self) -> Result<Option<proto::CommunityOverview>, CoordError> {
        let r = self
            .http
            .get(format!("{}/api/v1/worker/community", self.base))
            .bearer_auth(self.token.expose())
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| CoordError::Http(reborn_core::redact(&e.without_url().to_string())))?;
        match r.status().as_u16() {
            200 => r
                .json()
                .await
                .map(Some)
                .map_err(|_| CoordError::Http("invalid coordinator response".into())),
            404 => Ok(None),
            401 | 403 => Err(CoordError::Unauthorized),
            s => Err(CoordError::Http(format!("HTTP {s}"))),
        }
    }

    /// Asks for a job this worker can fetch: NZBs and/or hoster links.
    pub async fn claim(&self, nzb: bool, hoster: bool) -> Result<proto::ClaimResponse, CoordError> {
        self.post(
            "claim",
            &proto::ClaimRequest {
                protocol_version: proto::PROTOCOL_VERSION,
                supports_nzb_source: nzb,
                supports_hoster_source: hoster,
                supports_replica_generation: true,
            },
            true,
        )
        .await?
        .ok_or_else(|| CoordError::Http("empty claim response".into()))
    }

    /// Heartbeat with an explicit deadline (shorter than the remaining lease).
    pub async fn heartbeat_within(
        &self,
        req: &proto::HeartbeatRequest,
        timeout: Duration,
    ) -> Result<proto::HeartbeatResponse, CoordError> {
        match tokio::time::timeout(timeout, self.heartbeat(req)).await {
            Ok(r) => r,
            Err(_) => Err(CoordError::Http("heartbeat timed out".into())),
        }
    }

    pub async fn check_duplicate(
        &self,
        req: &proto::DuplicateCheckRequest,
    ) -> Result<Option<proto::DuplicateCheckResponse>, CoordError> {
        let r = self
            .http
            .post(format!("{}/api/v1/worker/check-duplicate", self.base))
            .bearer_auth(self.token.expose())
            .timeout(Duration::from_secs(15))
            .json(req)
            .send()
            .await
            .map_err(|e| CoordError::Http(reborn_core::redact(&e.without_url().to_string())))?;
        match r.status().as_u16() {
            200 => r
                .json()
                .await
                .map(Some)
                .map_err(|_| CoordError::Http("invalid coordinator response".into())),
            // Older coordinator without pre-upload dedup endpoint.
            404 => Ok(None),
            401 | 403 => Err(CoordError::Unauthorized),
            s => Err(CoordError::Http(format!("HTTP {s}"))),
        }
    }

    pub async fn heartbeat(
        &self,
        req: &proto::HeartbeatRequest,
    ) -> Result<proto::HeartbeatResponse, CoordError> {
        self.post("heartbeat", req, true)
            .await?
            .ok_or_else(|| CoordError::Http("empty heartbeat response".into()))
    }

    pub async fn complete(&self, req: &proto::CompleteRequest) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>("complete", req, true)
            .await
            .map(|_| ())
    }

    pub async fn fail(&self, req: &proto::FailRequest) -> Result<(), CoordError> {
        self.post::<_, serde_json::Value>("fail", req, true)
            .await
            .map(|_| ())
    }
}

/// Registers this worker with an enrollment token. Requires explicit consent.
pub async fn join(
    ctx: &mut WorkerContext,
    url: &str,
    enrollment: &Secret,
    worker_name: &str,
    consent: bool,
) -> Result<String, WorkerError> {
    let resp = register(url, enrollment, worker_name, consent).await?;
    let token = Secret::new(resp.worker_token);
    ctx.secrets
        .set(names::COORDINATOR_TOKEN, &token)
        .map_err(|e| recovery_error(&resp.worker_id, &token, e))?;
    set_joined_config(ctx, url, Some(resp.worker_id.clone()));
    Ok(resp.worker_id)
}

/// Registers and writes the worker token to a private file for headless use.
pub async fn join_to_token_file(
    ctx: &mut WorkerContext,
    url: &str,
    enrollment: &Secret,
    worker_name: &str,
    consent: bool,
    path: &Path,
    force: bool,
) -> Result<String, WorkerError> {
    if !consent {
        return Err(WorkerError::Other(CoordError::NoConsent.to_string()));
    }
    let reservation = TokenReservation::open(path, force)?;
    let resp = register(url, enrollment, worker_name, consent).await?;
    let token = Secret::new(resp.worker_token);
    reservation
        .persist(path, &token)
        .map_err(|e| recovery_error(&resp.worker_id, &token, e))?;
    set_joined_config(ctx, url, Some(resp.worker_id.clone()));
    Ok(resp.worker_id)
}

async fn register(
    url: &str,
    enrollment: &Secret,
    worker_name: &str,
    consent: bool,
) -> Result<proto::RegisterResponse, WorkerError> {
    if !consent {
        return Err(WorkerError::Other(CoordError::NoConsent.to_string()));
    }
    let client = CoordinatorClient::new(url, Secret::new(""))
        .map_err(|e| WorkerError::Other(e.to_string()))?;
    client
        .post(
            "register",
            &proto::RegisterRequest {
                protocol_version: proto::PROTOCOL_VERSION,
                enrollment_token: enrollment.expose().to_string(),
                worker_name: worker_name.to_string(),
                platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
                app_version: env!("CARGO_PKG_VERSION").into(),
            },
            false,
        )
        .await
        .map_err(|e| WorkerError::Other(e.to_string()))?
        .ok_or_else(|| WorkerError::Other("empty registration response".into()))
}

/// Activates a provisioned worker token after verifying it with the coordinator.
pub async fn join_with_worker_token(
    ctx: &mut WorkerContext,
    url: &str,
    token: Secret,
    consent: bool,
) -> Result<(), WorkerError> {
    if !consent {
        return Err(WorkerError::Other(CoordError::NoConsent.to_string()));
    }
    let client =
        CoordinatorClient::new(url, token).map_err(|e| WorkerError::Other(e.to_string()))?;
    client
        .overview()
        .await
        .map_err(|e| WorkerError::Other(e.to_string()))?;
    set_joined_config(ctx, url, None);
    Ok(())
}

fn set_joined_config(ctx: &mut WorkerContext, url: &str, worker_id: Option<String>) {
    ctx.config.coordinator.enabled = true;
    ctx.config.coordinator.url = Some(url.trim().to_string());
    ctx.config.coordinator.worker_id = worker_id;
    ctx.config.coordinator.consent_at = Some(reborn_core::now_unix());
}

fn recovery_error(worker_id: &str, token: &Secret, error: impl std::fmt::Display) -> WorkerError {
    let redact = |value: &str| {
        let value = if token.is_empty() {
            value.to_owned()
        } else {
            value.replace(token.expose(), "[REDACTED]")
        };
        reborn_core::redact(&value)
    };
    let worker_id = redact(worker_id);
    let error = redact(&error.to_string());
    WorkerError::Other(format!(
        "could not save the credential for registered worker {worker_id}: {error}. The enrollment token was spent; request a new enrollment token and revoke this worker in the coordinator panel."
    ))
}

struct TokenReservation {
    path: PathBuf,
    file: Option<fs::File>,
    committed: bool,
}

impl TokenReservation {
    fn open(path: &Path, force: bool) -> Result<Self, WorkerError> {
        if force {
            match fs::symlink_metadata(path) {
                Ok(meta) if !meta.is_file() => {
                    return Err(WorkerError::Other(format!(
                        "coordinator token destination {} must be a regular file",
                        path.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Reserve storage before spending the enrollment token. When replacing
        // a credential, keep it in place until the new token is fully written.
        let write_path = if force {
            path.with_extension("token.pending")
        } else {
            path.to_path_buf()
        };
        let file = open_private(&write_path).map_err(|e| {
            let detail = match (e.kind(), force) {
                (io::ErrorKind::AlreadyExists, false) => {
                    "already exists (use --force to replace it)".into()
                }
                _ => e.to_string(),
            };
            WorkerError::Other(format!(
                "cannot create coordinator token file {}: {detail}",
                write_path.display()
            ))
        })?;
        Ok(Self {
            path: write_path,
            file: Some(file),
            committed: false,
        })
    }

    fn persist(mut self, destination: &Path, token: &Secret) -> io::Result<()> {
        let mut file = self.file.take().expect("token reservation is open");
        file.write_all(token.expose().as_bytes())?;
        file.sync_all()?;
        drop(file);
        if self.path != destination {
            fs::rename(&self.path, destination)?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for TokenReservation {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_private(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Sends the nick the user chose ([`RuntimeStatus::want_nick`]) unless the
/// coordinator already has it for this worker: on first contact, after a
/// change, or after joining another coordinator. Nothing is sent otherwise.
pub async fn sync_nick(
    client: &CoordinatorClient,
    status: &crate::status::RuntimeStatus,
    worker_id: &str,
) -> Result<(), CoordError> {
    let Some(nick) = status.nick_to_send(worker_id) else {
        return Ok(());
    };
    client.set_profile(nick.as_deref()).await?;
    status.nick_sent(worker_id, nick);
    Ok(())
}

/// Provisioned workers without a locally stored ID use the coordinator URL
/// to scope the nick cache. Authentication still identifies them by token.
pub(crate) fn nick_identity(config: &crate::config::CoordinatorSettings) -> Option<&str> {
    config.worker_id.as_deref().or(config.url.as_deref())
}

/// Leaves coordinated mode: forgets the token and disables the mode.
pub fn leave(ctx: &mut WorkerContext) -> Result<(), WorkerError> {
    ctx.secrets.delete(names::COORDINATOR_TOKEN)?;
    ctx.config.coordinator = Default::default();
    Ok(())
}

pub fn client_for(ctx: &WorkerContext) -> Result<CoordinatorClient, WorkerError> {
    let c = &ctx.config.coordinator;
    let url = c
        .url
        .as_deref()
        .filter(|_| c.enabled)
        .ok_or_else(|| WorkerError::Other(CoordError::NotJoined.to_string()))?;
    let token = ctx
        .secrets
        .get(names::COORDINATOR_TOKEN)?
        .ok_or_else(|| WorkerError::Other("coordinator worker token missing; set REBORN_COORDINATOR_TOKEN_FILE to a file containing your worker token".into()))?;
    CoordinatorClient::new(url, token).map_err(|e| WorkerError::Other(e.to_string()))
}

fn status_of(a: &Availability) -> proto::WorkerStatus {
    match a {
        Availability::Available => proto::WorkerStatus::Available,
        Availability::Resting { .. } => proto::WorkerStatus::Resting,
        Availability::Paused => proto::WorkerStatus::Paused,
        Availability::OutsideSchedule { .. } => proto::WorkerStatus::OutsideSchedule,
        Availability::QuotaReached { .. } | Availability::UploadCapReached { .. } => {
            proto::WorkerStatus::QuotaReached
        }
    }
}

/// Applies coordinator recommendations without ever exceeding local limits.
fn apply_recommended(ctx: &WorkerContext, rec: &proto::RecommendedLimits) {
    let local = &ctx.config.limits;
    let d = rec
        .max_download_bytes_per_sec
        .map(ByteRate)
        .unwrap_or(ByteRate::UNLIMITED);
    let u = rec
        .max_upload_bytes_per_sec
        .map(ByteRate)
        .unwrap_or(ByteRate::UNLIMITED);
    ctx.limits.download.set_rate(local.download.min_limit(d));
    ctx.limits.upload.set_rate(local.upload.min_limit(u));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopExit {
    Stopped,
}

/// Tunables (tests shorten them).
#[derive(Debug, Clone, Copy)]
pub struct LoopTiming {
    pub idle_poll: Duration,
    pub max_idle_poll: Duration,
    pub min_heartbeat: Duration,
    /// How often the network figures are refreshed.
    pub overview_poll: Duration,
}

impl Default for LoopTiming {
    fn default() -> Self {
        Self {
            idle_poll: Duration::from_secs(30),
            max_idle_poll: Duration::from_secs(300),
            min_heartbeat: Duration::from_secs(10),
            overview_poll: Duration::from_secs(60),
        }
    }
}

async fn sleep_or_stop(d: Duration, stop: &CancellationToken) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => false,
        _ = stop.cancelled() => true,
    }
}

/// Coordination hooks between the worker pull loop and the background
/// auto-updater:
/// - `ready`: raised by the updater once a verified update is staged; the loop
///   will not claim new jobs while `ready` is set.
/// - `parked`: raised by the loop ONLY while parked safely outside any active
///   claim, transfer, or complete/fail submission, so the updater never
///   restarts mid-claim or before a finished NZB is reported.
/// - `wake`: notified when the coordinator advertises a newly seen newer or
///   required version.
#[derive(Clone, Default)]
pub struct UpdateHooks {
    pub ready: Option<Arc<AtomicBool>>,
    pub parked: Option<Arc<AtomicBool>>,
    pub wake: Option<Arc<tokio::sync::Notify>>,
}

struct ParkGuard(Option<Arc<AtomicBool>>);

impl ParkGuard {
    fn enter(flag: &Option<Arc<AtomicBool>>) -> Self {
        if let Some(f) = flag {
            f.store(true, Ordering::Release);
        }
        Self(flag.clone())
    }
}

impl Drop for ParkGuard {
    fn drop(&mut self) {
        if let Some(f) = &self.0 {
            f.store(false, Ordering::Release);
        }
    }
}

/// The pull loop. Returns when `stop` is cancelled, or with an error when
/// the account (AllDebrid/Usenet) or the coordinator token has a problem.
pub async fn run_loop(
    ctx: Arc<WorkerContext>,
    client: Arc<CoordinatorClient>,
    stop: CancellationToken,
    timing: LoopTiming,
    current: Option<Arc<tokio::sync::Mutex<Option<Arc<RunObserver>>>>>,
) -> Result<LoopExit, WorkerError> {
    run_loop_with_updates(ctx, client, stop, timing, current, UpdateHooks::default()).await
}

/// Like [`run_loop`], wired to the background auto-updater.
pub async fn run_loop_with_updates(
    ctx: Arc<WorkerContext>,
    client: Arc<CoordinatorClient>,
    stop: CancellationToken,
    timing: LoopTiming,
    current: Option<Arc<tokio::sync::Mutex<Option<Arc<RunObserver>>>>>,
    updates: UpdateHooks,
) -> Result<LoopExit, WorkerError> {
    let to_err = |e: CoordError| WorkerError::Other(e.to_string());
    ctx.status.want_nick(ctx.config.nick.clone());
    let poller = spawn_overview_poller(
        Arc::clone(&client),
        Arc::clone(&ctx.status),
        nick_identity(&ctx.config.coordinator).map(str::to_owned),
        timing.overview_poll,
        updates.wake.clone(),
    );
    let (replica_ctx, replica_client, replica_stop) = (ctx.clone(), client.clone(), stop.clone());
    let _replica = AbortOnDrop(tokio::spawn(async move {
        crate::replica::run(&replica_ctx, &replica_client, &replica_stop).await;
    }));
    let _poller = AbortOnDrop(poller);
    let mut last_claim_woken: Option<String> = None;
    let mut shared = crate::shared_upload::SharedUpload::new(&ctx);
    loop {
        if stop.is_cancelled() {
            if let Some(shared) = &mut shared {
                shared.withdraw(&ctx, &client).await;
            }
            ctx.nntp_pool.close_all().await;
            let _ = client
                .status(proto::WorkerStatus::Paused, Some("worker stopped".into()))
                .await;
            return Ok(LoopExit::Stopped);
        }
        if updates
            .ready
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            // A verified update is staged: park safely without claiming
            // another job so the updater restarts immediately.
            ctx.nntp_pool.close_all().await;
            if let Some(shared) = &mut shared {
                shared.withdraw(&ctx, &client).await;
            }
            let _parked = ParkGuard::enter(&updates.parked);
            sleep_or_stop(Duration::from_secs(1), &stop).await;
            continue;
        }
        let avail = ctx.availability().await;
        if !avail.is_available() {
            ctx.nntp_pool.close_all().await;
            if let Some(shared) = &mut shared {
                shared.withdraw(&ctx, &client).await;
            }
            let _ = client.status(status_of(&avail), None).await;
            let _parked = ParkGuard::enter(&updates.parked);
            sleep_or_stop(timing.idle_poll, &stop).await;
            continue;
        }
        let shared_grant = if let Some(shared) = &mut shared {
            match shared.prepare(&ctx, &client).await {
                Some(grant) if grant.connections > 0 && !grant.is_lost() => Some(grant),
                _ => {
                    let _parked = ParkGuard::enter(&updates.parked);
                    sleep_or_stop(timing.idle_poll, &stop).await;
                    continue;
                }
            }
        } else {
            None
        };
        let (nzb, hoster) = ctx.source_capabilities();
        let claim = match client.claim(nzb, hoster).await {
            Ok(c) => {
                ctx.status.coordinator_ok();
                c
            }
            Err(CoordError::Unauthorized) => {
                ctx.nntp_pool.close_all().await;
                ctx.status.record_error(
                    crate::status::ErrorKind::Coordinator,
                    &CoordError::Unauthorized.to_string(),
                    false,
                );
                return Err(to_err(CoordError::Unauthorized));
            }
            Err(e) => {
                ctx.nntp_pool.close_all().await;
                tracing::warn!(error = %e, "coordinator unreachable");
                ctx.status.coordinator_failed();
                ctx.status.record_error(
                    crate::status::ErrorKind::Coordinator,
                    &e.to_string(),
                    true,
                );
                let _parked = ParkGuard::enter(&updates.parked);
                sleep_or_stop(timing.idle_poll, &stop).await;
                continue;
            }
        };
        if claim.update_required {
            ctx.status
                .set_update_required(claim.min_worker_version.clone());
            let wake_key = claim
                .min_worker_version
                .clone()
                .unwrap_or_else(|| "required".into());
            if last_claim_woken.as_deref() != Some(wake_key.as_str()) {
                last_claim_woken = Some(wake_key);
                if let Some(wake) = &updates.wake {
                    wake.notify_one();
                }
            }
            tracing::warn!(
                min_version = ?claim.min_worker_version,
                current = crate::status::APP_VERSION,
                "coordinator requires a newer worker version before assigning jobs"
            );
        } else {
            ctx.status.set_update_required(None);
            last_claim_woken = None;
        }
        apply_recommended(&ctx, &claim.recommended_limits);
        let Some(a) = claim.assignment else {
            ctx.nntp_pool.close_all().await;
            if let Some(shared) = &mut shared {
                shared.withdraw(&ctx, &client).await;
            }
            let wait = Duration::from_secs(claim.retry_after_secs)
                .clamp(timing.idle_poll, timing.max_idle_poll);
            let _parked = ParkGuard::enter(&updates.parked);
            sleep_or_stop(wait, &stop).await;
            continue;
        };
        tracing::info!(job = %a.job_id, attempt = a.attempt, "assignment received");
        let mut control = TransferControl::new();
        if let Some(grant) = &shared_grant {
            control = control.with_upload_lease(grant.deadline.clone(), grant.lost.clone());
        }
        let observer = Arc::new(RunObserver::default());
        if let Some(c) = &current {
            *c.lock().await = Some(Arc::clone(&observer));
        }
        let stop_reason = Arc::new(std::sync::Mutex::new(None::<proto::StopReason>));
        let hb = spawn_heartbeats(
            Arc::clone(&client),
            a.clone(),
            Arc::clone(&observer),
            control.clone(),
            Arc::clone(&stop_reason),
            timing,
            stop.clone(),
            Arc::clone(&ctx.status),
        );
        if ctx.config.par2.is_enabled() && !claim.accepts_par2_companions {
            tracing::info!(
                job = %a.job_id,
                "coordinator does not advertise PAR2 companion support; disabling PAR2 for this assignment"
            );
        }
        let dup_checker: Arc<dyn crate::runner::DuplicateChecker> =
            Arc::new(CoordinatorDuplicateChecker {
                client: Arc::clone(&client),
                job_id: a.job_id.clone(),
                assignment_id: a.assignment_id.clone(),
                lease_token: a.lease_token.clone(),
                control: control.clone(),
                stop_reason: Arc::clone(&stop_reason),
            });
        let result = ctx
            .run_link_with_options(
                &a.link,
                &control,
                Some(Arc::clone(&observer)),
                5,
                claim.accepts_par2_companions,
                Some((&a.job_id, a.replica_generation)),
                Some(dup_checker),
                shared_grant.as_ref().map(|grant| grant.connections),
            )
            .await;
        let shared_lost = shared_grant.as_ref().is_some_and(|grant| grant.is_lost());
        if shared_lost && result.is_err() {
            tracing::warn!(job = %a.job_id, "shared upload grant lost; releasing assignment");
            let req = proto::ReleaseAssignmentRequest {
                assignment_id: a.assignment_id.clone(),
                lease_token: a.lease_token.clone(),
            };
            match tokio::time::timeout(
                Duration::from_secs(5),
                client.release_shared_upload_assignment(&req),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!(%error, "could not release shared upload assignment")
                }
                Err(_) => tracing::debug!("shared upload assignment release timed out"),
            }
        }
        hb.abort();
        ctx.status.set_lease(None);
        let reason = *stop_reason.lock().unwrap();
        let outcome: Result<(), WorkerError> = match result {
            Ok(r) => {
                let req = proto::CompleteRequest {
                    assignment_id: a.assignment_id.clone(),
                    lease_token: a.lease_token.clone(),
                    nzb_xml: r.nzb_xml,
                    files: r
                        .outcome
                        .files
                        .iter()
                        .map(|f| proto::CompletedFile {
                            original_name: f.record.original_name.clone(),
                            publish_name: f.record.publish_name.clone(),
                            size: f.record.size,
                            sha256: f.record.sha256.clone().unwrap_or_default(),
                            sample_hash: f.record.sample_hash.clone(),
                            original_path: f.record.original_path.clone(),
                            media_info: f.media_info.as_ref().map(|m| proto::FileMediaInfo {
                                width: m.width,
                                height: m.height,
                                video_codec: m.video_codec.clone(),
                                hdr_format: m.hdr_format.clone(),
                                audio: m
                                    .audio
                                    .iter()
                                    .map(|a| proto::AudioStreamInfo {
                                        codec: a.codec.clone(),
                                        channels: a.channels,
                                        language: a.language.clone(),
                                    })
                                    .collect(),
                                subtitles: m
                                    .subtitles
                                    .iter()
                                    .map(|s| proto::SubtitleStreamInfo {
                                        language: s.language.clone(),
                                        forced: s.forced,
                                    })
                                    .collect(),
                                duration_secs: m.duration_secs,
                                container_title: m.container_title.clone(),
                                container_ext: m.container_ext.clone(),
                            }),
                        })
                        .collect(),
                    source_id: observer.source_id.lock().unwrap().clone(),
                    bytes_downloaded: observer.totals().bytes_downloaded,
                    bytes_uploaded: observer.totals().bytes_uploaded,
                    verification: None,
                };
                // Completion is idempotent on the coordinator: retry on network errors.
                let mut sent = false;
                for i in 0..5 {
                    match client.complete(&req).await {
                        Ok(()) => {
                            sent = true;
                            break;
                        }
                        Err(CoordError::Unauthorized) => break,
                        Err(e) => {
                            tracing::warn!(error = %e, "could not submit result yet");
                            if sleep_or_stop(timing.min_heartbeat * (i + 1), &stop).await {
                                break;
                            }
                        }
                    }
                }
                if !sent {
                    tracing::warn!(nzb = %r.nzb_path.display(), "result kept locally; coordinator did not accept it");
                }
                Ok(())
            }
            Err(_) if shared_lost => Ok(()),
            Err(e) => {
                let retryable = !e.is_account_problem() && !e.is_permanent();
                if reason.is_none() {
                    let _ = client
                        .fail(&proto::FailRequest {
                            assignment_id: a.assignment_id.clone(),
                            lease_token: a.lease_token.clone(),
                            error: reborn_core::redact(&e.to_string()),
                            retryable,
                        })
                        .await;
                }
                if e.is_account_problem() {
                    let _ = client
                        .status(
                            proto::WorkerStatus::ProviderRestricted,
                            Some(reborn_core::redact(&e.to_string())),
                        )
                        .await;
                    Err(e)
                } else {
                    if reason.is_none() && !stop.is_cancelled() {
                        tracing::warn!(error = %e, "job failed");
                    }
                    Ok(())
                }
            }
        };
        if let Some(c) = &current {
            *c.lock().await = None;
        }
        if outcome.is_err() {
            ctx.nntp_pool.close_all().await;
            if let Some(shared) = &mut shared {
                shared.withdraw(&ctx, &client).await;
            }
        }
        outcome?;
    }
}

struct CoordinatorDuplicateChecker {
    client: Arc<CoordinatorClient>,
    job_id: String,
    assignment_id: String,
    lease_token: String,
    control: TransferControl,
    stop_reason: Arc<std::sync::Mutex<Option<proto::StopReason>>>,
}

#[async_trait::async_trait]
impl crate::runner::DuplicateChecker for CoordinatorDuplicateChecker {
    async fn is_duplicate(&self, inputs: &[reborn_transfer::engine::FileInput]) -> bool {
        if inputs.is_empty() || self.control.is_cancelled() {
            return false;
        }
        // Phase 1: check exact sizes only (0 source bytes downloaded).
        let phase1 = proto::DuplicateCheckRequest {
            assignment_id: self.assignment_id.clone(),
            lease_token: self.lease_token.clone(),
            files: inputs
                .iter()
                .map(|f| proto::DuplicateCheckFile {
                    size: f.size,
                    sample_hash: None,
                })
                .collect(),
        };
        let resp = match self.client.check_duplicate(&phase1).await {
            Ok(Some(r)) => r,
            Ok(None) => return false,
            Err(e) => {
                tracing::debug!(job = %self.job_id, error = %e, "duplicate pre-check skipped");
                return false;
            }
        };
        if resp.status != proto::DuplicateStatus::NeedSamples {
            return false;
        }
        // Phase 2: read 3 x 64 KiB windows per file in parallel across files.
        let sample_futs = inputs.iter().map(|f| {
            crate::runner::compute_source_sample_hash(f.source.as_ref(), f.size, &self.control)
        });
        let samples = futures::future::join_all(sample_futs).await;
        let mut files = Vec::with_capacity(inputs.len());
        for (f, sample_opt) in inputs.iter().zip(samples) {
            let Some(sample_hash) = sample_opt else {
                return false;
            };
            files.push(proto::DuplicateCheckFile {
                size: f.size,
                sample_hash: Some(sample_hash),
            });
        }
        let phase2 = proto::DuplicateCheckRequest {
            assignment_id: self.assignment_id.clone(),
            lease_token: self.lease_token.clone(),
            files,
        };
        match self.client.check_duplicate(&phase2).await {
            Ok(Some(r)) if r.status == proto::DuplicateStatus::Reused => {
                tracing::info!(
                    job = %self.job_id,
                    "exact binary duplicate detected before upload; reusing existing NZB"
                );
                *self.stop_reason.lock().unwrap() = Some(proto::StopReason::AlreadyAvailable);
                self.control.cancel();
                true
            }
            _ => false,
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Refreshes the network figures shown to the user (queue, collaborators,
/// recommended version) and keeps the coordinator's copy of the nick up to
/// date. Failures are ignored: it is informational only.
fn spawn_overview_poller(
    client: Arc<CoordinatorClient>,
    status: Arc<crate::status::RuntimeStatus>,
    worker_id: Option<String>,
    every: Duration,
    wake_updater: Option<Arc<tokio::sync::Notify>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_woken_version: Option<String> = None;
        loop {
            if let Some(id) = &worker_id
                && let Err(e) = sync_nick(&client, &status, id).await
            {
                tracing::debug!(error = %e, "nick not shared yet");
            }
            match client.overview().await {
                Ok(n) => {
                    let newer_min = n
                        .min_worker_version
                        .as_deref()
                        .filter(|v| !proto::version_meets_minimum(crate::status::APP_VERSION, v));
                    let newer_latest = n
                        .latest_worker_version
                        .as_deref()
                        .filter(|v| proto::is_newer_version(v, crate::status::APP_VERSION));
                    let advertised = newer_min.or(newer_latest).map(str::to_string);
                    if let Some(ver) = &advertised
                        && last_woken_version.as_deref() != Some(ver.as_str())
                    {
                        last_woken_version = Some(ver.clone());
                        if let Some(wake) = &wake_updater {
                            wake.notify_one();
                        }
                    } else if advertised.is_none() {
                        last_woken_version = None;
                    }
                    status.set_network(n);
                }
                Err(e) => tracing::debug!(error = %e, "network overview unavailable"),
            }
            tokio::time::sleep(every).await;
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_heartbeats(
    client: Arc<CoordinatorClient>,
    a: proto::Assignment,
    observer: Arc<RunObserver>,
    control: TransferControl,
    reason: Arc<std::sync::Mutex<Option<proto::StopReason>>>,
    timing: LoopTiming,
    stop: CancellationToken,
    status: Arc<crate::status::RuntimeStatus>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        status.set_lease(Some(a.lease_expires_at));
        let interval = Duration::from_secs(a.heartbeat_interval_secs).max(timing.min_heartbeat);
        // Lease length as granted by the coordinator; the deadline is tracked
        // on the local monotonic clock (no comparison between machine clocks)
        // and measured from when each successful renewal was *sent*.
        let lease_len = Duration::from_secs((a.lease_expires_at - a.assigned_at).max(1) as u64);
        let margin = (lease_len / 10).max(Duration::from_secs(1));
        let mut deadline = std::time::Instant::now() + lease_len;
        let lose = |why: &str| {
            tracing::warn!(reason = why, "lease cannot be confirmed; stopping posts");
            *reason.lock().unwrap() = Some(proto::StopReason::LeaseLost);
            control.cancel();
        };
        let mut first_beat = true;
        loop {
            // Wake up for the next heartbeat, or early enough to stop safely.
            // Send the first heartbeat sooner so the coordinator learns the
            // resolved title and upload speed promptly even on small files.
            let wait = if first_beat {
                interval.min(Duration::from_secs(10))
            } else {
                interval
            };
            let until_unsafe = deadline
                .saturating_duration_since(std::time::Instant::now())
                .saturating_sub(margin);
            tokio::select! {
                _ = tokio::time::sleep(wait.min(until_unsafe)) => {}
                _ = stop.cancelled() => { control.cancel(); return; }
            }
            first_beat = false;
            let sent = std::time::Instant::now();
            let remaining = deadline
                .saturating_duration_since(sent)
                .saturating_sub(margin);
            if remaining.is_zero() {
                lose("deadline reached");
                return;
            }
            let t = observer.totals();
            // Once the link is resolved: its provider id (magnets) and file
            // names (any link; the coordinator shows the main one to the
            // other collaborators as the job's title).
            let source_id = observer.source_id.lock().unwrap().clone();
            let files: Vec<proto::ResolvedFile> = observer
                .files
                .lock()
                .unwrap()
                .iter()
                .map(|(n, s)| proto::ResolvedFile {
                    name: n.clone(),
                    size: *s,
                })
                .collect();
            let resolved = (source_id.is_some() || !files.is_empty())
                .then_some(proto::ResolvedInfo { source_id, files });
            let req = proto::HeartbeatRequest {
                assignment_id: a.assignment_id.clone(),
                lease_token: a.lease_token.clone(),
                progress: proto::ProgressReport {
                    bytes_total: t.total_bytes,
                    bytes_confirmed: t.bytes_confirmed,
                    bytes_downloaded: t.bytes_downloaded,
                    bytes_uploaded: t.bytes_uploaded,
                    segments_total: t.total_segments,
                    segments_confirmed: t.segments_confirmed,
                },
                resolved,
            };
            // A renewal must answer before the lease could expire.
            match client
                .heartbeat_within(&req, remaining.min(Duration::from_secs(30)))
                .await
            {
                Ok(r) if r.stop.is_some() => {
                    tracing::info!(reason = ?r.stop, "coordinator asked to stop; no further posts");
                    *reason.lock().unwrap() = r.stop;
                    control.cancel();
                    return;
                }
                // Renewals grant the same lease length from the server's
                // "now", which is after `sent`: a conservative local deadline.
                Ok(r) => {
                    deadline = sent + lease_len;
                    status.coordinator_ok();
                    status.set_lease(Some(r.lease_expires_at));
                }
                Err(CoordError::Unauthorized) => {
                    // Token revoked: the coordinator already released the job.
                    lose("worker credentials rejected");
                    return;
                }
                Err(e) => {
                    status.coordinator_failed();
                    if std::time::Instant::now() + interval + margin >= deadline {
                        lose(&e.to_string());
                        return;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinator_url_policy() {
        assert!(validate_url("https://coord.example.com").is_ok());
        assert!(validate_url("http://127.0.0.1:8080").is_ok());
        assert!(matches!(
            validate_url("http://coord.example.com"),
            Err(CoordError::Insecure)
        ));
        assert!(matches!(
            validate_url("http://192.168.1.10:8080"),
            Err(CoordError::Insecure)
        ));
        assert!(matches!(
            validate_url("https://u:p@coord.example.com"),
            Err(CoordError::BadUrl)
        ));
        assert!(matches!(validate_url("ftp://x"), Err(CoordError::Insecure)));
    }

    #[test]
    fn credential_persistence_error_redacts_bare_tokens() {
        let token = Secret::new("wkr_mock_sensitive");
        let backend_error = format!("could not save {}", token.expose());
        let error = recovery_error("worker-id", &token, backend_error).to_string();
        assert!(error.contains("worker-id"));
        assert!(error.contains("[REDACTED]"));
        assert!(!error.contains(token.expose()));
    }
}
