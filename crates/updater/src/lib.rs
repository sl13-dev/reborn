//! Signed, atomic self-updater shared by CLI, Web, Desktop App and Coordinator.
//!
//! All components consume the same `latest.json` manifest published on GitHub
//! Releases (`sl13-dev/reborn`), verified with SHA-256 + Ed25519 (`ring`) and
//! fetched through `reborn_providers::net_guard` (SSRF protection).

pub mod crypto;
pub mod install;

use futures::StreamExt;
pub use install::{Component, InstallInfo, InstallStrategy, cleanup_old_binary};
use reborn_providers::net_guard::{NetPolicy, check_url, guarded_client};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Default release manifest published on GitHub Releases.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/sl13-dev/reborn/releases/latest/download/latest.json";

/// Optional build-time Ed25519 public key (hex, 64 chars).
/// Set `REBORN_UPDATE_PUBKEY` at compile time or runtime to enforce Ed25519 signatures.
pub const BUILTIN_PUBLIC_KEY_HEX: Option<&str> = option_env!("REBORN_UPDATE_PUBKEY");

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub pub_date: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub release_url: Option<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, TargetArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetArtifact {
    pub url: String,
    /// Lowercase hex SHA-256 of the downloadable file.
    pub sha256: String,
    /// Optional hex Ed25519 signature over `(target, version, sha256)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    ReadyToRestart,
    Restarting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub state: UpdateState,
    pub can_self_update: bool,
    pub cannot_update_reason: Option<String>,
    pub auto_update_enabled: bool,
    pub release_url: Option<String>,
    pub notes: Option<String>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub component: Component,
    pub current_version: String,
    pub manifest_url: String,
    pub public_key_hex: Option<String>,
    pub auto_update: bool,
    pub policy: NetPolicy,
    pub check_interval: Duration,
    /// Optional override for tests (instead of auto-detecting `current_exe`).
    pub install_override: Option<InstallInfo>,
}

fn resolve_public_key(env_key: Option<String>, builtin_key: Option<&str>) -> Option<String> {
    env_key.filter(|s| !s.trim().is_empty()).or_else(|| {
        builtin_key
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
    })
}

impl UpdaterConfig {
    pub fn for_component(component: Component, current_version: &str, auto_update: bool) -> Self {
        let manifest_url = std::env::var("REBORN_UPDATE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_string());
        let public_key_hex = resolve_public_key(
            std::env::var("REBORN_UPDATE_PUBKEY").ok(),
            BUILTIN_PUBLIC_KEY_HEX,
        );
        Self {
            component,
            current_version: current_version.to_string(),
            manifest_url,
            public_key_hex,
            auto_update,
            policy: NetPolicy::STRICT,
            check_interval: Duration::from_secs(6 * 3600),
            install_override: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("invalid URL: {0}")]
    Url(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("invalid manifest: {0}")]
    Manifest(String),
    #[error("no release artifact for target '{0}'")]
    NoTarget(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("cannot self-update: {0}")]
    Unsupported(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct InnerState {
    status: UpdateStatus,
    latest_manifest: Option<ReleaseManifest>,
    staged_path: Option<PathBuf>,
    staged_version: Option<String>,
}

pub struct Updater {
    cfg: UpdaterConfig,
    install: InstallInfo,
    http: reqwest::Client,
    inner: Mutex<InnerState>,
    op_lock: tokio::sync::Mutex<()>,
}

impl Updater {
    pub fn new(cfg: UpdaterConfig) -> Result<Self, UpdateError> {
        let install = cfg
            .install_override
            .clone()
            .unwrap_or_else(|| install::detect_install(cfg.component));
        let can_self_update = install.can_self_update();
        let cannot_update_reason = match &install.strategy {
            InstallStrategy::ReadOnly { reason } => Some(reason.clone()),
            _ => None,
        };
        let http = guarded_client(
            cfg.policy,
            &format!("reborn-updater/{}", cfg.current_version),
        )
        .map_err(|e| UpdateError::Network(reborn_core::redact(&e.to_string())))?;
        let status = UpdateStatus {
            current_version: cfg.current_version.clone(),
            latest_version: None,
            state: UpdateState::Idle,
            can_self_update,
            cannot_update_reason,
            auto_update_enabled: cfg.auto_update && can_self_update,
            release_url: None,
            notes: None,
            error: None,
            checked_at: None,
            downloaded_bytes: 0,
            total_bytes: None,
        };
        Ok(Self {
            cfg,
            install,
            http,
            inner: Mutex::new(InnerState {
                status,
                latest_manifest: None,
                staged_path: None,
                staged_version: None,
            }),
            op_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn install_info(&self) -> &InstallInfo {
        &self.install
    }

    pub fn status(&self) -> UpdateStatus {
        self.inner.lock().unwrap().status.clone()
    }

    pub fn set_auto_update(&self, enabled: bool) {
        let mut g = self.inner.lock().unwrap();
        g.status.auto_update_enabled = enabled && g.status.can_self_update;
    }

    /// Fetches `latest.json` and updates status. Safe to call concurrently.
    pub async fn check_now(&self) -> Result<UpdateStatus, UpdateError> {
        let _guard = self.op_lock.lock().await;
        self.check_locked().await
    }

    async fn check_locked(&self) -> Result<UpdateStatus, UpdateError> {
        {
            let mut g = self.inner.lock().unwrap();
            if matches!(
                g.status.state,
                UpdateState::Downloading | UpdateState::Restarting
            ) {
                return Ok(g.status.clone());
            }
            g.status.state = UpdateState::Checking;
            g.status.error = None;
        }

        match self.fetch_manifest().await {
            Ok(manifest) => {
                let newer =
                    reborn_protocol::is_newer_version(&manifest.version, &self.cfg.current_version);
                let mut g = self.inner.lock().unwrap();
                g.status.checked_at = Some(reborn_core::now_unix());
                g.status.latest_version = Some(manifest.version.clone());
                g.status.release_url = manifest.release_url.clone().or_else(|| {
                    Some(format!(
                        "https://github.com/sl13-dev/reborn/releases/tag/v{}",
                        manifest.version.trim_start_matches('v')
                    ))
                });
                g.status.notes = manifest.notes.clone();
                if newer {
                    let already_staged = g.staged_version.as_deref() == Some(&manifest.version)
                        && g.staged_path.as_ref().is_some_and(|p| p.exists());
                    g.status.state = if already_staged {
                        UpdateState::ReadyToRestart
                    } else {
                        UpdateState::Available
                    };
                } else {
                    g.status.state = UpdateState::UpToDate;
                }
                g.latest_manifest = Some(manifest);
                Ok(g.status.clone())
            }
            Err(e) => {
                let mut g = self.inner.lock().unwrap();
                g.status.checked_at = Some(reborn_core::now_unix());
                g.status.state = UpdateState::Error;
                g.status.error = Some(e.to_string());
                Err(e)
            }
        }
    }

    async fn fetch_manifest(&self) -> Result<ReleaseManifest, UpdateError> {
        let url =
            Url::parse(&self.cfg.manifest_url).map_err(|e| UpdateError::Url(e.to_string()))?;
        check_url(&url, self.cfg.policy).map_err(|e| UpdateError::Url(e.to_string()))?;
        let resp = self
            .http
            .get(url)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| UpdateError::Network(reborn_core::redact(&e.without_url().to_string())))?;
        if !resp.status().is_success() {
            return Err(UpdateError::Network(format!(
                "HTTP {}",
                resp.status().as_u16()
            )));
        }
        let mut bytes = Vec::with_capacity(4096);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                UpdateError::Network(reborn_core::redact(&e.without_url().to_string()))
            })?;
            if bytes.len() + chunk.len() > MAX_MANIFEST_BYTES {
                return Err(UpdateError::Manifest("manifest exceeds 256 KiB".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|e| UpdateError::Manifest(e.to_string()))
    }

    /// Downloads and cryptographically verifies the artifact into `stage_dir`,
    /// returning the staged path. Uses bounded-RAM streaming.
    pub async fn download_and_stage(&self) -> Result<PathBuf, UpdateError> {
        let _guard = self.op_lock.lock().await;
        self.download_and_stage_locked().await
    }

    async fn download_and_stage_locked(&self) -> Result<PathBuf, UpdateError> {
        if !self.install.can_self_update() {
            let reason = match &self.install.strategy {
                InstallStrategy::ReadOnly { reason } => reason.clone(),
                _ => "unsupported".into(),
            };
            return Err(UpdateError::Unsupported(reason));
        }

        let manifest = {
            let g = self.inner.lock().unwrap();
            g.latest_manifest.clone()
        };
        let manifest = match manifest {
            Some(m) => m,
            None => {
                self.check_locked().await?;
                self.inner
                    .lock()
                    .unwrap()
                    .latest_manifest
                    .clone()
                    .ok_or_else(|| UpdateError::Manifest("no manifest available".into()))?
            }
        };

        if !reborn_protocol::is_newer_version(&manifest.version, &self.cfg.current_version) {
            return Err(UpdateError::Unsupported("already up to date".into()));
        }

        // Reuse already verified staged binary for this version.
        {
            let g = self.inner.lock().unwrap();
            if g.staged_version.as_deref() == Some(&manifest.version)
                && let Some(p) = &g.staged_path
                && p.exists()
            {
                return Ok(p.clone());
            }
        }

        let artifact = manifest
            .targets
            .get(&self.install.target_key)
            .ok_or_else(|| UpdateError::NoTarget(self.install.target_key.clone()))?;

        // Verify signature metadata BEFORE downloading if a public key is configured.
        if let Some(pubkey) = &self.cfg.public_key_hex {
            let sig = artifact.signature.as_deref().ok_or_else(|| {
                UpdateError::Verification("release artifact is missing Ed25519 signature".into())
            })?;
            crypto::verify_artifact(
                pubkey,
                &self.install.target_key,
                &manifest.version,
                &artifact.sha256,
                sig,
            )
            .map_err(UpdateError::Verification)?;
        }

        let url = Url::parse(&artifact.url).map_err(|e| UpdateError::Url(e.to_string()))?;
        check_url(&url, self.cfg.policy).map_err(|e| UpdateError::Url(e.to_string()))?;

        {
            let mut g = self.inner.lock().unwrap();
            g.status.state = UpdateState::Downloading;
            g.status.downloaded_bytes = 0;
            g.status.total_bytes = None;
            g.status.error = None;
        }

        let ext = if cfg!(windows) { ".exe.new" } else { ".new" };
        let safe_ver: String = manifest
            .version
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        let staged_path = self.install.stage_dir.join(format!(
            ".reborn-update-{safe_ver}-{}{ext}",
            std::process::id()
        ));

        let res = self
            .stream_and_verify(&url, &artifact.sha256, &staged_path)
            .await;

        match res {
            Ok(()) => {
                let mut g = self.inner.lock().unwrap();
                g.staged_path = Some(staged_path.clone());
                g.staged_version = Some(manifest.version.clone());
                g.status.state = UpdateState::ReadyToRestart;
                Ok(staged_path)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&staged_path).await;
                let mut g = self.inner.lock().unwrap();
                g.status.state = UpdateState::Error;
                g.status.error = Some(e.to_string());
                Err(e)
            }
        }
    }

    async fn stream_and_verify(
        &self,
        url: &Url,
        expected_sha256: &str,
        dest: &Path,
    ) -> Result<(), UpdateError> {
        let resp = self
            .http
            .get(url.clone())
            .timeout(Duration::from_secs(300))
            .send()
            .await
            .map_err(|e| UpdateError::Network(reborn_core::redact(&e.without_url().to_string())))?;
        if !resp.status().is_success() {
            return Err(UpdateError::Network(format!(
                "HTTP {}",
                resp.status().as_u16()
            )));
        }
        let total = resp.content_length();
        if let Some(t) = total
            && t > MAX_BINARY_BYTES
        {
            return Err(UpdateError::Verification(
                "artifact exceeds 512 MiB limit".into(),
            ));
        }
        {
            let mut g = self.inner.lock().unwrap();
            g.status.total_bytes = total;
        }

        let mut file = tokio::fs::File::create(dest).await?;
        let mut hasher = sha2::Sha256::new();
        let mut downloaded = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                UpdateError::Network(reborn_core::redact(&e.without_url().to_string()))
            })?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > MAX_BINARY_BYTES {
                return Err(UpdateError::Verification(
                    "artifact exceeds 512 MiB limit".into(),
                ));
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
            let mut g = self.inner.lock().unwrap();
            g.status.downloaded_bytes = downloaded;
        }
        file.flush().await?;
        file.sync_all().await?;
        drop(file);

        let actual = data_encoding::HEXLOWER.encode(&hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
            return Err(UpdateError::Verification(format!(
                "SHA-256 mismatch (expected {}, got {actual})",
                expected_sha256.trim()
            )));
        }
        Ok(())
    }

    /// Downloads (if needed), verifies, replaces the binary, and restarts in place.
    pub async fn apply_and_restart_now(&self) -> Result<(), UpdateError> {
        let staged = self.download_and_stage().await?;
        {
            let mut g = self.inner.lock().unwrap();
            g.status.state = UpdateState::Restarting;
        }
        install::apply_and_restart(&self.install.strategy, &staged)?;
        Ok(())
    }

    /// Downloads and verifies now, then schedules the binary swap + restart
    /// after `delay` so an HTTP/IPC caller receives its `200 OK` response first.
    pub async fn prepare_and_schedule_restart(
        self: &Arc<Self>,
        delay: Duration,
    ) -> Result<UpdateStatus, UpdateError> {
        let staged = self.download_and_stage().await?;
        let status = {
            let mut g = self.inner.lock().unwrap();
            g.status.state = UpdateState::Restarting;
            g.status.clone()
        };
        let strategy = self.install.strategy.clone();
        let this = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Err(e) = install::apply_and_restart(&strategy, &staged) {
                tracing::error!(error = %e, "failed to apply update and restart");
                let mut g = this.inner.lock().unwrap();
                g.status.state = UpdateState::Error;
                g.status.error = Some(e.to_string());
            }
        });
        Ok(status)
    }

    /// Spawns the automatic background update loop.
    ///
    /// Checks shortly after startup and periodically with jitter. When an
    /// update is available and `auto_update_enabled`, downloads and verifies
    /// it in the background, waits until `is_idle()` returns `true` (never
    /// interrupting an active transfer), and restarts automatically.
    pub fn spawn_auto_loop<F>(
        self: &Arc<Self>,
        is_idle: F,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            install::cleanup_old_binary();
            // Short initial delay so startup stays fast and responsive.
            let initial_delay = Duration::from_secs(15);
            tokio::select! {
                _ = tokio::time::sleep(initial_delay) => {}
                _ = stop.cancelled() => return,
            }
            loop {
                let enabled = this.status().auto_update_enabled;
                if enabled {
                    match this.check_now().await {
                        Ok(st) if st.state == UpdateState::Available && st.can_self_update => {
                            tracing::info!(
                                current = %st.current_version,
                                latest = ?st.latest_version,
                                "downloading automatic update in background"
                            );
                            if let Ok(staged) = this.download_and_stage().await {
                                tracing::info!(
                                    latest = ?st.latest_version,
                                    "update verified; waiting for idle state to restart"
                                );
                                loop {
                                    if stop.is_cancelled() {
                                        return;
                                    }
                                    if !this.status().auto_update_enabled {
                                        break;
                                    }
                                    if is_idle() {
                                        tracing::info!(
                                            "worker idle; applying update and restarting"
                                        );
                                        {
                                            let mut g = this.inner.lock().unwrap();
                                            g.status.state = UpdateState::Restarting;
                                        }
                                        if let Err(e) = install::apply_and_restart(
                                            &this.install.strategy,
                                            &staged,
                                        ) {
                                            tracing::error!(error = %e, "auto-update restart failed");
                                            let mut g = this.inner.lock().unwrap();
                                            g.status.state = UpdateState::Error;
                                            g.status.error = Some(e.to_string());
                                        }
                                        break;
                                    }
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                                        _ = stop.cancelled() => return,
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::debug!(error = %e, "background update check failed");
                        }
                    }
                }
                // Deterministic-ish jitter (0..15 min) to avoid thundering herd.
                let jitter_secs = (u64::from(std::process::id()) * 37) % 900;
                let wait = this.cfg.check_interval + Duration::from_secs(jitter_secs);
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = stop.cancelled() => return,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};

    #[tokio::test]
    async fn full_signed_manifest_download_verify_and_stage() {
        let kp = crypto::generate_keypair().unwrap();
        let payload = b"#!/bin/sh\necho new-reborn-0.2.0\n".to_vec();
        let sha = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(&payload));
        let target_key = "linux-x86_64-cli";
        let sig =
            crypto::sign_artifact(&kp.private_key_pkcs8_hex, target_key, "0.2.0", &sha).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bin_url = format!("http://{addr}/bin");

        let mut targets = BTreeMap::new();
        targets.insert(
            target_key.to_string(),
            TargetArtifact {
                url: bin_url.clone(),
                sha256: sha.clone(),
                signature: Some(sig),
            },
        );
        let manifest = ReleaseManifest {
            version: "0.2.0".into(),
            pub_date: Some("2026-12-05T00:00:00Z".into()),
            notes: Some("Auto-update test".into()),
            release_url: Some("https://github.com/sl13-dev/reborn/releases/tag/v0.2.0".into()),
            targets,
        };
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let app = Router::new()
            .route(
                "/latest.json",
                get(move || async move { manifest_json.clone() }),
            )
            .route("/bin", get(move || async move { payload.clone() }));
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let target_bin = dir.path().join("reborn");
        std::fs::write(&target_bin, b"old-binary").unwrap();

        let updater = Updater::new(UpdaterConfig {
            component: Component::Cli,
            current_version: "0.1.14".into(),
            manifest_url: format!("http://{addr}/latest.json"),
            public_key_hex: Some(kp.public_key_hex.clone()),
            auto_update: true,
            policy: NetPolicy::LOCAL_TESTING,
            check_interval: Duration::from_secs(60),
            install_override: Some(InstallInfo {
                target_key: target_key.into(),
                strategy: InstallStrategy::ReplaceBinary {
                    target_path: target_bin.clone(),
                },
                stage_dir: dir.path().to_path_buf(),
            }),
        })
        .unwrap();

        let st = updater.check_now().await.unwrap();
        assert_eq!(st.state, UpdateState::Available);
        assert_eq!(st.latest_version.as_deref(), Some("0.2.0"));

        let staged = updater.download_and_stage().await.unwrap();
        assert_eq!(updater.status().state, UpdateState::ReadyToRestart);
        install::replace_binary_on_disk(&staged, &target_bin).unwrap();
        assert_eq!(
            std::fs::read(&target_bin).unwrap(),
            b"#!/bin/sh\necho new-reborn-0.2.0\n"
        );

        // Tampered signature must be rejected before touching disk.
        let other_kp = crypto::generate_keypair().unwrap();
        let bad_updater = Updater::new(UpdaterConfig {
            component: Component::Cli,
            current_version: "0.1.14".into(),
            manifest_url: format!("http://{addr}/latest.json"),
            public_key_hex: Some(other_kp.public_key_hex),
            auto_update: true,
            policy: NetPolicy::LOCAL_TESTING,
            check_interval: Duration::from_secs(60),
            install_override: Some(InstallInfo {
                target_key: target_key.into(),
                strategy: InstallStrategy::ReplaceBinary {
                    target_path: target_bin,
                },
                stage_dir: dir.path().to_path_buf(),
            }),
        })
        .unwrap();
        assert!(bad_updater.download_and_stage().await.is_err());

        srv.abort();
    }

    #[test]
    fn resolve_public_key_ignores_empty_or_whitespace_values() {
        assert_eq!(resolve_public_key(None, Some("")), None);
        assert_eq!(resolve_public_key(Some("  ".into()), Some(" \t ")), None);
        assert_eq!(
            resolve_public_key(Some("".into()), Some("abcd")),
            Some("abcd".into())
        );
        assert_eq!(
            resolve_public_key(Some("ef01".into()), Some("abcd")),
            Some("ef01".into())
        );
    }
}
