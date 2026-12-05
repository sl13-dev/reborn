//! Fingerprint the dedicated checker account and serve Omicron leases.

use crate::config::{UsenetProfile, write_private};
use crate::coordinated::CoordinatorClient;
use crate::runner::{WorkerContext, stable_id};
use reborn_protocol::{
    FINGERPRINT_MAX_AGE, ReplicaAssignment, ReplicaCapacity, ReplicaPoll, ReplicaReport,
    ReplicaResult, SpoolFingerprint, decode_replica,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, RwLock, RwLockReadGuard};
use tokio_util::sync::CancellationToken;

/// Wait after a failed poll or one to a coordinator that gives no hint.
const CHECK_POLL: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const CHECK_TIMEOUT: Duration = Duration::from_secs(118);

#[derive(Default)]
pub struct ReplicaRuntime {
    transfer: RwLock<()>,
    transfer_waiting: Notify,
    transfers_starting: AtomicUsize,
    // Settings saves and the background loop may discover fingerprints at
    // the same time. Only one probe or check may open sockets at a time.
    background: Mutex<()>,
}

struct StartingTransfer<'a>(&'a AtomicUsize);

impl Drop for StartingTransfer<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ReplicaRuntime {
    pub(crate) async fn begin_transfer(&self) -> RwLockReadGuard<'_, ()> {
        self.transfers_starting.fetch_add(1, Ordering::SeqCst);
        let _starting = StartingTransfer(&self.transfers_starting);
        self.transfer_waiting.notify_waiters();
        self.transfer.read().await
    }

    async fn use_account<T>(
        &self,
        shared: bool,
        wait: bool,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        let _background = self.background.lock().await;
        if !shared {
            return Some(work.await);
        }
        let transfer_waiting = self.transfer_waiting.notified();
        let _idle = if wait {
            self.transfer.write().await
        } else {
            self.transfer.try_write().ok()?
        };
        // The counter also covers a transfer whose notification was sent
        // just before this check started listening.
        if self.transfers_starting.load(Ordering::SeqCst) != 0 {
            return None;
        }
        tokio::select! {
            biased;
            _ = transfer_waiting => None,
            result = work => Some(result),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalFingerprint {
    signature: String,
    value: SpoolFingerprint,
}

fn signature(profile: &UsenetProfile) -> String {
    let identity = serde_json::to_string(profile).expect("serializable Usenet profile");
    stable_id(&["fingerprint", &identity])
}

fn path(ctx: &WorkerContext, name: &str) -> PathBuf {
    ctx.paths
        .data_dir
        .join("replica-fingerprints")
        .join(format!(
            "{}.json",
            stable_id(&["fingerprint-profile", name]),
        ))
}

fn load(ctx: &WorkerContext, profile: &UsenetProfile) -> Option<LocalFingerprint> {
    let saved: LocalFingerprint =
        serde_json::from_slice(&std::fs::read(path(ctx, &profile.name)).ok()?).ok()?;
    (saved.signature == signature(profile)).then_some(saved)
}

fn shared(ctx: &WorkerContext, profile: &UsenetProfile) -> bool {
    ctx.config
        .upload_profiles()
        .iter()
        .any(|p| p.same_account(profile))
        || (ctx.config.accepts_nzb_links()
            && ctx
                .config
                .source_profile()
                .is_some_and(|p| p.same_account(profile)))
}

fn fresh(at: i64, now: i64) -> bool {
    (now - FINGERPRINT_MAX_AGE + 1..=now + 300).contains(&at)
}

async fn probe(
    ctx: &WorkerContext,
    profile: &UsenetProfile,
    wait: bool,
    account_id: String,
) -> Option<LocalFingerprint> {
    let cfg = ctx.nntp_config(profile).ok()?;
    let is_shared = shared(ctx, profile);
    ctx.replica
        .use_account(is_shared, wait, async {
            if is_shared {
                // Release pooled upload sockets (even if port/TLS differ)
                // before opening a probe connection on the shared account.
                ctx.nntp_pool.close_all().await;
            }
            let value = tokio::time::timeout(
                PROBE_TIMEOUT,
                reborn_nntp::replica::fingerprint(&cfg, account_id),
            )
            .await
            .ok()?
            .ok()?;
            let cache = LocalFingerprint {
                signature: signature(profile),
                value,
            };
            let file = path(ctx, &profile.name);
            let encoded = serde_json::to_vec(&cache).ok()?;
            let _ = tokio::task::spawn_blocking(move || write_private(&file, &encoded)).await;
            Some(cache)
        })
        .await
        .flatten()
}

impl WorkerContext {
    /// Called by setup after the profile and credentials are saved. A probe
    /// failure is retried by the worker's regular discovery loop.
    pub async fn refresh_usenet_fingerprint(&self, name: &str) {
        if let Some(profile) = self.config.checker_profiles().find(|p| p.name == name) {
            let saved = load(self, profile);
            let id = saved.map_or_else(reborn_core::ids::random_name_id, |f| f.value.account_id);
            probe(self, profile, true, id).await;
        }
    }

    pub async fn refresh_missing_usenet_fingerprints(&self) {
        for profile in self.config.checker_profiles() {
            if load(self, profile)
                .is_none_or(|f| !fresh(f.value.measured_at, reborn_core::now_unix()))
            {
                self.refresh_usenet_fingerprint(&profile.name).await;
            }
        }
    }

    pub fn invalidate_usenet_fingerprint(&self, name: &str) {
        let _ = std::fs::remove_file(path(self, name));
    }
}

struct Account<'a> {
    profile: &'a UsenetProfile,
    fingerprint: Option<LocalFingerprint>,
    retry_at: Instant,
}

async fn run_task(
    ctx: &WorkerContext,
    account: &Account<'_>,
    job: &ReplicaAssignment,
) -> Option<ReplicaResult> {
    let cfg = ctx.nntp_config(account.profile).ok()?;
    let encoded = job.segments.clone();
    let segments = tokio::task::spawn_blocking(move || decode_replica(&encoded))
        .await
        .ok()?
        .ok()?;
    // The local budget is shorter than the lease and independent of clock
    // skew. Tokio drops every STAT and BODY socket when it cancels this future.
    let is_shared = shared(ctx, account.profile);
    let max_conns = account.profile.connections();
    ctx.replica
        .use_account(is_shared, false, async {
            if is_shared {
                // Release any warm upload sockets pooled for this same account
                // (even if profiles differ in port/TLS) before opening checker
                // connections.
                ctx.nntp_pool.close_all().await;
            }
            let check = reborn_nntp::replica::check(&cfg, segments, max_conns);
            tokio::time::timeout(CHECK_TIMEOUT, check).await.ok()?.ok()
        })
        .await
        .flatten()
}

pub(crate) async fn run(ctx: &WorkerContext, client: &CoordinatorClient, stop: &CancellationToken) {
    let mut accounts: Vec<_> = ctx
        .config
        .checker_profiles()
        .map(|profile| Account {
            profile,
            fingerprint: load(ctx, profile),
            retry_at: Instant::now(),
        })
        .collect();
    loop {
        if stop.is_cancelled() {
            return;
        }
        let now = reborn_core::now_unix();
        let mut poll = ReplicaPoll::default();
        for account in &mut accounts {
            if account
                .fingerprint
                .as_ref()
                .is_none_or(|f| !fresh(f.value.measured_at, now))
                && account.retry_at <= Instant::now()
            {
                let id = account
                    .fingerprint
                    .as_ref()
                    .map_or_else(reborn_core::ids::random_name_id, |f| {
                        f.value.account_id.clone()
                    });
                if !shared(ctx, account.profile) || ctx.replica.transfer.try_write().is_ok() {
                    if let Some(f) = probe(ctx, account.profile, false, id).await {
                        account.fingerprint = Some(f);
                    } else {
                        account.retry_at = Instant::now() + Duration::from_secs(60);
                    }
                }
            }
            if let Some(f) = &account.fingerprint
                && fresh(f.value.measured_at, reborn_core::now_unix())
            {
                poll.fingerprints.push(f.value.clone());
                if account.retry_at <= Instant::now()
                    && (!shared(ctx, account.profile) || ctx.replica.transfer.try_write().is_ok())
                {
                    poll.ready.push(ReplicaCapacity {
                        account_id: f.value.account_id.clone(),
                        connections: account.profile.connections().min(4) as u8,
                    });
                }
            }
        }
        let (assignment, next_poll) = tokio::select! {
            _ = stop.cancelled() => return,
            r = client.replica_poll(&poll) => match r {
                Ok(r) => (r.assignment, r.next_poll_secs),
                Err(_) => (None, None),
            },
        };
        if let Some(job) = assignment {
            let mut result = None;
            if let Some(account) = accounts.iter_mut().find(|a| {
                a.fingerprint
                    .as_ref()
                    .is_some_and(|f| f.value.account_id == job.account_id)
            }) {
                result = tokio::select! {
                    _ = stop.cancelled() => None,
                    r = run_task(ctx, account, &job) => r,
                };
                if result.is_none() {
                    account.retry_at = Instant::now() + CHECK_POLL;
                }
            }
            let report = ReplicaReport {
                task_id: job.task_id,
                lease_token: job.lease_token,
                result,
            };
            let _ =
                tokio::time::timeout(Duration::from_secs(5), client.replica_report(&report)).await;
            continue;
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(poll_wait(next_poll)) => {}
        }
    }
}

/// Wait before the next poll: the coordinator's hint (bounded) with ±10 %
/// jitter so workers do not poll in lockstep.
fn poll_wait(hint: Option<u32>) -> Duration {
    use reborn_protocol::{REPLICA_POLL_MAX_SECS, REPLICA_POLL_MIN_SECS};
    let base = hint.map_or(CHECK_POLL, |s| {
        Duration::from_secs(u64::from(
            s.clamp(REPLICA_POLL_MIN_SECS, REPLICA_POLL_MAX_SECS),
        ))
    });
    // Sub-second clock noise is enough to spread workers out.
    let noise = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    // 0.9 ..= 1.1
    let factor = 0.9 + f64::from(noise % 1_000_001) / 1_000_000.0 * 0.2;
    base.mul_f64(factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_waits_follow_the_coordinator_hint_with_jitter() {
        let secs = |h| poll_wait(h).as_secs_f64();
        for _ in 0..50 {
            assert!(
                (18.0..=22.0).contains(&secs(Some(5))),
                "raised to the minimum"
            );
            assert!((108.0..=132.0).contains(&secs(Some(120))));
            assert!((270.0..=330.0).contains(&secs(Some(10_000))), "capped");
            assert!(
                (54.0..=66.0).contains(&secs(None)),
                "old coordinator or error"
            );
        }
    }
    use crate::{Paths, WorkerConfig, config::UsenetRole, secrets::MemorySecretStore};
    use reborn_core::ByteSize;
    use reborn_protocol::{ReplicaSegment, encode_replica, pack_replica};
    use reborn_testkit::nntp_server::{MockNntp, MockNntpConfig};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    fn profile(mock: &MockNntp, name: &str, role: UsenetRole) -> UsenetProfile {
        UsenetProfile {
            name: name.into(),
            host: "127.0.0.1".into(),
            port: mock.addr.port(),
            tls: false,
            username: None,
            max_connections: 9,
            usage_percent: 100,
            newsgroups: vec!["alt.binaries.test".into()],
            segment_size: ByteSize(100_000),
            ca_pem: None,
            role: Some(role),
        }
    }

    #[tokio::test]
    async fn group_cache_and_poll_contain_only_numeric_fingerprint_and_opaque_id() {
        let mock = MockNntp::start(MockNntpConfig {
            credentials: Some(("private-worker-username".into(), "fixture-password".into())),
            group_high: HashMap::from([
                ("alt.binaries.boneless".into(), 36_851_580),
                ("alt.binaries.test".into(), 28_467_488_505),
            ]),
            ..Default::default()
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let mut p = profile(&mock, "private-account-name", UsenetRole::Checker);
        p.username = Some("private-worker-username".into());
        let cfg = WorkerConfig {
            usenet_profiles: vec![p.clone()],
            ..Default::default()
        };
        let secrets = MemorySecretStore::default();
        use crate::secrets::{SecretStore, names};
        secrets
            .set(
                &names::usenet_password(&p.name),
                &reborn_core::Secret::new("fixture-password"),
            )
            .unwrap();
        let ctx = WorkerContext::open(Paths::under(dir.path()), cfg, Arc::new(secrets)).unwrap();
        ctx.refresh_usenet_fingerprint(&p.name).await;
        let f = load(&ctx, &p).unwrap().value;
        assert_eq!(f.high, [Some(36_851_580), None, Some(28_467_488_505)]);
        assert!(!f.known_highwinds);
        assert_eq!(mock.state.group_commands.load(Ordering::Relaxed), 3);
        assert_eq!(mock.state.connections_total.load(Ordering::Relaxed), 1);
        let json = serde_json::to_value(ReplicaPoll {
            fingerprints: vec![f.clone()],
            ready: vec![ReplicaCapacity {
                account_id: f.account_id.clone(),
                connections: 4,
            }],
        })
        .unwrap();
        assert_eq!(
            json["fingerprints"][0],
            serde_json::json!({
                "account_id": f.account_id, "measured_at": f.measured_at, "high": f.high, "known_highwinds": false,
            })
        );
        let wire = json.to_string();
        for secret in [
            p.host.as_str(),
            p.name.as_str(),
            p.username.as_deref().unwrap(),
            "fixture-password",
        ] {
            assert!(!wire.contains(secret));
        }
    }

    #[tokio::test]
    async fn checks_yield_shared_accounts_to_transfers_and_can_use_a_separate_account() {
        let cfg = MockNntpConfig {
            credentials: None,
            ..Default::default()
        };
        let upload = MockNntp::start(cfg.clone()).await;
        let dedicated = MockNntp::start(cfg).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = WorkerConfig {
            source: Some(crate::config::SourceKind::Alldebrid),
            usenet_profiles: vec![
                profile(&upload, "upload", UsenetRole::Upload),
                profile(&dedicated, "replica", UsenetRole::Checker),
            ],
            ..Default::default()
        };
        let ctx = WorkerContext::open(
            Paths::under(dir.path()),
            cfg,
            Arc::new(MemorySecretStore::default()),
        )
        .unwrap();
        let segments = encode_replica(
            &pack_replica(&[ReplicaSegment {
                index: 0,
                message_id: "missing@mock.invalid".into(),
                body: None,
            }])
            .unwrap(),
        );
        let lease = ReplicaAssignment {
            task_id: 1,
            account_id: "opaque".into(),
            lease_token: String::new(),
            lease_expires_at: 150,
            segments,
        };
        let accounts: Vec<_> = ctx
            .config
            .usenet_profiles
            .iter()
            .map(|profile| Account {
                profile,
                fingerprint: None,
                retry_at: Instant::now(),
            })
            .collect();

        let transfer = ctx.replica.begin_transfer().await;
        assert!(run_task(&ctx, &accounts[0], &lease).await.is_none());
        let checked = run_task(&ctx, &accounts[1], &lease).await.unwrap();
        assert_eq!(checked.missing, vec![0]);
        assert_eq!(upload.state.connections_total.load(Ordering::Relaxed), 0);
        assert_eq!(dedicated.state.stat_commands.load(Ordering::Relaxed), 1);
        drop(transfer);

        let long_check = ctx
            .replica
            .use_account(true, false, std::future::pending::<()>());
        let new_transfer = async {
            tokio::task::yield_now().await;
            ctx.replica.begin_transfer().await
        };
        let (cancelled, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(long_check, new_transfer)
        })
        .await
        .unwrap();
        assert!(cancelled.is_none());
    }

    #[tokio::test]
    async fn fingerprinting_ignores_transfer_accounts_and_only_probes_checker() {
        let transfer = MockNntp::start(MockNntpConfig {
            credentials: None,
            group_high: HashMap::from([
                ("alt.binaries.boneless".into(), 36_851_580),
                ("alt.binaries.test".into(), 28_467_488_505),
            ]),
            ..Default::default()
        })
        .await;
        let checker = MockNntp::start(MockNntpConfig {
            credentials: None,
            greeting: 201,
            posting_allowed: false,
            group_high: HashMap::from([
                ("alt.binaries.boneless".into(), 36_851_580),
                ("alt.binaries.test".into(), 28_467_488_505),
            ]),
            ..Default::default()
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let upload_p = profile(&transfer, "upload", UsenetRole::Upload);
        let download_p = profile(&transfer, "download", UsenetRole::Download);
        let both_p = profile(&transfer, "both", UsenetRole::Both);
        let checker_p = profile(&checker, "comprobador", UsenetRole::Checker);
        let cfg = WorkerConfig {
            usenet_profiles: vec![
                upload_p.clone(),
                download_p.clone(),
                both_p.clone(),
                checker_p.clone(),
            ],
            active_usenet_profile: Some("upload".into()),
            source_usenet_profile: Some("download".into()),
            ..Default::default()
        };
        let ctx = WorkerContext::open(
            Paths::under(dir.path()),
            cfg,
            Arc::new(MemorySecretStore::default()),
        )
        .unwrap();

        ctx.refresh_missing_usenet_fingerprints().await;
        assert_eq!(transfer.state.connections_total.load(Ordering::Relaxed), 0);
        assert_eq!(transfer.state.group_commands.load(Ordering::Relaxed), 0);
        assert!(load(&ctx, &upload_p).is_none());
        assert!(load(&ctx, &download_p).is_none());
        assert!(load(&ctx, &both_p).is_none());
        assert_eq!(checker.state.group_commands.load(Ordering::Relaxed), 3);
        assert!(load(&ctx, &checker_p).is_some());
    }
}
