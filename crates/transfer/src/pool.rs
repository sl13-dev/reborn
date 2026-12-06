//! Reusable pool of authenticated NNTP posting connections.
//!
//! Within a multi-file job or a file with PAR 2.0 recovery volumes, opening
//! and authenticating a fresh set of TLS connections (plus staggering them)
//! for every volume wastes seconds of handshakes on every volume. [`PostPool`]
//! holds healthy, idle connections keyed by account configuration so the next
//! volume or file can resume posting immediately at full concurrency.

use reborn_nntp::{NntpConfig, NntpConnection};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default idle lifetime of a pooled NNTP connection before it is discarded.
pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(60);

/// Maximum time spent sending `QUIT` to an idle connection while draining.
const QUIT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    tls: bool,
    allow_insecure_plaintext: bool,
    username: Option<String>,
    ca_pem: Option<String>,
}

impl PoolKey {
    fn from_cfg(cfg: &NntpConfig) -> Self {
        Self {
            host: cfg.host.to_ascii_lowercase(),
            port: cfg.port,
            tls: cfg.tls,
            allow_insecure_plaintext: cfg.allow_insecure_plaintext,
            username: cfg.username.clone(),
            ca_pem: cfg.ca_pem.clone(),
        }
    }
}

struct Entry {
    conn: NntpConnection,
    returned_at: Instant,
}

/// Thread-safe pool of authenticated NNTP posting connections.
pub struct PostPool {
    idle_ttl: Duration,
    idle: Mutex<HashMap<PoolKey, Vec<Entry>>>,
}

impl Default for PostPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PostPool {
    pub fn new() -> Self {
        Self::with_idle_ttl(DEFAULT_IDLE_TTL)
    }

    pub fn with_idle_ttl(idle_ttl: Duration) -> Self {
        Self {
            idle_ttl,
            idle: Mutex::new(HashMap::new()),
        }
    }

    /// Takes the most recently returned live connection for `cfg`, discarding
    /// any entries whose idle TTL has elapsed.
    pub fn take(&self, cfg: &NntpConfig) -> Option<NntpConnection> {
        let key = PoolKey::from_cfg(cfg);
        let now = Instant::now();
        let mut expired = Vec::new();
        let conn = {
            let mut map = self.idle.lock().unwrap();
            let mut found = None;
            if let Some(bucket) = map.get_mut(&key) {
                while let Some(entry) = bucket.pop() {
                    if now.duration_since(entry.returned_at) <= self.idle_ttl {
                        found = Some(entry.conn);
                        break;
                    }
                    expired.push(entry.conn);
                }
                if bucket.is_empty() {
                    map.remove(&key);
                }
            }
            found
        };
        // Drop expired sockets outside the mutex.
        drop(expired);
        conn
    }

    /// Returns a healthy connection to the pool for `cfg` if fewer than
    /// `max_per_account` connections are already idle for it. Otherwise returns
    /// `Some(conn)` so the caller can close it politely with `QUIT`.
    pub fn put(
        &self,
        cfg: &NntpConfig,
        conn: NntpConnection,
        max_per_account: usize,
    ) -> Option<NntpConnection> {
        if max_per_account == 0 || self.idle_ttl.is_zero() {
            return Some(conn);
        }
        let key = PoolKey::from_cfg(cfg);
        let now = Instant::now();
        let mut expired = Vec::new();
        let excess = {
            let mut map = self.idle.lock().unwrap();
            let bucket = map.entry(key).or_default();
            let mut i = 0;
            while i < bucket.len() {
                if now.duration_since(bucket[i].returned_at) > self.idle_ttl {
                    expired.push(bucket.swap_remove(i).conn);
                } else {
                    i += 1;
                }
            }
            if bucket.len() < max_per_account {
                bucket.push(Entry {
                    conn,
                    returned_at: now,
                });
                None
            } else {
                Some(conn)
            }
        };
        drop(expired);
        excess
    }

    /// Number of connections currently waiting in the pool across all accounts.
    pub fn idle_count(&self) -> usize {
        self.idle.lock().unwrap().values().map(Vec::len).sum()
    }

    /// Politely closes every pooled connection concurrently with `QUIT`.
    pub async fn drain(&self) {
        let drained = {
            let mut map = self.idle.lock().unwrap();
            std::mem::take(&mut *map)
        };
        let futs = drained.into_values().flatten().map(|entry| async move {
            let _ = tokio::time::timeout(QUIT_TIMEOUT, entry.conn.quit()).await;
        });
        futures::future::join_all(futs).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reborn_core::Secret;
    use reborn_testkit::nntp_server::{MockNntp, MockNntpConfig};
    use std::sync::atomic::Ordering;

    fn cfg(m: &MockNntp) -> NntpConfig {
        NntpConfig::new("127.0.0.1", m.addr.port(), false)
            .with_credentials("user", Secret::new("pass"))
    }

    #[tokio::test]
    async fn put_take_cap_and_drain() {
        let m = MockNntp::start(MockNntpConfig::default()).await;
        let c_cfg = cfg(&m);
        let pool = PostPool::new();

        let c1 = NntpConnection::connect(&c_cfg).await.unwrap();
        let c2 = NntpConnection::connect(&c_cfg).await.unwrap();
        assert!(pool.put(&c_cfg, c1, 1).is_none());
        assert_eq!(pool.idle_count(), 1);
        // Cap of 1 rejects the second connection and hands it back to caller.
        let excess = pool.put(&c_cfg, c2, 1).expect("cap enforced");
        excess.quit().await;
        assert_eq!(pool.idle_count(), 1);

        // Key isolation: different username misses the pool.
        let other = NntpConfig::new("127.0.0.1", m.addr.port(), false)
            .with_credentials("other", Secret::new("pass"));
        assert!(pool.take(&other).is_none());
        assert_eq!(pool.idle_count(), 1);

        // Matching config hits the pool and returns the live socket.
        let reused = pool.take(&c_cfg).expect("pooled connection");
        assert_eq!(pool.idle_count(), 0);
        assert!(pool.put(&c_cfg, reused, 1).is_none());

        pool.drain().await;
        assert_eq!(pool.idle_count(), 0);
        // Allow the mock server task a moment to observe QUIT.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(m.state.connections_active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn expired_connections_are_discarded_on_take() {
        let m = MockNntp::start(MockNntpConfig::default()).await;
        let c_cfg = cfg(&m);
        let pool = PostPool::with_idle_ttl(Duration::from_millis(25));

        let c1 = NntpConnection::connect(&c_cfg).await.unwrap();
        assert!(pool.put(&c_cfg, c1, 4).is_none());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(pool.take(&c_cfg).is_none());
        assert_eq!(pool.idle_count(), 0);
    }
}
