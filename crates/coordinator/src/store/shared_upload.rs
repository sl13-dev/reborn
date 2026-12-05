//! Coordinates shares of an explicitly shared posting account. A lower
//! target never frees a grant until the worker has closed its sockets.

use super::{Store, StoreError};
use reborn_protocol::{SHARED_UPLOAD_LEASE_SECS, SharedUploadGrant, SharedUploadRequest};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

impl Store {
    pub fn shared_upload(
        &self,
        worker: &str,
        req: &SharedUploadRequest,
        now: i64,
    ) -> Result<SharedUploadGrant, StoreError> {
        if !reborn_protocol::valid_upload_group(&req.group)
            || !reborn_protocol::valid_upload_group(&req.session)
            || req.generation == 0
            || !(1..=100).contains(&req.account_connections)
            || req.local_connections > req.account_connections
            || (req.local_connections == 0 && !req.released)
            || (req.released && !req.resize)
        {
            return Err(StoreError::Invalid("invalid shared upload request".into()));
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM shared_upload_grants WHERE expires_at <= ?1",
            [now],
        )?;
        let existing: Option<(String, String, u16, u32)> = tx.query_row(
            "SELECT group_id, session_id, connections, generation FROM shared_upload_grants WHERE worker_id = ?1",
            [worker], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).optional()?;
        let valid_generation = match &existing {
            Some((_, _, _, generation)) if req.resize => req.generation > *generation,
            Some((_, _, _, generation)) => req.generation == *generation,
            None => req.resize,
        };
        if !valid_generation
            || existing.as_ref().is_some_and(|(group, session, _, _)| {
                group != &req.group || session != &req.session
            })
        {
            return Err(StoreError::LeaseInvalid);
        }
        if req.local_connections == 0 {
            tx.execute(
                "DELETE FROM shared_upload_grants WHERE worker_id = ?1",
                [worker],
            )?;
            tx.commit()?;
            return Ok(SharedUploadGrant {
                connections: 0,
                target: 0,
            });
        }
        let inconsistent: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_upload_grants WHERE group_id = ?1 AND account_connections <> ?2)",
            params![req.group, req.account_connections], |r| r.get(0),
        )?;
        if inconsistent {
            return Err(StoreError::Invalid(
                "workers in a shared upload group must use the same account limit".into(),
            ));
        }
        let held = if req.released {
            0
        } else {
            existing.as_ref().map_or(0, |row| row.2)
        };
        if held > req.local_connections {
            return Err(StoreError::LeaseInvalid);
        }
        tx.execute(
            "INSERT INTO shared_upload_grants (worker_id, group_id, session_id, generation,
                 account_connections, local_connections, connections, served_at, expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(worker_id) DO UPDATE SET generation=excluded.generation, local_connections=excluded.local_connections,
                 connections=excluded.connections, expires_at=excluded.expires_at",
            params![
                worker,
                req.group,
                req.session,
                req.generation,
                req.account_connections,
                req.local_connections,
                held,
                i64::MIN,
                now.saturating_add(SHARED_UPLOAD_LEASE_SECS as i64)
            ],
        )?;
        let peers = {
            let mut query = tx.prepare("SELECT worker_id, local_connections, connections FROM shared_upload_grants WHERE group_id = ?1 ORDER BY served_at, worker_id")?;
            query
                .query_map([&req.group], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u16>(1)?,
                        r.get::<_, u16>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        let caps: Vec<_> = peers.iter().map(|(_, cap, _)| *cap).collect();
        let targets = fair_shares(&caps, req.account_connections);
        let target = peers
            .iter()
            .zip(targets)
            .find_map(|((id, _, _), target)| (id == worker).then_some(target))
            .unwrap_or(0);
        let used: u32 = peers
            .iter()
            .map(|(_, _, connections)| u32::from(*connections))
            .sum();
        let free = u32::from(req.account_connections).saturating_sub(used) as u16;
        let connections = if req.resize {
            held + free.min(target.saturating_sub(held))
        } else {
            held
        };
        tx.execute(
            "UPDATE shared_upload_grants SET connections=?2, served_at=CASE WHEN ?3 THEN ?4 ELSE served_at END WHERE worker_id=?1",
            params![worker, connections, existing.as_ref().is_none_or(|row| row.2 == 0) && connections > 0, now],
        )?;
        tx.commit()?;
        Ok(SharedUploadGrant {
            connections,
            target,
        })
    }
}

fn fair_shares(caps: &[u16], mut available: u16) -> Vec<u16> {
    let mut shares = vec![0; caps.len()];
    for level in 0..caps.iter().copied().max().unwrap_or(0) {
        for (share, cap) in shares.iter_mut().zip(caps) {
            if available == 0 {
                return shares;
            }
            if *cap > level {
                *share += 1;
                available -= 1;
            }
        }
    }
    shares
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(store: &Store, name: &str) -> String {
        let token = store.create_enrollment_token(name, 1000, 0).unwrap();
        store
            .register_worker(&token, name, "test", "0.1.18", 0)
            .unwrap()
            .0
    }

    fn request() -> SharedUploadRequest {
        SharedUploadRequest {
            group: "a".repeat(32),
            session: "b".repeat(32),
            generation: 1,
            account_connections: 20,
            local_connections: 20,
            resize: true,
            released: false,
        }
    }

    #[test]
    fn assigns_a_fair_share_only_after_the_previous_holder_drains() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("coord.db"), Default::default()).unwrap();
        let a = worker(&store, "a");
        let b = worker(&store, "b");
        let mut first = request();
        let mut second = SharedUploadRequest {
            session: "c".repeat(32),
            ..request()
        };
        assert_eq!(store.shared_upload(&a, &first, 1).unwrap().connections, 20);
        let waiting = store.shared_upload(&b, &second, 2).unwrap();
        assert_eq!((waiting.connections, waiting.target), (0, 10));
        first.resize = false;
        let renewal = store.shared_upload(&a, &first, 3).unwrap();
        assert_eq!((renewal.connections, renewal.target), (20, 10));
        first.released = true;
        first.resize = true;
        first.generation += 1;
        assert_eq!(store.shared_upload(&a, &first, 4).unwrap().connections, 10);
        second.generation += 1;
        assert_eq!(store.shared_upload(&b, &second, 5).unwrap().connections, 10);
        first.local_connections = 0;
        first.generation += 1;
        store.shared_upload(&a, &first, 6).unwrap();
        second.generation += 1;
        assert_eq!(store.shared_upload(&b, &second, 7).unwrap().connections, 20);
    }

    #[test]
    fn fences_other_sessions_and_only_reclaims_after_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("coord.db"), Default::default()).unwrap();
        let a = worker(&store, "a");
        let b = worker(&store, "b");
        let first = request();
        let mut second = SharedUploadRequest {
            session: "c".repeat(32),
            ..request()
        };
        store.shared_upload(&a, &first, 1).unwrap();
        assert!(matches!(
            store.shared_upload(&a, &second, 2),
            Err(StoreError::LeaseInvalid)
        ));
        assert_eq!(
            store.shared_upload(&b, &second, 119).unwrap().connections,
            0
        );
        second.generation += 1;
        assert_eq!(
            store.shared_upload(&b, &second, 121).unwrap().connections,
            20
        );
        let late = SharedUploadRequest {
            resize: false,
            ..first
        };
        assert!(matches!(
            store.shared_upload(&a, &late, 122),
            Err(StoreError::LeaseInvalid)
        ));
    }

    #[test]
    fn delayed_release_cannot_revoke_a_newer_grant() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("coord.db"), Default::default()).unwrap();
        let a = worker(&store, "a");
        let b = worker(&store, "b");
        let mut first = request();
        store.shared_upload(&a, &first, 1).unwrap();
        let old_release = SharedUploadRequest {
            generation: 2,
            local_connections: 0,
            released: true,
            ..first.clone()
        };
        first.generation = 3;
        assert_eq!(store.shared_upload(&a, &first, 3).unwrap().connections, 20);
        assert!(matches!(
            store.shared_upload(&a, &old_release, 4),
            Err(StoreError::LeaseInvalid)
        ));
        assert_eq!(
            store.shared_upload(&b, &request(), 5).unwrap().connections,
            0
        );
    }

    #[test]
    fn coordinator_restart_preserves_outstanding_grants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("coord.db");
        let store = Store::open(&path, Default::default()).unwrap();
        let a = worker(&store, "a");
        let b = worker(&store, "b");
        let mut first = request();
        assert_eq!(store.shared_upload(&a, &first, 1).unwrap().connections, 20);
        drop(store);

        let store = Store::open(&path, Default::default()).unwrap();
        assert_eq!(
            store.shared_upload(&b, &request(), 2).unwrap().connections,
            0
        );
        first.resize = false;
        let renewal = store.shared_upload(&a, &first, 3).unwrap();
        assert_eq!((renewal.connections, renewal.target), (20, 10));
    }

    #[test]
    fn unused_local_capacity_is_redistributed() {
        assert_eq!(fair_shares(&[4, 20, 20], 20), [4, 8, 8]);
        assert_eq!(fair_shares(&[3, 5], 30), [3, 5]);
        assert_eq!(fair_shares(&[3, 5, 6], 2), [1, 1, 0]);
    }
}
