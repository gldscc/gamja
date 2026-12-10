#![forbid(unsafe_code)]
//! Process-wide retention fence ordering WORM lock seals against retention-gated deletions.
//!
//! A WORM lock becomes protective at the instant its `worm_lock/` record commits. A deletion that
//! decided "unprotected" from an earlier lock listing would otherwise race that commit and remove
//! a live namespace entry the new lock protects. Every seal therefore commits under the exclusive
//! side of this fence, while a retention-gated deleter (background ILM expiration) holds the shared
//! side across *both* its current-lock read and its version-conditioned delete commits. Each seal
//! is thereby ordered wholly before (the deleter observes the lock and keeps the entry) or wholly
//! after (the entry was already gone when protection began) every gated deletion batch.
//!
//! Lock ordering: the fence is the outermost WORM lock. Seals acquire it BEFORE
//! [`super::commit::lock_worm_id`] and the branch catalog/overlay guards; deleters acquire it
//! before any object approval barrier and never re-enter it while holding it.

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

static RETENTION_FENCE: RwLock<()> = RwLock::new(());

/// Shared side of the WORM retention fence held by a retention-gated deletion batch.
///
/// While alive, no WORM lock can be sealed, so a lock listing read under this guard stays the
/// current retention decision for every delete committed before the guard drops.
#[must_use = "the retention decision is only current while the fence is held"]
pub struct WormRetentionFence {
    _shared: RwLockReadGuard<'static, ()>,
}

impl WormRetentionFence {
    /// Block until no WORM seal is committing, then hold seals off until the guard drops.
    ///
    /// The caller must not already hold a `WormRetentionFence` on this thread and must not seal a
    /// WORM lock while holding one (the seal would wait on its own guard).
    pub fn enter() -> Self {
        Self {
            _shared: RETENTION_FENCE.read(),
        }
    }
}

/// Exclusive side held by [`super::WormLockStore::seal_worm_snapshot`] across lock commit.
pub(super) fn exclusive_seal() -> RwLockWriteGuard<'static, ()> {
    RETENTION_FENCE.write()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Pool, SealWormSnapshotReq};
    use contracts::security_shield::WormLockTarget;
    use model::Result;
    use std::{sync::mpsc, time::Duration};
    use volume::Limits;

    fn seal_req(lock_id: &str) -> SealWormSnapshotReq {
        SealWormSnapshotReq {
            lock_id: lock_id.into(),
            target: WormLockTarget {
                scope: "bucket:fence".into(),
                snapshot_id: format!("snap-{lock_id}"),
                branch_id: None,
                base_generation: 1,
                principal_id: "user:alice".into(),
                reason: "retention fence ordering".into(),
            },
            sealed_at_ms: 10_000,
            retain_secs: 3600,
            sealed_by: "controller".into(),
            objects: Vec::new(),
            pinned_receipts: Vec::new(),
        }
    }

    #[test]
    fn seal_cannot_commit_while_a_retention_gated_deleter_holds_the_fence() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(dir.path().join("fence.img"), 32 << 20, Limits::default())?;
        let worm = pool.worm_lock_store();

        let shared = WormRetentionFence::enter();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| -> Result<()> {
            let worm = &worm;
            scope.spawn(move || {
                let _ = done_tx.send(worm.seal_worm_snapshot(&seal_req("worm-fence-1")));
            });
            // The seal must not commit while the deleter's retention decision is outstanding.
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "seal committed while a retention-gated deletion batch held the fence"
            );
            assert!(worm.list_worm_locks()?.is_empty());
            drop(shared);
            let sealed = done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("seal must proceed once the deleter releases the fence")?;
            assert_eq!(sealed.lock_id, "worm-fence-1");
            Ok(())
        })?;
        assert_eq!(worm.list_worm_locks()?.len(), 1);

        // A deleter entering after the seal observes the committed lock.
        let _shared = WormRetentionFence::enter();
        assert_eq!(worm.list_worm_locks()?[0].lock_id, "worm-fence-1");
        Ok(())
    }
}
