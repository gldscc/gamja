//! Deterministic concurrency & boundary regressions for epoch slot ownership during snapshot
//! admission retries (#760).
//!
//! All tests synchronize interleavings via `mpsc` channels (zero timing sleeps).

use super::{
    pins::{EpochSlot, PinHandle, RetireOutcome},
    *,
};
use crate::{Error, Result, budget::Limits, test_support::create_store};
use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const PRESSURE_PCT: u8 = 95;
const FUTURE_OFFSET: Duration = Duration::from_secs(400);

fn test_store(name: &str) -> Result<(tempfile::TempDir, Arc<Store>)> {
    let dir = tempfile::tempdir()?;
    let cap = 8 * (crate::format::DATA_START + 6 * crate::SEGMENT_BYTES);
    let store = create_store(dir.path(), name, cap, Limits::default());
    store.transaction(|tx| tx.put(b"k", b"v1"))?;
    Ok((dir, store))
}

#[test]
fn expired_retry_cannot_publish_or_leak_idle_slot() -> Result<()> {
    let (_dir, store) = test_store("admit-retry-idle.img")?;
    let gen1 = store.generation()?;

    let (staged_tx, staged_rx) = mpsc::channel();
    let (commit_done_tx, commit_done_rx) = mpsc::channel();
    let (retry_paused_tx, retry_paused_rx) = mpsc::channel();
    let (resume_retry_tx, resume_retry_rx) = mpsc::channel();

    let worker_store = Arc::clone(&store);
    let worker = thread::spawn(move || -> Result<(u16, u64, u64)> {
        let mut observed_slot = None;
        let res = worker_store.snapshot_with_admit_hooks(
            |slot_idx, attempt, staged_gen| {
                observed_slot = Some(slot_idx);
                if attempt == 0 {
                    staged_tx
                        .send((slot_idx, staged_gen))
                        .expect("signal first stage");
                    commit_done_rx.recv().expect("wait for newer root commit");
                }
            },
            |slot_idx, attempt| {
                assert_eq!(attempt, 0);
                retry_paused_tx
                    .send(slot_idx)
                    .expect("signal retry pause before second attempt");
                resume_retry_rx.recv().expect("wait for expiry to finish");
            },
            |_, _, _| panic!("expired admission must never reach finalize"),
        );
        assert!(
            matches!(res, Err(Error::Conflict(_))),
            "expired retry must fail closed instead of returning a live snapshot"
        );
        let slot_idx = observed_slot.expect("worker acquired epoch slot");
        // Immediately re-open on the exact same thread (same default epoch slot) to verify
        // the slot was cleanly released to idle and is reusable.
        let fresh = worker_store.snapshot()?;
        let (reused_idx, reused_seq) = match fresh.pin.handle {
            PinHandle::EpochSlot { idx, seq } => (idx, seq),
            PinHandle::Overflow(_) => panic!("expected reused EpochSlot on idle slot"),
        };
        assert_eq!(reused_idx, slot_idx);
        let fresh_gen = fresh.generation();
        assert_eq!(worker_store.min_active_reader_gen(), Some(fresh_gen));
        assert_eq!(
            worker_store
                .inner
                .reads
                .views
                .epoch_slot(slot_idx)
                .protected_generation(),
            Some(fresh_gen)
        );
        assert_eq!(fresh.get(b"k")?.unwrap().as_ref(), b"v2");
        drop(fresh);
        Ok((reused_idx, reused_seq, fresh_gen))
    });

    let (slot_idx, staged_gen) = staged_rx.recv().expect("receive staged gen");
    assert_eq!(staged_gen, gen1);
    assert_eq!(store.min_active_reader_gen(), Some(gen1));

    // Advance published root to force attempt 0's recheck to retry.
    store.transaction(|tx| tx.put(b"k", b"v2"))?;
    let gen2 = store.generation()?;
    assert!(gen2 > gen1);
    commit_done_tx.send(()).expect("unblock attempt 0 recheck");

    let paused_slot = retry_paused_rx.recv().expect("wait for retry pause");
    assert_eq!(paused_slot, slot_idx);

    // Expire the admitting slot while the retry is paused.
    let future = Instant::now() + FUTURE_OFFSET;
    assert_eq!(store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT), 1);
    // Repeated expiry on the already-revoked admission is idempotent.
    assert_eq!(store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT), 0);
    // Slot stays exclusively owned until the admitting guard aborts; nobody can steal it early.
    assert!(
        store
            .inner
            .reads
            .views
            .epoch_slot(slot_idx)
            .try_acquire(1)
            .is_none()
    );

    resume_retry_tx.send(()).expect("resume expired retry");
    let (reused_idx, _reused_seq, fresh_gen) = worker.join().expect("worker join")?;
    assert_eq!(reused_idx, slot_idx);
    assert_eq!(fresh_gen, gen2);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}

#[test]
fn expired_retry_cannot_overwrite_concurrent_or_reassigned_slot_owner() -> Result<()> {
    let (_dir, store) = test_store("admit-retry-reassigned.img")?;
    let gen1 = store.generation()?;

    let (staged_tx, staged_rx) = mpsc::channel();
    let (commit_done_tx, commit_done_rx) = mpsc::channel();
    let (retry_paused_tx, retry_paused_rx) = mpsc::channel();
    let (resume_retry_tx, resume_retry_rx) = mpsc::channel();
    let (retry_done_tx, retry_done_rx) = mpsc::channel();
    let (reopen_tx, reopen_rx) = mpsc::channel();

    let worker_store = Arc::clone(&store);
    let worker = thread::spawn(move || -> Result<()> {
        let mut slot_idx_seen = None;
        let res = worker_store.snapshot_with_admit_hooks(
            |slot_idx, attempt, _| {
                slot_idx_seen = Some(slot_idx);
                if attempt == 0 {
                    staged_tx.send(slot_idx).expect("signal stage");
                    commit_done_rx.recv().expect("wait for commit");
                }
            },
            |slot_idx, _| {
                retry_paused_tx.send(slot_idx).expect("signal retry pause");
                resume_retry_rx.recv().expect("wait to resume retry");
            },
            |_, _, _| panic!("expired admission must not finalize"),
        );
        assert!(matches!(res, Err(Error::Conflict(_))));
        let slot_idx = slot_idx_seen.expect("slot index");
        retry_done_tx.send(()).expect("signal retry abort complete");
        let expected_gen3 = reopen_rx.recv().expect("receive expected gen3");

        // Reassign the exact same slot to a live owner at gen3.
        let owner1 = worker_store.snapshot()?;
        let (idx1, seq1) = match owner1.pin.handle {
            PinHandle::EpochSlot { idx, seq } => (idx, seq),
            PinHandle::Overflow(_) => panic!("expected reassigned EpochSlot for owner1"),
        };
        assert_eq!(idx1, slot_idx);
        assert_eq!(owner1.generation(), expected_gen3);
        assert_eq!(
            worker_store
                .inner
                .reads
                .views
                .epoch_slot(slot_idx)
                .protected_generation(),
            Some(expected_gen3)
        );

        // Advance to gen4, expire owner1, reassign the same slot to owner2 at gen4, then drop
        // revoked owner1 and confirm owner2's exact generation and live state are untouched.
        worker_store.transaction(|tx| tx.put(b"k", b"v4"))?;
        let gen4 = worker_store.generation()?;
        let future = Instant::now() + FUTURE_OFFSET;
        assert_eq!(
            worker_store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT),
            1
        );
        assert!(owner1.is_pin_revoked());

        let owner2 = worker_store.snapshot()?;
        let (idx2, seq2) = match owner2.pin.handle {
            PinHandle::EpochSlot { idx, seq } => (idx, seq),
            PinHandle::Overflow(_) => panic!("expected reassigned EpochSlot for owner2"),
        };
        assert_eq!(idx2, slot_idx);
        assert!(seq2 > seq1);
        assert_eq!(owner2.generation(), gen4);

        drop(owner1);
        assert!(!owner2.is_pin_revoked());
        assert_eq!(
            worker_store
                .inner
                .reads
                .views
                .epoch_slot(slot_idx)
                .protected_generation(),
            Some(gen4)
        );
        assert_eq!(worker_store.min_active_reader_gen(), Some(gen4));
        assert_eq!(owner2.get(b"k")?.unwrap().as_ref(), b"v4");
        drop(owner2);
        Ok(())
    });

    let slot_idx = staged_rx.recv().expect("staged slot");
    store.transaction(|tx| tx.put(b"k", b"v2"))?;
    let gen2 = store.generation()?;
    assert!(gen2 > gen1);
    commit_done_tx.send(()).expect("unblock recheck");
    assert_eq!(retry_paused_rx.recv().expect("retry paused"), slot_idx);

    let future = Instant::now() + FUTURE_OFFSET;
    assert_eq!(store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT), 1);

    // Concurrent admission while the expired retry is still unwinding captures gen2 safely and
    // is never disturbed when the expired retry aborts its own guard.
    let concurrent_snap = store.snapshot()?;
    assert_eq!(concurrent_snap.generation(), gen2);
    store.transaction(|tx| tx.put(b"k", b"v3"))?;
    let gen3 = store.generation()?;
    assert!(gen3 > gen2);

    resume_retry_tx.send(()).expect("unblock expired retry");
    retry_done_rx.recv().expect("retry aborted");

    assert_eq!(store.min_active_reader_gen(), Some(gen2));
    assert_eq!(
        store
            .inner
            .reads
            .views
            .epoch_slot(slot_idx)
            .protected_generation(),
        None
    );
    assert_eq!(concurrent_snap.get(b"k")?.unwrap().as_ref(), b"v2");
    drop(concurrent_snap);
    assert_eq!(store.min_active_reader_gen(), None);

    reopen_tx.send(gen3).expect("trigger slot reassignment");
    worker.join().expect("worker join")?;
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}

#[test]
fn expiry_between_stage_and_finalize_fails_closed_without_returning_live_pin() -> Result<()> {
    let (_dir, store) = test_store("admit-finalize-boundary.img")?;
    let gen1 = store.generation()?;

    let (ready_tx, ready_rx) = mpsc::channel();
    let (expired_tx, expired_rx) = mpsc::channel();

    let worker_store = Arc::clone(&store);
    let worker = thread::spawn(move || -> Result<u16> {
        let mut observed_slot = None;
        let res = worker_store.snapshot_with_admit_hooks(
            |slot_idx, _, _| {
                observed_slot = Some(slot_idx);
            },
            |_, _| panic!("published root does not change in finalize boundary test"),
            |slot_idx, attempt, staged_gen| {
                assert_eq!(attempt, 0);
                ready_tx
                    .send((slot_idx, staged_gen))
                    .expect("signal before finalize");
                expired_rx.recv().expect("wait for expiry before finalize");
            },
        );
        assert!(
            matches!(res, Err(Error::Conflict(_))),
            "expiry before finalize must fail closed without returning a live pin"
        );
        let slot_idx = observed_slot.expect("slot index");
        let reused = worker_store.snapshot()?;
        match reused.pin.handle {
            PinHandle::EpochSlot { idx, .. } => assert_eq!(idx, slot_idx),
            PinHandle::Overflow(_) => panic!("expected slot reuse after failed finalize"),
        }
        assert_eq!(reused.generation(), gen1);
        assert_eq!(worker_store.min_active_reader_gen(), Some(gen1));
        drop(reused);
        Ok(slot_idx)
    });

    let (slot_idx, staged_gen) = ready_rx.recv().expect("wait for before_finalize");
    assert_eq!(staged_gen, gen1);
    let future = Instant::now() + FUTURE_OFFSET;
    assert_eq!(store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT), 1);
    expired_tx.send(()).expect("unblock finalize");

    let _ = worker.join().expect("worker join")?;
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.min_active_reader_gen(), None);
    assert_eq!(
        store
            .inner
            .reads
            .views
            .epoch_slot(slot_idx)
            .protected_generation(),
        None
    );
    Ok(())
}

#[test]
fn epoch_slot_admission_state_machine_boundary() {
    let slot = EpochSlot::new();
    assert_eq!(slot.protected_generation(), None);
    assert_eq!(slot.active_created_ns(), None);

    // Acquire enters ADMITTING; a concurrent acquire is rejected and non-expired retire is no-op.
    let admission1 = slot.try_acquire(100).expect("acquire idle slot");
    assert!(slot.try_acquire(200).is_none());
    assert_eq!(slot.protected_generation(), None);
    assert_eq!(slot.active_created_ns(), None);
    assert_eq!(
        slot.try_retire_if_stale(|created| created < 100),
        RetireOutcome::NotExpired
    );

    // Stage candidate gen 10 -> visible to reclaim, still ADMITTING (not counted as live).
    slot.stage_generation(&admission1, 10)
        .expect("stage gen 10");
    assert_eq!(slot.protected_generation(), Some(10));
    assert_eq!(slot.active_created_ns(), None);
    assert!(!slot.is_admission_expired(&admission1));

    // Expiry marks ADMITTING_EXPIRED without releasing generation; repeated expiry is NotExpired.
    assert_eq!(
        slot.try_retire_if_stale(|created| created <= 100),
        RetireOutcome::RevokedAdmitting
    );
    assert_eq!(
        slot.try_retire_if_stale(|created| created <= 100),
        RetireOutcome::NotExpired
    );
    assert!(slot.is_admission_expired(&admission1));
    assert!(slot.try_acquire(300).is_none());

    // Expired admission refuses to stage a new generation or finalize to LIVE.
    assert!(matches!(
        slot.stage_generation(&admission1, 20),
        Err(Error::Conflict(_))
    ));
    assert_eq!(slot.protected_generation(), Some(10));
    let admission1 = slot
        .finalize_admission(admission1)
        .expect_err("expired admission must not finalize");

    // Sole RAII abort path releases the slot cleanly back to idle.
    slot.abort_admission(admission1);
    assert_eq!(slot.protected_generation(), None);

    // Slot is reusable and records the exact root generation of its next live owner.
    let admission2 = slot.try_acquire(400).expect("reacquire after abort");
    slot.stage_generation(&admission2, 30)
        .expect("stage gen 30");
    let live_seq2 = slot
        .finalize_admission(admission2)
        .expect("finalize live owner");
    assert_eq!(slot.protected_generation(), Some(30));
    assert_eq!(slot.active_created_ns(), Some(400));
    assert_eq!(slot.snapshot_created_ns(live_seq2), Some(400));
    assert!(!slot.is_revoked_for(live_seq2));

    // Live expiry transitions LIVE -> RETIRED while preserving generation until release_retired.
    assert_eq!(
        slot.try_retire_if_stale(|created| created <= 400),
        RetireOutcome::RetiredLive
    );
    assert!(slot.is_revoked_for(live_seq2));
    assert_eq!(slot.protected_generation(), Some(30));
    assert!(slot.try_acquire(500).is_none());
    slot.release_retired();
    assert_eq!(slot.protected_generation(), None);

    // Reassign to owner3; late release from owner2's stale live_seq2 must be a no-op.
    let admission3 = slot.try_acquire(600).expect("reacquire after retire");
    slot.stage_generation(&admission3, 40)
        .expect("stage gen 40");
    let live_seq3 = slot
        .finalize_admission(admission3)
        .expect("finalize owner3");
    assert!(live_seq3 > live_seq2);
    slot.release(live_seq2);
    assert!(!slot.is_revoked_for(live_seq3));
    assert_eq!(slot.protected_generation(), Some(40));
    slot.release(live_seq3);
    assert_eq!(slot.protected_generation(), None);
}

#[test]
fn non_expired_retry_records_latest_generation_and_unchanged_aborts_cleanly() -> Result<()> {
    let (_dir, store) = test_store("admit-retry-success.img")?;
    let gen1 = store.generation()?;

    let (staged_tx, staged_rx) = mpsc::channel();
    let (commit_done_tx, commit_done_rx) = mpsc::channel();
    let worker_store = Arc::clone(&store);
    let worker = thread::spawn(move || -> Result<(u64, Vec<u8>)> {
        let mut attempts = 0usize;
        let snap = worker_store.snapshot_with_admit_hooks(
            |_, attempt, staged_gen| {
                attempts += 1;
                if attempt == 0 {
                    staged_tx.send(staged_gen).expect("signal stage 0");
                    commit_done_rx.recv().expect("wait for commit");
                }
            },
            |_, _| {},
            |_, _, _| {},
        )?;
        assert_eq!(attempts, 2);
        let snap_gen = snap.generation();
        assert_eq!(worker_store.min_active_reader_gen(), Some(snap_gen));
        let value = snap.get(b"k")?.expect("value").to_vec();
        drop(snap);
        Ok((snap_gen, value))
    });

    assert_eq!(staged_rx.recv().expect("staged gen1"), gen1);
    store.transaction(|tx| tx.put(b"k", b"v2"))?;
    let gen2 = store.generation()?;
    commit_done_tx.send(()).expect("unblock retry");

    let (admitted_gen, value) = worker.join().expect("worker join")?;
    assert_eq!(admitted_gen, gen2);
    assert_eq!(value, b"v2");
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // Retry that lands on `Unchanged` (skip_if_generation == gen3) must abort the staged slot cleanly.
    let (staged2_tx, staged2_rx) = mpsc::channel();
    let (commit2_tx, commit2_rx) = mpsc::channel();
    let expected_gen3 = gen2 + 1;
    let worker_store2 = Arc::clone(&store);
    let worker2 = thread::spawn(move || -> Result<()> {
        let res = worker_store2.get_if_gen_changed_with_admit_hooks(
            b"k",
            expected_gen3,
            |_, attempt, _| {
                if attempt == 0 {
                    staged2_tx.send(()).expect("signal stage 0");
                    commit2_rx.recv().expect("wait for gen3 commit");
                }
            },
            |_, _| {},
            |_, _, _| panic!("unchanged retry must not finalize"),
        )?;
        assert!(res.is_none());
        Ok(())
    });

    staged2_rx.recv().expect("wait for stage 0");
    store.transaction(|tx| tx.put(b"k", b"v3"))?;
    assert_eq!(store.generation()?, expected_gen3);
    commit2_tx.send(()).expect("unblock unchanged retry");
    worker2.join().expect("worker2 join")?;

    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}
