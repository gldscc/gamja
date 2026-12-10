//! Deterministic interleaving regressions for the snapshot pin revoke/read/reclaim race (#759).
//!
//! An admitted physical read holds a read-epoch guard. Pin expiry must keep the revoked
//! generation visible to online reclaim until that guard drains, for both wait-free epoch-slot
//! pins and overflow-shard pins, and concurrent expiry callers must not release it early.

use super::{epoch::current_epoch_shard, pins::PinHandle, *};
use crate::{Error, Result, SegmentRef, budget::Limits, test_support::create_store};
use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const PRESSURE_PCT: u8 = 95;

struct Fixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    victim: SegmentRef,
}

fn fixture(name: &str) -> Result<(Fixture, Snapshot)> {
    let dir = tempfile::tempdir()?;
    let cap = 8 * (crate::format::DATA_START + 6 * crate::SEGMENT_BYTES);
    let store = create_store(dir.path(), name, cap, Limits::default());
    let mut addr = None;
    store.transaction(|tx| {
        addr = Some(tx.append_bytes(&[0x5A; 8192])?);
        tx.put(b"k", b"v1")
    })?;
    let victim = SegmentRef::from_address(addr.expect("append address"));
    let reader = store.snapshot()?;
    store.seal_active_data_segments()?;
    store.transaction(|tx| tx.put(b"k", b"v2"))?;
    let retire_gen = store.generation()?;
    store.retire_closed_segments(&[victim], retire_gen)?;
    // The live pin alone must already hold the victim segment back.
    assert_eq!(store.reclaim_eligible_segments()?.reclaimed_segments, 0);
    Ok((
        Fixture {
            _dir: dir,
            store,
            victim,
        },
        reader,
    ))
}

/// Interleaving: reader admits a physical read (holds its epoch guard) -> expiry revokes the pin
/// and blocks on the read barrier -> a concurrent expiry caller and online reclaim run -> the
/// reader drains -> expiry returns -> reclaim frees the segment.
fn assert_revoked_generation_protected_until_read_drains(
    fx: &Fixture,
    reader: Snapshot,
) -> Result<()> {
    let store = &fx.store;
    let reader_gen = reader.generation();
    assert_eq!(store.min_active_reader_gen(), Some(reader_gen));

    let (admitted_tx, admitted_rx) = mpsc::channel();
    let (drain_tx, drain_rx) = mpsc::channel::<()>();
    let read_store = Arc::clone(store);
    let in_flight_read = thread::spawn(move || {
        let _epoch = read_store.inner.reads.epoch[current_epoch_shard()].0.read();
        admitted_tx.send(()).expect("signal admitted read");
        drain_rx.recv().expect("await drain signal");
    });
    admitted_rx.recv().expect("reader admitted");

    let expiry_store = Arc::clone(store);
    let future = Instant::now() + Duration::from_secs(400);
    let expiry =
        thread::spawn(move || expiry_store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT));
    while !reader.is_pin_revoked() {
        thread::yield_now();
    }

    // Expiry has revoked the pin but is parked on the barrier behind the admitted read.
    // Only registry/reclaim paths run here: entering a read epoch on the shard the expiry barrier
    // is parked on would queue behind that writer.
    assert!(!expiry.is_finished());
    assert_eq!(store.min_active_reader_gen(), Some(reader_gen));
    // A concurrent expiry caller finds nothing new to revoke and must not release protection.
    assert_eq!(store.expire_stale_snapshot_pins_at(future, PRESSURE_PCT), 0);
    assert_eq!(store.min_active_reader_gen(), Some(reader_gen));
    assert_eq!(store.reclaim_eligible_segments()?.reclaimed_segments, 0);
    assert!(!expiry.is_finished());

    drain_tx.send(()).expect("drain reader");
    in_flight_read.join().expect("reader thread");
    assert_eq!(expiry.join().expect("expiry thread"), 1);

    assert_eq!(store.min_active_reader_gen(), None);
    assert_eq!(store.reclaim_eligible_segments()?.reclaimed_segments, 1);
    let reused = store.transaction(|tx| tx.append_bytes(&[0xA5; 8192]))?;
    assert_eq!(reused.segment, fx.victim.segment);
    assert!(matches!(reader.get(b"k"), Err(Error::Conflict(_))));
    drop(reader);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.inner.reads.views.active_epoch_slot_count(), 0);
    assert_eq!(store.inner.reads.views.active_overflow_view_count(), 0);
    Ok(())
}

#[test]
fn epoch_slot_pin_keeps_reclaim_protection_until_in_flight_read_drains() -> Result<()> {
    let (fx, reader) = fixture("slot-drain.img")?;
    assert!(matches!(reader.pin.handle, PinHandle::EpochSlot { .. }));
    assert_revoked_generation_protected_until_read_drains(&fx, reader)
}

#[test]
fn overflow_pin_keeps_reclaim_protection_until_in_flight_read_drains() -> Result<()> {
    let (fx, slot_reader) = fixture("overflow-drain.img")?;
    let reader = slot_reader.try_clone()?;
    drop(slot_reader);
    assert!(matches!(reader.pin.handle, PinHandle::Overflow(_)));
    assert_revoked_generation_protected_until_read_drains(&fx, reader)
}
