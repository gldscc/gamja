//! Offline admission is gated on a completed drain settlement, never on closed admission alone.
use std::time::Duration;

use crate::{
    Error, Limits, Result, Store,
    test_support::{create_store, open_store},
    transaction::delta_overlay::inject,
};

fn refused(result: Result<impl Sized>) -> bool {
    matches!(result, Err(Error::ResourceExhausted(ref m)) if m.as_ref() == Store::OFFLINE_REQUIRES_DRAIN)
}

/// Every offline entry point refuses without invoking its callback.
fn assert_offline_refused(store: &Store) {
    assert!(refused(store.maintenance(|_| -> Result<()> {
        unreachable!("maintenance admitted before drain settlement")
    })));
    assert!(refused(store.collect_segments(|_, _| {
        unreachable!("collection admitted before drain settlement")
    })));
    assert!(refused(store.drained_maintenance(|_| -> Result<()> {
        unreachable!("geometry admitted before drain settlement")
    })));
}

/// Ordinary admission stays closed while the acknowledged WAL write remains unsettled.
fn assert_ordinary_closed_with_pending_overlay(store: &Store) {
    assert!(store.is_draining());
    assert!(store.put_kv(b"gate/late", b"rejected").is_err());
    assert!(store.snapshot().is_err());
    assert!(store.begin_write().is_err());
    assert_eq!(store.overlay_pending_ops(), 1);
}

/// A successful retry settles the overlay into the Group before any offline callback runs, and
/// the offline writer slot excludes a concurrent drain for the callback's whole lifetime.
fn retry_drain_then_admit(store: &Store) -> Result<()> {
    store.drain(Duration::from_secs(5))?;
    assert_eq!(store.overlay_pending_ops(), 0);
    store.maintenance(|session| {
        let committed = session.snapshot()?;
        assert_eq!(
            committed.get(b"gate/k")?.unwrap().as_slice(),
            b"acknowledged"
        );
        assert!(matches!(
            store.drain(Duration::ZERO),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(refused(store.drained_maintenance(|_| Ok(()))));
        Ok(())
    })?;
    store.collect_segments(|source, _| {
        assert_eq!(source.get(b"gate/k")?.unwrap().as_slice(), b"acknowledged");
        Ok(())
    })?;
    store.drained_maintenance(|_| Ok(()))?;
    // A drained Store stays drained: a repeated drain keeps offline work admitted.
    store.drain(Duration::from_secs(5))?;
    store.maintenance(|_| Ok(()))
}

#[test]
fn timed_out_drain_refuses_offline_work_until_a_retry_settles_the_overlay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "drain-gate-timeout.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.put_kv(b"gate/k", b"acknowledged")?;
        assert_eq!(store.overlay_pending_ops(), 1);
        let view = store.snapshot()?;
        assert!(matches!(
            store.drain(Duration::ZERO),
            Err(Error::ResourceExhausted(_))
        ));
        assert_offline_refused(&store);
        // The last active user leaving does not complete settlement on its own.
        drop(view);
        assert_offline_refused(&store);
        assert_ordinary_closed_with_pending_overlay(&store);
        retry_drain_then_admit(&store)?;
        assert!(!store.is_fenced());
    }
    let reopened = open_store(dir.path(), name, limits);
    assert_eq!(
        reopened.get(b"gate/k")?.unwrap().as_slice(),
        b"acknowledged"
    );
    Ok(())
}

#[test]
fn refused_drain_settlement_keeps_offline_work_closed_until_a_retry_succeeds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "drain-gate-refused-settlement.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.put_kv(b"gate/k", b"acknowledged")?;
        inject::REFUSE_NEXT_FLUSH.set(true);
        assert!(matches!(
            store.drain(Duration::from_secs(5)),
            Err(Error::ResourceExhausted(ref m)) if m.as_ref() == "injected overlay flush refusal"
        ));
        assert!(!inject::REFUSE_NEXT_FLUSH.get());
        assert!(!store.is_fenced(), "a refused settlement is retryable");
        assert_offline_refused(&store);
        assert_ordinary_closed_with_pending_overlay(&store);
        retry_drain_then_admit(&store)?;
    }
    let reopened = open_store(dir.path(), name, limits);
    assert_eq!(
        reopened.get(b"gate/k")?.unwrap().as_slice(),
        b"acknowledged"
    );
    Ok(())
}

#[test]
fn unsettled_overlay_survives_reopen_after_a_drain_that_never_settled() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "drain-gate-unsettled-reopen.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.put_kv(b"gate/k", b"acknowledged")?;
        let view = store.snapshot()?;
        assert!(store.drain(Duration::ZERO).is_err());
        drop(view);
        assert_offline_refused(&store);
    }
    let reopened = open_store(dir.path(), name, limits);
    assert_eq!(
        reopened.get(b"gate/k")?.unwrap().as_slice(),
        b"acknowledged"
    );
    retry_drain_then_admit(&reopened)
}
