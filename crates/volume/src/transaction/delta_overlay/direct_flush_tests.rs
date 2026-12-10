//! Direct overlay application into `Group` (drained flush and startup recovery):
//! write-phase fencing and `Tree::apply_batch` scratch leasing under budget pressure.

use super::*;
use crate::{
    Store,
    budget::{BACKEND_WORKING_BYTES, Lease},
    device::{FaultAction, FaultInjection},
    test_support::{create_store, open_store},
};
use std::time::Duration;

const BASE_WORKING: usize = tree::WORKING_BYTES + BACKEND_WORKING_BYTES;
const DRAIN: Duration = Duration::from_secs(5);

/// Exhaust `budget` except for exactly `free` General bytes; the returned leases hold the rest.
fn leave_free(budget: &Budget, free: usize) -> Result<Vec<Lease>> {
    let hold = budget.reserve(free, Class::General)?;
    let mut filler = Vec::new();
    for size in [1 << 20, 64 << 10, 4 << 10, 1 << 10, 64, 1] {
        while let Ok(lease) = budget.reserve(size, Class::General) {
            filler.push(lease);
        }
    }
    drop(hold);
    Ok(filler)
}

fn key(i: usize) -> Vec<u8> {
    format!("direct/{i:03}").into_bytes()
}

fn assert_keys(store: &Store, count: usize) -> Result<()> {
    for i in 0..count {
        assert_eq!(
            store.get(&key(i))?.as_deref(),
            Some(format!("value-{i}").as_bytes()),
            "acknowledged KV {i} must survive"
        );
    }
    Ok(())
}

fn write_pending(store: &Store, count: usize) -> Result<()> {
    for i in 0..count {
        store.put_kv(&key(i), format!("value-{i}").as_bytes())?;
    }
    assert_eq!(store.overlay_pending_ops(), count);
    Ok(())
}

#[test]
fn drained_overlay_group_write_fault_fences_store_and_keeps_acknowledged_kv() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "direct-flush-fault.img";
    let limits = Limits::default();
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.put_kv(b"direct/acked", b"durable")?;
        store
            .inner
            .lock_group()?
            .inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            }))?;
        let error = store.drain(DRAIN).unwrap_err();
        assert!(matches!(error, Error::Io(_)), "unexpected error: {error:?}");
        assert!(store.inner.lock_group()?.is_fenced());
        assert!(
            store.is_fenced(),
            "a poisoned Group must fence the Store before drain returns"
        );
        assert_eq!(
            store.drain(DRAIN).unwrap_err().kind(),
            model::ErrorKind::OutcomeUnknown
        );
    }
    let reopened = open_store(dir.path(), name, limits);
    assert!(!reopened.is_fenced());
    assert_eq!(
        reopened.get(b"direct/acked")?.as_deref(),
        Some(b"durable".as_slice())
    );
    Ok(())
}

#[test]
fn drained_overlay_flush_leases_batch_scratch_and_retries_after_refusal() -> Result<()> {
    const OPS: usize = 32;
    let dir = tempfile::tempdir()?;
    let name = "direct-flush-drained-budget.img";
    let limits = Limits::for_memory_budget(16 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        write_pending(&store, OPS)?;
        // Room for the fixed working lease only: the per-mutation scratch is refused
        // before any Group write, so the drain stays retryable and nothing settles.
        let filler = leave_free(&store.inner.budget, BASE_WORKING)?;
        let error = store.drain(DRAIN).unwrap_err();
        assert_eq!(error.kind(), model::ErrorKind::ResourceExhausted);
        assert!(
            !store.is_fenced(),
            "a pre-write refusal must stay retryable"
        );
        assert!(!store.inner.lock_group()?.is_fenced());
        assert_eq!(store.overlay_pending_ops(), OPS);
        drop(filler);

        // Room for four mutations of scratch: the flush halves its chunks and stays
        // within the budget instead of applying 32 mutations on an unleased bound.
        let filler = leave_free(&store.inner.budget, BASE_WORKING + 4 * 1024)?;
        let denials = store.inner.budget.telemetry().memory_denials_total;
        store.drain(DRAIN)?;
        assert!(store.inner.budget.telemetry().memory_denials_total > denials);
        assert!(store.budget_stats().peak_bytes <= limits.memory_bytes);
        assert!(!store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 0);
        drop(filler);
    }
    let reopened = open_store(dir.path(), name, limits);
    assert_keys(&reopened, OPS)
}

fn recover_overlay(path: &std::path::Path, budget: &Budget, threshold: usize) -> Result<()> {
    let mut group = Group::open(&[path.to_path_buf()])?;
    DeltaOverlayManager::open(
        &mut group,
        budget.limits(),
        budget,
        LockDomain::fresh(),
        threshold,
    )
    .map(drop)
}

#[test]
fn recovery_direct_flush_leases_batch_scratch_and_keeps_wal_on_refusal() -> Result<()> {
    const OPS: usize = 8;
    let dir = tempfile::tempdir()?;
    let name = "direct-flush-recovery-budget.img";
    let path = dir.path().join(name);
    let limits = Limits::for_memory_budget(16 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        write_pending(&store, OPS)?;
    }
    let charge = entry_charge(key(0).len(), Some(b"value-0"));

    // Spill every op straight into the Group with only the fixed working lease free:
    // the scratch refusal fails recovery before the WAL checkpoint.
    let budget = Budget::new(limits.clone())?;
    let filler = leave_free(&budget, BASE_WORKING)?;
    let error = recover_overlay(&path, &budget, 1).unwrap_err();
    assert_eq!(error.kind(), model::ErrorKind::ResourceExhausted);
    drop(filler);
    assert_keys(&open_store(dir.path(), name, limits.clone()), OPS)?;

    // Rewrite the WAL, then buffer four entries per spill with scratch room for two:
    // each spilled chunk halves under the budget and recovery completes.
    let name = "direct-flush-recovery-chunked.img";
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        write_pending(&store, OPS)?;
    }
    let budget = Budget::new(limits.clone())?;
    let filler = leave_free(&budget, BASE_WORKING + 4 * charge + 2 * 1024)?;
    let denials = budget.telemetry().memory_denials_total;
    recover_overlay(&dir.path().join(name), &budget, 4 * charge + 1)?;
    assert!(budget.telemetry().memory_denials_total > denials);
    assert!(budget.stats().peak_bytes <= limits.memory_bytes);
    drop(filler);
    assert_keys(&open_store(dir.path(), name, limits), OPS)
}
