//! Guarded `u64` counter delta staging and deterministic failure injection for atomic KV commits.

use crate::{Error, RawKv, Result};
use model::OrderedMutex;
use std::sync::{
    LazyLock,
    atomic::{AtomicUsize, Ordering},
};

struct ArmedCounterFailure {
    store_id: [u8; 16],
    key: Vec<u8>,
}

static ARMED_FAILURES: LazyLock<OrderedMutex<255, Vec<ArmedCounterFailure>>> =
    LazyLock::new(|| OrderedMutex::new(Vec::new()));
static ARMED_FAILURE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Arm a one-shot accounting-write failure for `(store_id, key)` (for deterministic failure-path
/// tests verifying that an injected accounting failure commits neither payload nor counter).
#[doc(hidden)]
pub fn inject_next_guarded_counter_failure(store_id: [u8; 16], key: &[u8]) {
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    armed.push(ArmedCounterFailure {
        store_id,
        key: key.to_vec(),
    });
    ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
}

/// Clear any leftover armed failures for `store_id` (cleanup helper for tests).
#[doc(hidden)]
pub fn clear_guarded_counter_failures(store_id: [u8; 16]) {
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    armed.retain(|entry| entry.store_id != store_id);
    ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
}

fn consume_injected_failure(store_id: [u8; 16], key: &[u8]) -> Result<()> {
    if ARMED_FAILURE_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = armed
        .iter()
        .position(|entry| entry.store_id == store_id && entry.key.as_slice() == key)
    {
        armed.remove(pos);
        ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
        return Err(Error::Io(std::io::Error::other(
            "injected guarded counter accounting failure",
        )));
    }
    Ok(())
}

fn decode_u64_counter(bytes: &[u8]) -> Result<u64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("corrupt durable u64 counter length".into()))?;
    Ok(u64::from_be_bytes(raw))
}

fn apply_delta(current: u64, delta: i64) -> u64 {
    if delta >= 0 {
        current.saturating_add(delta as u64)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}

fn baseline_missing() -> Error {
    Error::Corruption("durable counter baseline is not initialized".into())
}

/// Preflight validation for approval-journal mutations whose durable counter update materializes
/// at checkpoint time: checks any injected accounting fault, verifies the existing counter bytes,
/// and requires the baseline marker for an absent counter before any journal record is published.
pub fn check_guarded_u64_delta_preflight(
    store: &volume::Store,
    key: &[u8],
    baseline_ready_key: &[u8],
    delta: i64,
) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    consume_injected_failure(store.id(), key)?;
    match store.get(key)? {
        Some(existing) => {
            let _ = decode_u64_counter(existing.as_slice())?;
        }
        None if store.get(baseline_ready_key)?.is_none() => return Err(baseline_missing()),
        None => {}
    }
    Ok(())
}

/// Stage a CAS-guarded `u64` big-endian counter delta (`AssertEq(old) + Put(new)`, or
/// `AssertAbsent + Put(new)` for a first write) inside the same KV transaction as the owning
/// mutation. An absent counter is a zero baseline only when `baseline_ready_key` exists; the
/// delta is rejected otherwise so it can never become a delta-only total.
pub fn stage_guarded_u64_delta(
    raw: &mut dyn RawKv,
    key: &[u8],
    baseline_ready_key: &[u8],
    delta: i64,
) -> Result<Option<u64>> {
    if delta == 0 {
        return Ok(None);
    }
    consume_injected_failure(raw.store_id(), key)?;
    let new_value = match raw.get(key)? {
        Some(existing) => {
            let old = decode_u64_counter(existing.as_slice())?;
            let new = apply_delta(old, delta);
            raw.assert_eq(key, &old.to_be_bytes())?;
            new
        }
        None => {
            if raw.get(baseline_ready_key)?.is_none() {
                return Err(baseline_missing());
            }
            let new = apply_delta(0, delta);
            raw.assert_absent(key)?;
            new
        }
    };
    raw.put(key, &new_value.to_be_bytes())?;
    Ok(Some(new_value))
}
