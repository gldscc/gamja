#![forbid(unsafe_code)]
//! Elastic cache pressure reclaim and slow-path general budget reservation.

use std::sync::{Arc, Weak, atomic::Ordering};

use model::MutexExt;

use crate::Result;

use super::{Budget, Class, Lease, ReserveReject, State, exhausted};

const MAX_RECLAIM_ROUNDS: usize = 8;

/// Reclaimable cache consumer registered with a `Budget` via a weak handle.
pub(crate) trait Reclaimer: Send + Sync {
    /// Evict unpinned entries to release at least `deficit_bytes` of `Class::Cache` leases.
    /// Implementors MUST drop evicted leases outside internal locks and return freed bytes.
    fn reclaim(&self, deficit_bytes: usize) -> usize;
}

impl Budget {
    pub(crate) fn register_reclaimer(&self, reclaimer: Weak<dyn Reclaimer>) {
        let mut reclaimers = self.state.reclaimers.lock_or_recover();
        reclaimers.retain(|existing| existing.strong_count() > 0);
        reclaimers.push(reclaimer);
    }

    pub(super) fn reserve_slow_general_in_state(state: &Arc<State>, bytes: usize) -> Result<Lease> {
        let _reclaim_guard = state.reclaim_lock.lock_or_recover();
        let mut round = 0usize;
        let mut reclaim_stalled = false;
        loop {
            state.drain_escrow_all();
            match state.try_reserve_global_bytes(bytes, Class::General) {
                Ok(()) => {
                    return Ok(Lease {
                        state: state.clone(),
                        bytes,
                        class: Class::General,
                    });
                }
                Err(ReserveReject::Overflow) => {
                    Self::record_denial_in_state(state, bytes, 0);
                    return Err(exhausted());
                }
                Err(ReserveReject::MemoryFull | ReserveReject::CacheFull) => {}
            }

            state.drain_escrow_all();
            let used = state.used_bytes.load(Ordering::Acquire);
            let cache = state.cache_bytes.load(Ordering::Acquire);
            let Some(total) = used.checked_add(bytes) else {
                Self::record_denial_in_state(state, bytes, 0);
                return Err(exhausted());
            };
            if total <= state.limits.memory_bytes {
                continue;
            }

            let non_cache_used = used.saturating_sub(cache);
            let can_reclaim = !reclaim_stalled
                && round < MAX_RECLAIM_ROUNDS
                && cache > 0
                && non_cache_used
                    .checked_add(bytes)
                    .is_some_and(|needed| needed <= state.limits.memory_bytes);

            if !can_reclaim {
                let available = state.limits.memory_bytes.saturating_sub(used);
                Self::record_denial_in_state(state, bytes, available);
                return Err(exhausted());
            }

            let deficit = total.saturating_sub(state.limits.memory_bytes);
            if Self::reclaim_cache_in_state(state, deficit) == 0 {
                reclaim_stalled = true;
            }
            round += 1;
        }
    }

    pub(super) fn record_denial_in_state(state: &State, bytes: usize, available: usize) {
        state.memory_denials_total.fetch_add(1, Ordering::Relaxed);
        if model::io::trace::enabled()
            && let Some(trace) = model::io::trace::current()
        {
            trace.record_memory_denial(bytes, available);
        }
    }

    fn reclaim_cache_in_state(state: &State, deficit_bytes: usize) -> usize {
        let active: Vec<Arc<dyn Reclaimer>> = {
            let mut reclaimers = state.reclaimers.lock_or_recover();
            let mut live = Vec::with_capacity(reclaimers.len());
            reclaimers.retain(|weak| match weak.upgrade() {
                Some(reclaimer) => {
                    live.push(reclaimer);
                    true
                }
                None => false,
            });
            live
        };

        let mut freed = 0usize;
        for reclaimer in active {
            if freed >= deficit_bytes {
                break;
            }
            freed = freed.saturating_add(reclaimer.reclaim(deficit_bytes - freed));
        }
        if freed > 0 {
            state.elastic_reclaims_total.fetch_add(1, Ordering::Relaxed);
            state
                .elastic_reclaimed_bytes_total
                .fetch_add(freed as u64, Ordering::Relaxed);
        }
        freed
    }
}
