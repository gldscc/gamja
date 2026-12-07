//! Lock-free per-dimension atomic budget reservation & release accounting.

use super::{Credits, FOREGROUND};
use model::io::Class;
use parking_lot::MutexGuard;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy)]
pub(super) enum SyncLockState<'a> {
    Unlocked,
    Held(&'a MutexGuard<'a, ()>),
}

impl Credits {
    fn is_protected(&self, class: Class) -> bool {
        FOREGROUND
            .into_iter()
            .zip(self.enabled)
            .any(|(fg, active)| active && fg == class)
    }

    pub(super) fn dim_requests(&self, class: Class) -> BudgetDim<'_> {
        BudgetDim {
            limit: self.requests,
            protected: if self.is_protected(class) {
                self.protected_requests
            } else {
                0
            },
            effective: &self.effective_requests.0,
            class_used: &self.classes[class as usize].0.requests,
            total_used: &self.total_requests.0,
            peak: &self.peak_requests.0,
        }
    }

    pub(super) fn dim_bytes(&self, class: Class) -> BudgetDim<'_> {
        BudgetDim {
            limit: self.bytes,
            protected: if self.is_protected(class) {
                self.protected_bytes
            } else {
                0
            },
            effective: &self.effective_bytes.0,
            class_used: &self.classes[class as usize].0.bytes,
            total_used: &self.total_bytes.0,
            peak: &self.peak_bytes.0,
        }
    }

    pub(super) fn available_for(&self, class: Class) -> (usize, usize) {
        if class == Class::Control {
            return (self.requests, self.bytes);
        }
        (
            self.dim_requests(class).free(),
            self.dim_bytes(class).free(),
        )
    }

    pub(super) fn grant(&self, class: Class, requests: usize, bytes: usize) -> bool {
        self.try_reserve_inner(class, requests, bytes, true, SyncLockState::Unlocked)
    }

    pub(super) fn grant_holding_sync_lock(
        &self,
        class: Class,
        requests: usize,
        bytes: usize,
        guard: &MutexGuard<'_, ()>,
    ) -> bool {
        self.try_reserve_inner(class, requests, bytes, true, SyncLockState::Held(guard))
    }

    fn notify_for(&self, sync_lock: SyncLockState<'_>) {
        match sync_lock {
            SyncLockState::Unlocked => self.notify_waiters(),
            SyncLockState::Held(guard) => self.notify_waiters_holding_sync_lock(guard),
        }
    }

    pub(super) fn try_reserve_inner(
        &self,
        class: Class,
        requests: usize,
        bytes: usize,
        record_accepted: bool,
        sync_lock: SyncLockState<'_>,
    ) -> bool {
        if class == Class::Control {
            // Guardrail B: control-plane / PlatformManaged traffic bypasses tenant saturation gates
            // while still recording per-class in-flight and accepted counters.
            let slot = &self.classes[Class::Control as usize].0;
            if requests != 0 {
                slot.requests.fetch_add(requests, Ordering::AcqRel);
                if record_accepted {
                    slot.accepted.fetch_add(requests as u64, Ordering::Relaxed);
                }
            }
            if bytes != 0 {
                slot.bytes.fetch_add(bytes, Ordering::AcqRel);
            }
            return true;
        }
        let req_dim = self.dim_requests(class);
        let bytes_dim = self.dim_bytes(class);
        if requests > req_dim.free() || bytes > bytes_dim.free() {
            return false;
        }
        let (req_ok, mut notify) = req_dim.try_reserve(requests);
        if !req_ok {
            if notify {
                self.notify_for(sync_lock);
            }
            return false;
        }
        let (bytes_ok, bytes_notify) = bytes_dim.try_reserve(bytes);
        notify |= bytes_notify;
        if !bytes_ok {
            req_dim.release_reservation(requests);
            if requests != 0 || notify {
                self.notify_for(sync_lock);
            }
            return false;
        }
        req_dim.commit_total(requests);
        bytes_dim.commit_total(bytes);
        if record_accepted && requests != 0 {
            self.classes[class as usize]
                .0
                .accepted
                .fetch_add(requests as u64, Ordering::Relaxed);
        }
        if notify {
            self.notify_for(sync_lock);
        }
        true
    }
}

pub(super) struct BudgetDim<'a> {
    limit: usize,
    protected: usize,
    effective: &'a AtomicUsize,
    class_used: &'a AtomicUsize,
    total_used: &'a AtomicUsize,
    peak: &'a AtomicUsize,
}

impl BudgetDim<'_> {
    pub(super) fn free(&self) -> usize {
        let eff = self.effective.load(Ordering::Acquire);
        if self.protected == 0 {
            return self.limit.saturating_sub(eff);
        }
        let used = self.class_used.load(Ordering::Acquire);
        let shortfall = self.protected.saturating_sub(used);
        self.limit.saturating_sub(eff.saturating_sub(shortfall))
    }

    pub(super) fn try_reserve(&self, delta: usize) -> (bool, bool) {
        if delta == 0 {
            return (true, false);
        }
        if self.protected == 0 {
            return (
                self.try_reserve_effective(delta) && self.bump_class_used(delta),
                false,
            );
        }
        self.try_reserve_protected(delta)
    }

    fn bump_class_used(&self, delta: usize) -> bool {
        self.class_used.fetch_add(delta, Ordering::AcqRel);
        true
    }

    fn try_reserve_protected(&self, delta: usize) -> (bool, bool) {
        let mut used = self.class_used.load(Ordering::Acquire);
        let mut reserved_eff = 0usize;
        loop {
            let Some(new_used) = used.checked_add(delta) else {
                let released = self.refund_effective(reserved_eff);
                return (false, released);
            };
            let eff_needed = new_used.max(self.protected) - used.max(self.protected);
            if eff_needed > reserved_eff {
                let extra = eff_needed - reserved_eff;
                if !self.try_reserve_effective(extra) {
                    let released = self.refund_effective(reserved_eff);
                    return (false, released);
                }
                reserved_eff += extra;
            }
            match self.class_used.compare_exchange_weak(
                used,
                new_used,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let released = self.refund_effective(reserved_eff - eff_needed);
                    return (true, released);
                }
                Err(actual) => used = actual,
            }
        }
    }

    fn try_reserve_effective(&self, extra: usize) -> bool {
        if extra == 0 {
            return true;
        }
        let mut eff = self.effective.load(Ordering::Relaxed);
        loop {
            let Some(new_eff) = eff.checked_add(extra) else {
                return false;
            };
            if new_eff > self.limit {
                return false;
            }
            match self.effective.compare_exchange_weak(
                eff,
                new_eff,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => eff = actual,
            }
        }
    }

    fn refund_effective(&self, amount: usize) -> bool {
        if amount != 0 {
            self.effective.fetch_sub(amount, Ordering::AcqRel);
            return true;
        }
        false
    }

    pub(super) fn commit_total(&self, delta: usize) {
        if delta != 0 {
            let new_total = self.total_used.fetch_add(delta, Ordering::AcqRel) + delta;
            if new_total > self.peak.load(Ordering::Relaxed) {
                self.peak.fetch_max(new_total, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn release_committed(&self, delta: usize) {
        if delta != 0 {
            self.total_used.fetch_sub(delta, Ordering::Release);
            self.release_reservation(delta);
        }
    }

    pub(super) fn release_reservation(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        if self.protected == 0 {
            self.class_used.fetch_sub(delta, Ordering::Release);
            self.effective.fetch_sub(delta, Ordering::Release);
            return;
        }
        let mut used = self.class_used.load(Ordering::Acquire);
        loop {
            let new_used = used.saturating_sub(delta);
            let eff_release = used.max(self.protected) - new_used.max(self.protected);
            match self.class_used.compare_exchange_weak(
                used,
                new_used,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if eff_release != 0 {
                        self.effective.fetch_sub(eff_release, Ordering::Release);
                    }
                    return;
                }
                Err(actual) => used = actual,
            }
        }
    }
}
