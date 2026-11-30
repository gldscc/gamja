//! Node-local credits. This gate bounds requests and their buffer footprint without
//! allocating buffers or changing the underlying Store's actual memory budget.
use model::{
    Error, LockExt, MutexExt, Result,
    io::{
        Class,
        trace::{Span, Stage, Trace},
    },
};
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering, fence},
    },
    time::Instant,
};

const FOREGROUND: [Class; 3] = [Class::Block, Class::S3, Class::Nfs];

#[repr(align(64))]
#[derive(Default)]
struct Padded<T>(T);

pub struct Credits {
    requests: usize,
    bytes: usize,
    enabled: [bool; FOREGROUND.len()],
    protected_requests: usize,
    protected_bytes: usize,
    effective_requests: Padded<AtomicUsize>,
    effective_bytes: Padded<AtomicUsize>,
    total_requests: Padded<AtomicUsize>,
    total_bytes: Padded<AtomicUsize>,
    peak_requests: Padded<AtomicUsize>,
    peak_bytes: Padded<AtomicUsize>,
    classes: [Padded<ClassAtomics>; 6],
    synchronous_waiters: Padded<AtomicUsize>,
    sync_wait_mutex: Mutex<()>,
    changed: Condvar,
    #[cfg(feature = "async-admission")]
    released: tokio::sync::watch::Sender<()>,
    #[cfg(feature = "async-admission")]
    async_waiters: Padded<AtomicUsize>,
}

#[derive(Clone, Copy, Default, Debug, serde::Serialize)]
pub struct ClassStats {
    pub accepted: u64,
    pub denied: u64,
    pub requests: usize,
    pub bytes: usize,
    pub admission_wait_ns: u64,
}

#[derive(Default)]
struct ClassAtomics {
    requests: AtomicUsize,
    bytes: AtomicUsize,
    accepted: AtomicU64,
    denied: AtomicU64,
    admission_wait_ns: AtomicU64,
}

#[derive(Debug, serde::Serialize)]
pub struct CreditStats {
    pub max_requests: usize,
    pub max_bytes: usize,
    pub peak_requests: usize,
    pub peak_bytes: usize,
    pub classes: [ClassStats; 6],
}

impl Credits {
    pub fn new(
        requests: usize,
        bytes: usize,
        start_bytes: usize,
        enabled: [bool; FOREGROUND.len()],
    ) -> Result<Arc<Self>> {
        if requests == 0 || bytes == 0 || start_bytes == 0 {
            return Err(Error::InvalidArgument(
                "node credit limits must be positive",
            ));
        }
        let enabled_count = enabled.iter().filter(|active| **active).count();
        let classes = enabled_count.max(1);
        let protected_requests = usize::from(requests >= classes);
        let protected_bytes = start_bytes.min(bytes / classes);
        Ok(Arc::new(Self {
            requests,
            bytes,
            enabled,
            protected_requests,
            protected_bytes,
            effective_requests: Padded(AtomicUsize::new(enabled_count * protected_requests)),
            effective_bytes: Padded(AtomicUsize::new(enabled_count * protected_bytes)),
            total_requests: Padded::default(),
            total_bytes: Padded::default(),
            peak_requests: Padded::default(),
            peak_bytes: Padded::default(),
            classes: Default::default(),
            synchronous_waiters: Padded::default(),
            sync_wait_mutex: Mutex::new(()),
            changed: Condvar::new(),
            #[cfg(feature = "async-admission")]
            released: tokio::sync::watch::Sender::new(()),
            #[cfg(feature = "async-admission")]
            async_waiters: Padded::default(),
        }))
    }

    /// Maximum simultaneous starts this class could occupy under the original gate.
    pub fn class_launch_capacity(&self, class: Class) -> usize {
        let peer_floors = FOREGROUND
            .into_iter()
            .zip(self.enabled)
            .filter(|&(peer, enabled)| enabled && peer != class)
            .count()
            * self.protected_requests;
        self.requests.saturating_sub(peer_floors)
    }

    pub fn acquire(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
    ) -> Result<Credit> {
        self.take(class, requests, bytes)?;
        Ok(self.lease(class, requests, bytes))
    }

    pub fn acquire_until(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_until(class, 1, bytes, deadline)
    }

    pub fn reserve_bytes_until(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_until(class, 0, bytes, deadline)
    }

    fn acquire_weighted_until(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        if self.grant(class, requests, bytes) {
            return Ok(self.lease(class, requests, bytes));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return self.deny(class);
        }
        let start = Instant::now();
        let mut guard = self.sync_wait_mutex.lock_or_recover();
        let _waiter = WaiterGuard::enter(&self.synchronous_waiters.0);
        // Ensure waiter registration is visible before the re-check loads freed credits.
        fence(Ordering::SeqCst);
        loop {
            if self.grant(class, requests, bytes) {
                self.record_wait(class, start);
                return Ok(self.lease(class, requests, bytes));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            (guard, _) = self.changed.wait_timeout(guard, remaining).recover();
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                break;
            }
        }
        self.record_wait(class, start);
        self.deny(class)
    }

    #[cfg(feature = "async-admission")]
    pub async fn acquire_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 1, bytes, deadline).await
    }

    #[cfg(feature = "async-admission")]
    pub async fn reserve_bytes_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 0, bytes, deadline).await
    }

    #[cfg(feature = "async-admission")]
    async fn acquire_weighted_async(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        if self.grant(class, requests, bytes) {
            return Ok(self.lease(class, requests, bytes));
        }
        if tokio::time::Instant::now() >= deadline {
            return self.deny(class);
        }
        let start = Instant::now();
        let _waiter = WaiterGuard::enter(&self.async_waiters.0);
        // Subscribe after registering async_waiters and re-check after fence, so no release is missed.
        let mut released = self.released.subscribe();
        fence(Ordering::SeqCst);
        loop {
            if self.grant(class, requests, bytes) {
                self.record_wait(class, start);
                return Ok(self.lease(class, requests, bytes));
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let _ = tokio::time::timeout_at(deadline, released.changed()).await;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        self.record_wait(class, start);
        self.deny(class)
    }

    fn lease(self: &Arc<Self>, class: Class, requests: usize, bytes: usize) -> Credit {
        Credit {
            owner: self.clone(),
            class,
            requests,
            bytes,
            trace: None,
            held: None,
        }
    }

    fn take(&self, class: Class, requests: usize, bytes: usize) -> Result<()> {
        if self.grant(class, requests, bytes) {
            return Ok(());
        }
        self.deny(class)
    }

    /// Speculative lookahead uses only available credits and reports no request rejection.
    pub fn reserve_available(
        self: &Arc<Self>,
        class: Class,
        maximum: usize,
        bytes_per_request: usize,
    ) -> Option<(usize, Credit)> {
        loop {
            let (requests, bytes) = self.available_for(class);
            let count = maximum
                .min(requests)
                .min(bytes.checked_div(bytes_per_request).unwrap_or(usize::MAX));
            if count == 0 {
                return None;
            }
            let total_bytes = count * bytes_per_request;
            if self.try_reserve_inner(class, count, total_bytes, false) {
                return Some((count, self.lease(class, count, total_bytes)));
            }
        }
    }

    /// A queued frame can reuse the current connection's serial execution slot.
    pub fn try_reserve_bytes(self: &Arc<Self>, class: Class, bytes: usize) -> Option<Credit> {
        self.grant(class, 0, bytes)
            .then(|| self.lease(class, 0, bytes))
    }

    pub fn stats(&self) -> CreditStats {
        let mut classes = [ClassStats::default(); 6];
        for (dst, src) in classes.iter_mut().zip(&self.classes) {
            let row = &src.0;
            *dst = ClassStats {
                accepted: row.accepted.load(Ordering::Relaxed),
                denied: row.denied.load(Ordering::Relaxed),
                requests: row.requests.load(Ordering::Acquire),
                bytes: row.bytes.load(Ordering::Acquire),
                admission_wait_ns: row.admission_wait_ns.load(Ordering::Relaxed),
            };
        }
        CreditStats {
            max_requests: self.requests,
            max_bytes: self.bytes,
            peak_requests: self.peak_requests.0.load(Ordering::Acquire),
            peak_bytes: self.peak_bytes.0.load(Ordering::Acquire),
            classes,
        }
    }

    fn is_protected(&self, class: Class) -> bool {
        FOREGROUND
            .into_iter()
            .zip(self.enabled)
            .any(|(fg, active)| active && fg == class)
    }

    fn dim_requests(&self, class: Class) -> BudgetDim<'_> {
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

    fn dim_bytes(&self, class: Class) -> BudgetDim<'_> {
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

    fn available_for(&self, class: Class) -> (usize, usize) {
        (
            self.dim_requests(class).free(),
            self.dim_bytes(class).free(),
        )
    }

    fn grant(&self, class: Class, requests: usize, bytes: usize) -> bool {
        self.try_reserve_inner(class, requests, bytes, true)
    }

    fn try_reserve_inner(
        &self,
        class: Class,
        requests: usize,
        bytes: usize,
        record_accepted: bool,
    ) -> bool {
        let req_dim = self.dim_requests(class);
        let bytes_dim = self.dim_bytes(class);
        if requests > req_dim.free() || bytes > bytes_dim.free() {
            return false;
        }
        let (req_ok, mut notify) = req_dim.try_reserve(requests);
        if !req_ok {
            if notify {
                self.notify_waiters();
            }
            return false;
        }
        let (bytes_ok, bytes_notify) = bytes_dim.try_reserve(bytes);
        notify |= bytes_notify;
        if !bytes_ok {
            req_dim.release_reservation(requests);
            if requests != 0 || notify {
                self.notify_waiters();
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
            self.notify_waiters();
        }
        true
    }

    fn notify_waiters(&self) {
        // Pair with the waiter's fence(SeqCst) after waiter-count registration.
        fence(Ordering::SeqCst);
        if self.synchronous_waiters.0.load(Ordering::Acquire) != 0 {
            let _guard = self.sync_wait_mutex.lock_or_recover();
            self.changed.notify_all();
        }
        #[cfg(feature = "async-admission")]
        if self.async_waiters.0.load(Ordering::Acquire) != 0 {
            self.released.send_replace(());
        }
    }

    fn deny<T>(&self, class: Class) -> Result<T> {
        self.classes[class as usize]
            .0
            .denied
            .fetch_add(1, Ordering::Relaxed);
        Err(Error::ResourceExhausted(
            "node request or byte credits are busy".into(),
        ))
    }

    fn record_wait(&self, class: Class, since: Instant) {
        let wait = since.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        if wait != 0 {
            self.classes[class as usize]
                .0
                .admission_wait_ns
                .fetch_add(wait, Ordering::Relaxed);
        }
    }
}

struct BudgetDim<'a> {
    limit: usize,
    protected: usize,
    effective: &'a AtomicUsize,
    class_used: &'a AtomicUsize,
    total_used: &'a AtomicUsize,
    peak: &'a AtomicUsize,
}

impl BudgetDim<'_> {
    fn free(&self) -> usize {
        let eff = self.effective.load(Ordering::Acquire);
        if self.protected == 0 {
            return self.limit.saturating_sub(eff);
        }
        let used = self.class_used.load(Ordering::Acquire);
        let shortfall = self.protected.saturating_sub(used);
        self.limit.saturating_sub(eff.saturating_sub(shortfall))
    }

    fn try_reserve(&self, delta: usize) -> (bool, bool) {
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

    fn commit_total(&self, delta: usize) {
        if delta != 0 {
            let new_total = self.total_used.fetch_add(delta, Ordering::AcqRel) + delta;
            if new_total > self.peak.load(Ordering::Relaxed) {
                self.peak.fetch_max(new_total, Ordering::Relaxed);
            }
        }
    }

    fn release_committed(&self, delta: usize) {
        if delta != 0 {
            self.total_used.fetch_sub(delta, Ordering::Release);
            self.release_reservation(delta);
        }
    }

    fn release_reservation(&self, delta: usize) {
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

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub struct Credit {
    owner: Arc<Credits>,
    class: Class,
    requests: usize,
    bytes: usize,
    trace: Option<Arc<Trace>>,
    held: Option<Span>,
}

impl Credit {
    pub fn observe(mut self, trace: Option<&Arc<Trace>>) -> Self {
        if self.requests != 0 {
            self.held = trace.map(|trace| trace.span(Stage::SlotHeld));
        }
        self.trace = trace.cloned();
        self
    }

    pub fn extend_bytes(&mut self, limit: usize) -> Result<()> {
        let extra = limit.saturating_sub(self.bytes);
        if extra != 0 {
            self.owner.take(self.class, 0, extra)?;
            self.bytes += extra;
        }
        Ok(())
    }
}

impl Drop for Credit {
    fn drop(&mut self) {
        if self.requests != 0 {
            self.owner
                .dim_requests(self.class)
                .release_committed(self.requests);
        }
        if self.bytes != 0 {
            self.owner
                .dim_bytes(self.class)
                .release_committed(self.bytes);
        }
        if self.requests != 0 || self.bytes != 0 {
            self.owner.notify_waiters();
        }
        drop(self.held.take());
        if let Some(trace) = &self.trace {
            if self.requests != 0 {
                trace.mark(Stage::SlotReleased);
            }
            if self.bytes != 0 {
                trace.mark(Stage::BytesReleased);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn one_protocol_cannot_borrow_others_starting_credits() {
        let pool = Credits::new(4, 400, 100, [true; 3]).unwrap();
        assert_eq!(pool.class_launch_capacity(Class::S3), 2);
        assert_eq!(pool.class_launch_capacity(Class::Other), 1);

        let s3 = pool.acquire(Class::S3, 2, 200).unwrap();
        assert!(pool.acquire(Class::S3, 1, 0).is_err());
        let nfs = pool.acquire(Class::Nfs, 1, 100).unwrap();
        let mut block = pool.acquire(Class::Block, 1, 90).unwrap();
        assert!(block.extend_bytes(101).is_err());
        block.extend_bytes(100).unwrap();
        assert_eq!(pool.stats().peak_bytes, 400);
        drop((block, nfs, s3));
        assert!(
            pool.stats()
                .classes
                .iter()
                .all(|row| row.requests == 0 && row.bytes == 0)
        );
        assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.effective_requests.0.load(Ordering::Relaxed), 3);
        assert_eq!(pool.effective_bytes.0.load(Ordering::Relaxed), 300);
    }

    #[test]
    fn fast_path_uncontended_records_zero_wait_ns() {
        let pool = Credits::new(4, 4096, 1024, [true; 3]).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(1);

        let mut c1 = pool.acquire(Class::S3, 1, 512).unwrap();
        c1.extend_bytes(1024).unwrap();
        let c2 = pool.acquire_until(Class::S3, 512, deadline).unwrap();
        let c3 = pool.reserve_bytes_until(Class::S3, 256, deadline).unwrap();

        let row = pool.stats().classes[Class::S3 as usize];
        assert_eq!(row.accepted, 2);
        assert_eq!(row.denied, 0);
        assert_eq!(row.admission_wait_ns, 0);
        drop((c1, c2, c3));
        assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn contended_sync_wait_records_nonzero_wait_ns_and_timeout_denies() {
        let pool = Credits::new(1, 1024, 1024, [false; 3]).unwrap();
        let held = pool.acquire(Class::Block, 1, 1024).unwrap();

        let timeout_err = pool.acquire_until(
            Class::Block,
            512,
            Instant::now() + std::time::Duration::from_millis(10),
        );
        assert!(matches!(timeout_err, Err(Error::ResourceExhausted(_))));
        let after_timeout = pool.stats().classes[Class::Block as usize];
        assert_eq!(after_timeout.denied, 1);
        assert!(after_timeout.admission_wait_ns > 0);

        let pool_t = pool.clone();
        let waiter = std::thread::spawn(move || {
            pool_t.acquire_until(
                Class::Block,
                512,
                Instant::now() + std::time::Duration::from_secs(2),
            )
        });
        while pool.synchronous_waiters.0.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(std::time::Duration::from_millis(5));
        drop(held);
        let granted = waiter.join().unwrap().unwrap();
        let after_grant = pool.stats().classes[Class::Block as usize];
        assert_eq!(after_grant.accepted, 2);
        assert!(after_grant.admission_wait_ns > after_timeout.admission_wait_ns);
        drop(granted);
        assert_eq!(pool.synchronous_waiters.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn multithreaded_contention_preserves_protected_floor_and_zero_leaks() {
        let pool = Credits::new(6, 600, 100, [true; 3]).unwrap();
        let workers = 8;
        let iters = 600;
        let barrier = Barrier::new(workers);

        std::thread::scope(|scope| {
            for tid in 0..workers {
                let pool = &pool;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let class = Class::ALL[tid % Class::ALL.len()];
                    for step in 0..iters {
                        let bytes = 40 + (step % 4) * 30;
                        if let Ok(mut credit) = pool.acquire(class, 1, bytes) {
                            if step % 3 == 0 {
                                let _ = credit.extend_bytes(bytes + 50);
                            }
                            let stats = pool.stats();
                            assert!(stats.peak_requests <= 6);
                            assert!(stats.peak_bytes <= 600);
                        }
                        if step % 5 == 0
                            && let Some((count, extra)) = pool.reserve_available(class, 2, 50)
                        {
                            assert!((1..=2).contains(&count));
                            drop(extra);
                        }
                        if step % 7 == 0 {
                            drop(pool.try_reserve_bytes(class, 25));
                        }
                    }
                });
            }
        });

        let stats = pool.stats();
        assert!(stats.peak_requests <= 6);
        assert!(stats.peak_bytes <= 600);
        assert!(
            stats
                .classes
                .iter()
                .all(|row| row.requests == 0 && row.bytes == 0)
        );
        assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.effective_requests.0.load(Ordering::Relaxed), 3);
        assert_eq!(pool.effective_bytes.0.load(Ordering::Relaxed), 300);
    }

    #[test]
    fn protected_floor_never_starves_under_non_foreground_storm() {
        let pool = Credits::new(4, 400, 100, [true; 3]).unwrap();
        let workers = 6;
        let iters = 800;
        let barrier = Barrier::new(workers);

        std::thread::scope(|scope| {
            for tid in 0..workers {
                let pool = &pool;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    if tid < 3 {
                        // Foreground classes stay strictly within their protected 1-req/100B floor
                        // and must never fail even while background/other classes hammer the pool.
                        let fg = FOREGROUND[tid];
                        for _ in 0..iters {
                            let mut c = pool.acquire(fg, 1, 60).unwrap();
                            c.extend_bytes(100).unwrap();
                            drop(c);
                        }
                    } else {
                        let non_fg = [Class::Background, Class::Control, Class::Other][tid - 3];
                        for _ in 0..iters {
                            if let Ok(c) = pool.acquire(non_fg, 1, 100) {
                                // Non-foreground can never observe > 1 req or > 100B usable from shared pool.
                                drop(c);
                            }
                        }
                    }
                });
            }
        });

        let stats = pool.stats();
        for fg in FOREGROUND {
            let row = stats.classes[fg as usize];
            assert_eq!(row.denied, 0);
            assert_eq!(row.accepted, iters as u64);
            assert_eq!(row.requests, 0);
            assert_eq!(row.bytes, 0);
        }
        assert!(stats.peak_requests <= 4);
        assert!(stats.peak_bytes <= 400);
        assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.effective_requests.0.load(Ordering::Relaxed), 3);
        assert_eq!(pool.effective_bytes.0.load(Ordering::Relaxed), 300);
    }

    #[test]
    fn sync_waiters_never_miss_wakeup_under_rapid_contended_cycles() {
        let pool = Credits::new(2, 200, 50, [false; 3]).unwrap();
        let waiters = 6;
        let cycles = 100;
        let barrier = Barrier::new(waiters);

        std::thread::scope(|scope| {
            for tid in 0..waiters {
                let pool = &pool;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let class = Class::ALL[tid % Class::ALL.len()];
                    for _ in 0..cycles {
                        let credit = pool
                            .acquire_until(
                                class,
                                100,
                                Instant::now() + std::time::Duration::from_secs(5),
                            )
                            .unwrap();
                        std::thread::yield_now();
                        drop(credit);
                    }
                });
            }
        });

        let stats = pool.stats();
        let total_accepted: u64 = stats.classes.iter().map(|row| row.accepted).sum();
        let total_denied: u64 = stats.classes.iter().map(|row| row.denied).sum();
        assert_eq!(total_accepted, (waiters * cycles) as u64);
        assert_eq!(total_denied, 0);
        assert_eq!(pool.synchronous_waiters.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "async-admission")]
    #[test]
    fn drop_skips_watch_notify_when_no_async_waiter_exists() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let pool = Credits::new(2, 1024, 512, [false; 3]).unwrap();
        let rx = pool.released.subscribe();
        assert!(!rx.has_changed().unwrap());

        let credit = pool.acquire(Class::S3, 1, 256).unwrap();
        drop(credit);
        assert_eq!(pool.async_waiters.0.load(Ordering::Relaxed), 0);
        assert!(
            !rx.has_changed().unwrap(),
            "Credit::drop must skip watch::Sender::send_replace when async_waiters == 0"
        );

        let mut cx = Context::from_waker(Waker::noop());
        let fut = pin!(pool.acquire_async(
            Class::S3,
            256,
            tokio::time::Instant::now() + std::time::Duration::from_secs(1),
        ));
        let poll = fut.poll(&mut cx);
        let Poll::Ready(Ok(async_credit)) = poll else {
            panic!("expected immediate Poll::Ready on uncontended acquire_async");
        };
        assert_eq!(pool.async_waiters.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            pool.stats().classes[Class::S3 as usize].admission_wait_ns,
            0
        );
        drop(async_credit);
        assert!(!rx.has_changed().unwrap());

        let held = pool.acquire(Class::S3, 2, 1024).unwrap();
        let expired = pin!(pool.reserve_bytes_async(
            Class::S3,
            128,
            tokio::time::Instant::now() - std::time::Duration::from_millis(1),
        ));
        let Poll::Ready(Err(Error::ResourceExhausted(_))) = expired.poll(&mut cx) else {
            panic!("expected immediate Err(ResourceExhausted) on expired async deadline");
        };
        assert_eq!(pool.async_waiters.0.load(Ordering::Relaxed), 0);
        assert_eq!(pool.stats().classes[Class::S3 as usize].denied, 1);
        drop(held);
        assert!(!rx.has_changed().unwrap());
    }
}
