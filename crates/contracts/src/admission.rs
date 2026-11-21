//! Node-local credits. This gate bounds requests and their buffer footprint without
//! allocating buffers or changing the underlying Store's actual memory budget.
use model::{
    Error, Result,
    io::{
        Class,
        trace::{Span, Stage, Trace},
    },
};
use std::{
    sync::{Arc, Condvar, Mutex},
    time::Instant,
};

const FOREGROUND: [Class; 3] = [Class::Block, Class::S3, Class::Nfs];

pub struct Credits {
    requests: usize,
    bytes: usize,
    enabled: [bool; FOREGROUND.len()],
    protected_requests: usize,
    protected_bytes: usize,
    usage: Mutex<Usage>,
    changed: Condvar,
    released: tokio::sync::watch::Sender<()>,
    staged: bool,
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
struct Usage {
    classes: [ClassStats; 6],
    requests: usize,
    bytes: usize,
    peak_requests: usize,
    peak_bytes: usize,
    synchronous_waiters: usize,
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
        Self::configured(requests, bytes, start_bytes, enabled, false)
    }

    pub fn configured(
        requests: usize,
        bytes: usize,
        start_bytes: usize,
        enabled: [bool; FOREGROUND.len()],
        staged: bool,
    ) -> Result<Arc<Self>> {
        if requests == 0 || bytes == 0 || start_bytes == 0 {
            return Err(Error::InvalidArgument(
                "node credit limits must be positive",
            ));
        }
        let classes = enabled.iter().filter(|active| **active).count().max(1);
        Ok(Arc::new(Self {
            requests,
            bytes,
            enabled,
            protected_requests: usize::from(requests >= classes),
            protected_bytes: start_bytes.min(bytes / classes),
            usage: Mutex::new(Usage::default()),
            changed: Condvar::new(),
            released: tokio::sync::watch::Sender::new(()),
            staged,
        }))
    }

    pub fn staged(&self) -> bool {
        self.staged
    }

    /// Maximum simultaneous starts this class could occupy under the original gate.
    pub fn class_launch_capacity(&self, class: Class) -> usize {
        self.available(&Usage::default(), class).0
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
        let now = Instant::now();
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                account(&mut usage, class, now, false)?;
            }
            if self.grant(&mut usage, class, requests, bytes) {
                account(&mut usage, class, now, true)?;
                return Ok(self.lease(class, requests, bytes));
            }
            usage.synchronous_waiters += 1;
            (usage, _) = self
                .changed
                .wait_timeout(usage, remaining)
                .unwrap_or_else(|e| e.into_inner());
            usage.synchronous_waiters -= 1;
        }
    }

    pub async fn acquire_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 1, bytes, deadline).await
    }

    pub async fn reserve_bytes_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 0, bytes, deadline).await
    }

    async fn acquire_weighted_async(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        let now = Instant::now();
        let mut released = None::<tokio::sync::watch::Receiver<()>>;
        loop {
            {
                let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
                if tokio::time::Instant::now() >= deadline {
                    account(&mut usage, class, now, false)?;
                }
                if self.grant(&mut usage, class, requests, bytes) {
                    account(&mut usage, class, now, true)?;
                    return Ok(self.lease(class, requests, bytes));
                }
                if released.is_none() {
                    // Subscribe before dropping the state lock, so no release can be missed.
                    released = Some(self.released.subscribe());
                }
            }
            if let Some(released) = &mut released {
                let _ = tokio::time::timeout_at(deadline, released.changed()).await;
            }
        }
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
        let now = Instant::now();
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        let granted = self.grant(&mut usage, class, requests, bytes);
        account(&mut usage, class, now, granted)
    }

    /// Speculative lookahead uses only available credits and reports no request rejection.
    pub fn reserve_available(
        self: &Arc<Self>,
        class: Class,
        maximum: usize,
        bytes_per_request: usize,
    ) -> Option<(usize, Credit)> {
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        let (requests, bytes) = self.available(&usage, class);
        let count = maximum
            .min(requests)
            .min(bytes.checked_div(bytes_per_request).unwrap_or(usize::MAX));
        if count == 0 {
            return None;
        }
        let bytes = count * bytes_per_request;
        Self::reserve(&mut usage, class, count, bytes);
        Some((count, self.lease(class, count, bytes)))
    }

    /// A queued frame can reuse the current connection's serial execution slot.
    pub fn try_reserve_bytes(self: &Arc<Self>, class: Class, bytes: usize) -> Option<Credit> {
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        self.grant(&mut usage, class, 0, bytes)
            .then(|| self.lease(class, 0, bytes))
    }

    fn available(&self, usage: &Usage, class: Class) -> (usize, usize) {
        let (mut request_floor, mut byte_floor) = (0, 0);
        for (peer, enabled) in FOREGROUND.into_iter().zip(self.enabled) {
            if enabled && peer != class {
                let peer = &usage.classes[peer as usize];
                request_floor += self.protected_requests.saturating_sub(peer.requests);
                byte_floor += self.protected_bytes.saturating_sub(peer.bytes);
            }
        }
        (
            self.requests
                .saturating_sub(usage.requests.saturating_add(request_floor)),
            self.bytes
                .saturating_sub(usage.bytes.saturating_add(byte_floor)),
        )
    }

    fn grant(&self, usage: &mut Usage, class: Class, requests: usize, bytes: usize) -> bool {
        let (free_requests, free_bytes) = self.available(usage, class);
        if requests > free_requests || bytes > free_bytes {
            return false;
        }
        Self::reserve(usage, class, requests, bytes);
        let row = &mut usage.classes[class as usize];
        row.accepted = row.accepted.saturating_add(requests as u64);
        true
    }

    fn reserve(usage: &mut Usage, class: Class, requests: usize, bytes: usize) {
        usage.requests += requests;
        usage.bytes += bytes;
        usage.peak_requests = usage.peak_requests.max(usage.requests);
        usage.peak_bytes = usage.peak_bytes.max(usage.bytes);
        let row = &mut usage.classes[class as usize];
        row.requests += requests;
        row.bytes += bytes;
    }

    pub fn stats(&self) -> CreditStats {
        let usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        CreditStats {
            max_requests: self.requests,
            max_bytes: self.bytes,
            peak_requests: usage.peak_requests,
            peak_bytes: usage.peak_bytes,
            classes: usage.classes,
        }
    }
}

fn account(usage: &mut Usage, class: Class, since: Instant, granted: bool) -> Result<()> {
    let wait = since.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    let row = &mut usage.classes[class as usize];
    row.admission_wait_ns = row.admission_wait_ns.saturating_add(wait);
    if granted {
        return Ok(());
    }
    row.denied = row.denied.saturating_add(1);
    Err(Error::ResourceExhausted(
        "node request or byte credits are busy".into(),
    ))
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
        let mut usage = self.owner.usage.lock().unwrap_or_else(|e| e.into_inner());
        usage.requests -= self.requests;
        usage.bytes -= self.bytes;
        let row = &mut usage.classes[self.class as usize];
        row.requests -= self.requests;
        row.bytes -= self.bytes;
        let blocked = usage.synchronous_waiters != 0;
        drop(usage);
        drop(self.held.take());
        if let Some(trace) = &self.trace {
            if self.requests != 0 {
                trace.mark(Stage::SlotReleased);
            }
            if self.bytes != 0 {
                trace.mark(Stage::BytesReleased);
            }
        }
        if blocked {
            self.owner.changed.notify_all();
        }
        if self.owner.released.receiver_count() != 0 {
            self.owner.released.send_replace(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_protocol_cannot_borrow_others_starting_credits() {
        let pool = Credits::new(4, 400, 100, [true; 3]).unwrap();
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
    }
}
