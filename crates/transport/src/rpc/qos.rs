//! 3-tier deterministic QoS priority scheduler (`P0 > P1 > P2`) and `MemoryReserve`-backed
//! credit flow control for `GJRPC01` connections.

use super::frame::{CREDIT_UNIT_BYTES, QosTier, opcode};
use crate::server::MemoryReserve;
use crate::wire::{self, agent as agent_wire};
use model::{CachePadded, Error, MutexExt, Result};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

/// Deterministically map a `:7000` route path to its `GJRPC01` opcode.
pub fn opcode_for_route(path: &str) -> u8 {
    match path {
        "/v1/repl/quorum/replicate" => opcode::QUORUM_REPLICATE,
        "/v1/repl/quorum/fence" => opcode::QUORUM_FENCE,
        "/v1/repl/quorum/fetch" => opcode::QUORUM_FETCH,
        "/v1/agent/status" => opcode::AGENT_STATUS,
        "/v1/agent/admin" => opcode::AGENT_ADMIN,
        "/v1/control" => opcode::CONTROL,

        "/v1/block" => opcode::BLOCK,
        "/v1/block/read" => opcode::BLOCK_READ,
        "/v1/block/admin" => opcode::BLOCK_ADMIN,
        "/v1/objects" => opcode::OBJECTS,
        "/v1/objects/read" => opcode::OBJECTS_READ,
        "/v1/objects/write" => opcode::OBJECTS_WRITE,
        "/v1/objects/activation" => opcode::OBJECTS_ACTIVATION,
        "/v1/objects/clone" => opcode::OBJECTS_CLONE,
        "/v1/files" => opcode::FILES,
        "/v1/files/read" => opcode::FILES_READ,
        "/v1/files/write" => opcode::FILES_WRITE,
        "/v1/state" => opcode::STATE,
        "/v1/catalog" => opcode::CATALOG,
        "/v1/metadata" => opcode::METADATA,
        "/v1/blob/prepare" => opcode::BLOB_PREPARE,
        "/v1/blob/read" => opcode::BLOB_READ,
        "/v1/blob/apply" => opcode::BLOB_APPLY,
        "/v1/table/op" => opcode::TABLE_OP,
        "/v1/table/split" => opcode::TABLE_SPLIT,

        "/v1/repl/shard/put" => opcode::SHARD_PUT,
        "/v1/repl/shard/get" => opcode::SHARD_GET,
        "/v1/repl/shard/get_range" => opcode::SHARD_GET_RANGE,
        "/v1/repl/shard/head" => opcode::SHARD_HEAD,
        "/v1/repl/shard/delete" => opcode::SHARD_DELETE,
        "/v1/agent/telemetry" => opcode::AGENT_TELEMETRY,
        "/v1/table/admin" => opcode::TABLE_ADMIN,

        _ => opcode::CUSTOM_PATH,
    }
}

/// Deterministically map a `:7000` route path to its QoS tier (`P0` / `P1` / `P2`).
pub fn tier_for_route(path: &str) -> QosTier {
    tier_for_opcode(opcode_for_route(path))
}

/// Deterministically map a `:7000` route + optional request wire prefix to its QoS tier.
///
/// Inspects `/v1/agent/admin` command bytes so term-promotion / step-down / node-state
/// execute at `P0`, whereas background GC / reconcile / segment-seal / capacity run at `P2`.
pub fn tier_for_request(path: &str, wire_prefix: &[u8]) -> QosTier {
    if path == agent_wire::PATH_ADMIN
        && wire_prefix.len() >= wire::REQUEST_MAGIC.len() + 3
        && &wire_prefix[..wire::REQUEST_MAGIC.len()] == wire::REQUEST_MAGIC
    {
        let cmd = wire_prefix[wire::REQUEST_MAGIC.len() + 2];
        return match cmd {
            agent_wire::CMD_TRIGGER_ONLINE_GC
            | agent_wire::CMD_TRIGGER_RECONCILE
            | agent_wire::CMD_SEAL_SEGMENT
            | agent_wire::CMD_ANALYZE_CAPACITY => QosTier::P2,
            _ => QosTier::P0,
        };
    }
    tier_for_route(path)
}

/// Deterministically map a `GJRPC01` opcode to its QoS tier (`P0` / `P1` / `P2`).
pub fn tier_for_opcode(op: u8) -> QosTier {
    match op {
        opcode::CREDIT
        | opcode::QUORUM_REPLICATE
        | opcode::QUORUM_FENCE
        | opcode::QUORUM_FETCH
        | opcode::AGENT_STATUS
        | opcode::AGENT_ADMIN
        | opcode::CONTROL => QosTier::P0,

        opcode::SHARD_PUT
        | opcode::SHARD_GET
        | opcode::SHARD_GET_RANGE
        | opcode::SHARD_HEAD
        | opcode::SHARD_DELETE
        | opcode::AGENT_TELEMETRY
        | opcode::TABLE_ADMIN => QosTier::P2,

        _ => QosTier::P1,
    }
}

/// Maximum buffered frames per non-critical QoS data tier (`P1`, `P2`) before shedding load.
/// `P0` frames (`FLAG_CREDIT`, quorum consensus, fencing) bypass this cap so control traffic
/// is never dropped under data-plane saturation.
pub const MAX_QOS_DATA_QUEUE_LEN: usize = 4096;

/// Strict 3-tier priority queue (`P0 > P1 > P2`) feeding a multiplexed connection writer.
pub struct QosScheduler<T> {
    queues: [CachePadded<Mutex<VecDeque<T>>>; 3],
    non_empty_mask: CachePadded<AtomicU8>,
    closed: AtomicBool,
    notify: Notify,
    p0_notify: Notify,
    close_notify: Notify,
}

impl<T> Default for QosScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> QosScheduler<T> {
    pub fn new() -> Self {
        Self {
            queues: [
                CachePadded::new(Mutex::new(VecDeque::new())),
                CachePadded::new(Mutex::new(VecDeque::new())),
                CachePadded::new(Mutex::new(VecDeque::new())),
            ],
            non_empty_mask: CachePadded::new(AtomicU8::new(0)),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            p0_notify: Notify::new(),
            close_notify: Notify::new(),
        }
    }

    pub fn push(&self, tier: QosTier, item: T) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
        }
        let idx = tier as usize;
        let bit = 1u8 << idx;
        {
            let mut queue = self.queues[idx].lock_or_recover();
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
            }
            if matches!(tier, QosTier::P1 | QosTier::P2) && queue.len() >= MAX_QOS_DATA_QUEUE_LEN {
                return Err(Error::ResourceExhausted(format!(
                    "GJRPC01 {tier:?} send queue exhausted"
                )));
            }
            queue.push_back(item);
            // Set the tier bit while holding its shard mutex so consumers cannot observe an empty mask.
            self.non_empty_mask.fetch_or(bit, Ordering::SeqCst);
        }
        if tier == QosTier::P0 {
            self.p0_notify.notify_one();
        }
        self.notify.notify_one();
        Ok(())
    }

    /// Re-insert an un-coalesced or preempted frame at the front of its tier queue.
    pub fn push_front(&self, tier: QosTier, item: T) {
        let idx = tier as usize;
        let bit = 1u8 << idx;
        {
            let mut queue = self.queues[idx].lock_or_recover();
            queue.push_front(item);
            self.non_empty_mask.fetch_or(bit, Ordering::SeqCst);
        }
        if tier == QosTier::P0 {
            self.p0_notify.notify_one();
        }
        self.notify.notify_one();
    }

    pub fn try_pop(&self) -> Option<T> {
        loop {
            let mask = self.non_empty_mask.load(Ordering::SeqCst);
            if mask == 0 {
                return None;
            }
            for idx in 0..3 {
                let bit = 1u8 << idx;
                if (mask & bit) == 0 {
                    continue;
                }
                let mut queue = self.queues[idx].lock_or_recover();
                let item = queue.pop_front();
                if queue.is_empty() {
                    self.non_empty_mask.fetch_and(!bit, Ordering::SeqCst);
                }
                if item.is_some() {
                    return item;
                }
            }
        }
    }

    pub fn try_pop_p0(&self) -> Option<T> {
        let bit = 1u8 << (QosTier::P0 as usize);
        if (self.non_empty_mask.load(Ordering::SeqCst) & bit) == 0 {
            return None;
        }
        let mut queue = self.queues[QosTier::P0 as usize].lock_or_recover();
        let item = queue.pop_front();
        if queue.is_empty() {
            self.non_empty_mask.fetch_and(!bit, Ordering::SeqCst);
        }
        item
    }

    pub fn p0_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.p0_notify.notified()
    }

    pub async fn pop_async(&self) -> Option<T> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_pop() {
                return Some(item);
            }
            if self.closed.load(Ordering::Acquire) {
                return self.try_pop();
            }
            notified.await;
        }
    }

    pub async fn closed(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
            self.p0_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// Credit-based flow-control gate integrating [`MemoryReserve`] and 4 KiB window permits.
///
/// Tracks receive buffer budget (`available_bytes`) so overloaded receivers refuse/stall
/// excess frames before OOM, and tracks peer send window (`send_window_bytes`) so senders
/// pause when the peer's advertised credit window hits 0 until replenished via `FLAG_CREDIT`.
pub struct CreditGate {
    max_window_bytes: usize,
    available_bytes: AtomicUsize,
    send_window_bytes: AtomicUsize,
    memory_reserve: Option<Arc<MemoryReserve>>,
    recv_notify: Notify,
    send_notify: Notify,
}

impl CreditGate {
    pub fn new(initial_window_bytes: usize, memory_reserve: Option<Arc<MemoryReserve>>) -> Self {
        let cap = initial_window_bytes.max(CREDIT_UNIT_BYTES);
        Self {
            max_window_bytes: cap,
            available_bytes: AtomicUsize::new(cap),
            send_window_bytes: AtomicUsize::new(cap),
            memory_reserve,
            recv_notify: Notify::new(),
            send_notify: Notify::new(),
        }
    }

    #[allow(dead_code)]
    pub fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn available_bytes(&self) -> usize {
        self.available_bytes.load(Ordering::Acquire)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn send_window_bytes(&self) -> usize {
        self.send_window_bytes.load(Ordering::Acquire)
    }

    /// Current receive credit window in 4 KiB units (clamped to `u16::MAX`).
    pub fn window_units(&self) -> u16 {
        let bytes = self.available_bytes.load(Ordering::Acquire);
        (bytes / CREDIT_UNIT_BYTES).min(usize::from(u16::MAX)) as u16
    }

    /// Non-blocking attempt to reserve `bytes` from receive window + `MemoryReserve`.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<CreditLease> {
        if bytes > self.max_window_bytes {
            return Err(Error::ResourceExhausted(
                "frame exceeds connection credit window".into(),
            ));
        }
        let mut cur = self.available_bytes.load(Ordering::Acquire);
        loop {
            if cur < bytes {
                return Err(Error::ResourceExhausted(
                    "GJRPC01 receive credit window exhausted".into(),
                ));
            }
            match self.available_bytes.compare_exchange_weak(
                cur,
                cur - bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        let mem = match &self.memory_reserve {
            Some(reserve) if bytes > 0 => match reserve(bytes) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    self.available_bytes.fetch_add(bytes, Ordering::Release);
                    self.recv_notify.notify_waiters();
                    return Err(err);
                }
            },
            _ => None,
        };
        Ok(CreditLease {
            gate: if bytes > 0 || mem.is_some() {
                Some(self.clone())
            } else {
                None
            },
            bytes,
            _memory: mem,
        })
    }

    /// Acquire receive credit + `MemoryReserve`, applying backpressure up to `timeout` when empty.
    pub async fn acquire_receive(
        self: &Arc<Self>,
        bytes: usize,
        timeout: Duration,
    ) -> Result<CreditLease> {
        if bytes > self.max_window_bytes {
            return Err(Error::ResourceExhausted(
                "frame exceeds connection credit window".into(),
            ));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.recv_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_reserve(bytes) {
                Ok(lease) => return Ok(lease),
                Err(Error::ResourceExhausted(_))
                    if self.available_bytes.load(Ordering::Acquire) < bytes =>
                {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(Error::ResourceExhausted(
                            "GJRPC01 receive credit backpressure timed out".into(),
                        ));
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        return Err(Error::ResourceExhausted(
                            "GJRPC01 receive credit backpressure timed out".into(),
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Non-blocking attempt to deduct `bytes` from the peer's advertised send credit window.
    pub fn try_consume_send_credit(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let charge = bytes.min(self.max_window_bytes);
        let mut cur = self.send_window_bytes.load(Ordering::Acquire);
        while cur >= charge {
            match self.send_window_bytes.compare_exchange_weak(
                cur,
                cur - charge,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    pub fn send_credit_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.send_notify.notified()
    }

    /// Consume `bytes` from the peer's advertised send credit window (backpressure when 0).
    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn consume_send_credit(&self, bytes: usize, timeout: Duration) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.send_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.try_consume_send_credit(bytes) {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Error::OutcomeUnknown(
                    "GJRPC01 peer send credit window remained 0".into(),
                ));
            }
        }
    }

    /// Replenish the send window from a peer's `credit_window` advertisement (4 KiB units).
    pub fn grant_send_credit(&self, units: u16) {
        if units == 0 {
            return;
        }
        let granted = usize::from(units).saturating_mul(CREDIT_UNIT_BYTES);
        let mut cur = self.send_window_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(granted).min(self.max_window_bytes);
            match self.send_window_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.send_notify.notify_waiters();
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            self.available_bytes.fetch_add(bytes, Ordering::Release);
            self.recv_notify.notify_waiters();
        }
    }
}

/// RAII lease holding connection receive credit and optional [`MemoryReserve`] guard.
#[must_use = "CreditLease releases receive credit and memory reserve when dropped"]
pub struct CreditLease {
    gate: Option<Arc<CreditGate>>,
    bytes: usize,
    _memory: Option<Box<dyn Send + Sync>>,
}

impl std::fmt::Debug for CreditLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreditLease")
            .field("bytes", &self.bytes)
            .field("has_memory_guard", &self._memory.is_some())
            .finish()
    }
}

impl CreditLease {
    #[allow(dead_code)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Explicitly release this credit lease before scope exit.
    #[allow(dead_code)]
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        self._memory = None;
        if let Some(gate) = self.gate.take() {
            gate.release(bytes);
        }
    }
}

impl Drop for CreditLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_tier_mapping_is_deterministic() {
        assert_eq!(tier_for_route("/v1/repl/quorum/replicate"), QosTier::P0);
        assert_eq!(tier_for_route("/v1/repl/quorum/fence"), QosTier::P0);
        assert_eq!(tier_for_route("/v1/agent/status"), QosTier::P0);
        assert_eq!(tier_for_route("/v1/control"), QosTier::P0);

        assert_eq!(tier_for_route("/v1/table/op"), QosTier::P1);
        assert_eq!(tier_for_route("/v1/block"), QosTier::P1);
        assert_eq!(tier_for_route("/v1/objects/write"), QosTier::P1);
        assert_eq!(tier_for_route("/v1/files/read"), QosTier::P1);
        assert_eq!(tier_for_route("/v1/metadata"), QosTier::P1);

        assert_eq!(tier_for_route("/v1/repl/shard/put"), QosTier::P2);
        assert_eq!(tier_for_route("/v1/agent/telemetry"), QosTier::P2);
        assert_eq!(tier_for_route("/v1/table/admin"), QosTier::P2);
    }

    #[test]
    fn qos_scheduler_preempts_p2_and_p1_with_p0() {
        let sched = QosScheduler::new();
        sched.push(QosTier::P2, "p2-a").unwrap();
        sched.push(QosTier::P2, "p2-b").unwrap();
        sched.push(QosTier::P1, "p1-a").unwrap();
        sched.push(QosTier::P0, "p0-a").unwrap();
        sched.push(QosTier::P1, "p1-b").unwrap();
        sched.push(QosTier::P0, "p0-b").unwrap();

        let mut drained = Vec::new();
        while let Some(item) = sched.try_pop() {
            drained.push(item);
        }
        assert_eq!(
            drained,
            vec!["p0-a", "p0-b", "p1-a", "p1-b", "p2-a", "p2-b"]
        );
    }

    #[tokio::test]
    async fn credit_gate_enforces_backpressure_and_memory_reserve() {
        let denied = Arc::new(AtomicBool::new(false));
        let denied_c = denied.clone();
        let reserve: Arc<MemoryReserve> = Arc::new(move |_| {
            if denied_c.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("reserve full".into()));
            }
            Ok(Box::new(()))
        });
        let gate = Arc::new(CreditGate::new(8192, Some(reserve)));

        let lease1 = gate.try_reserve(4096).unwrap();
        let lease2 = gate.try_reserve(4096).unwrap();
        assert_eq!(gate.available_bytes(), 0);
        assert_eq!(gate.window_units(), 0);

        // Window at 0 -> non-blocking reserve fails closed.
        assert!(matches!(
            gate.try_reserve(4096),
            Err(Error::ResourceExhausted(_))
        ));

        // Async acquire unblocks when lease1 is dropped.
        let gate_c = gate.clone();
        let waiter = tokio::spawn(async move {
            gate_c
                .acquire_receive(4096, Duration::from_secs(2))
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(lease1);
        let lease3 = waiter.await.unwrap();
        drop((lease2, lease3));
        assert_eq!(gate.available_bytes(), 8192);

        // MemoryReserve rejection restores available_bytes cleanly.
        denied.store(true, Ordering::Release);
        assert!(matches!(
            gate.try_reserve(4096),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(gate.available_bytes(), 8192);

        // Send window backpressure blocks when exhausted and resumes on grant_send_credit.
        gate.consume_send_credit(8192, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(gate.send_window_bytes(), 0);
        let gate_s = gate.clone();
        let sender = tokio::spawn(async move {
            gate_s
                .consume_send_credit(4096, Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.grant_send_credit(1);
        sender.await.unwrap().unwrap();
    }

    #[test]
    fn qos_scheduler_bounds_data_queues_and_preserves_p0_and_push_front() {
        let sched = QosScheduler::new();
        for i in 0..MAX_QOS_DATA_QUEUE_LEN {
            sched.push(QosTier::P1, i).unwrap();
            sched.push(QosTier::P2, i).unwrap();
        }
        assert!(matches!(
            sched.push(QosTier::P1, 9999),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            sched.push(QosTier::P2, 9999),
            Err(Error::ResourceExhausted(_))
        ));
        // P0 must still accept critical control/credit/fence frames even when P1 & P2 are saturated.
        for i in 0..16 {
            sched.push(QosTier::P0, i).unwrap();
        }
        assert_eq!(sched.try_pop_p0(), Some(0));
        sched.push_front(QosTier::P0, 42);
        assert_eq!(sched.try_pop_p0(), Some(42));
        sched.push_front(QosTier::P1, 777_777);
        while sched.try_pop_p0().is_some() {}
        assert_eq!(sched.try_pop(), Some(777_777));
    }

    #[test]
    fn credit_gate_try_consume_send_credit_is_nonblocking() {
        let gate = CreditGate::new(8192, None);
        assert!(gate.try_consume_send_credit(0));
        assert!(gate.try_consume_send_credit(4096));
        assert_eq!(gate.send_window_bytes(), 4096);
        assert!(!gate.try_consume_send_credit(8192));
        assert_eq!(gate.send_window_bytes(), 4096);
        assert!(gate.try_consume_send_credit(4096));
        assert_eq!(gate.send_window_bytes(), 0);
        assert!(!gate.try_consume_send_credit(1));
    }

    #[test]
    fn qos_scheduler_try_pop_p0_preserves_p1_p2_non_empty_bits() {
        let sched = QosScheduler::new();
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0);

        sched.push(QosTier::P2, "p2").unwrap();
        sched.push(QosTier::P1, "p1").unwrap();
        sched.push(QosTier::P0, "p0").unwrap();
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0b111);

        assert_eq!(sched.try_pop_p0(), Some("p0"));
        assert_eq!(sched.try_pop_p0(), None);
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0b110);

        assert_eq!(sched.try_pop(), Some("p1"));
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0b100);
        assert_eq!(sched.try_pop(), Some("p2"));
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0);
        assert_eq!(sched.try_pop(), None);
    }

    #[test]
    fn qos_scheduler_concurrent_producers_and_consumers_never_lose_or_duplicate_items() {
        const PRODUCERS_PER_TIER: usize = 2;
        const ITEMS_PER_PRODUCER: usize = 1000;
        const TOTAL_ITEMS: usize = PRODUCERS_PER_TIER * 3 * ITEMS_PER_PRODUCER;

        let sched = Arc::new(QosScheduler::new());
        let producers_done = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(PRODUCERS_PER_TIER * 3 + 3));
        let seen: Vec<AtomicBool> = (0..TOTAL_ITEMS).map(|_| AtomicBool::new(false)).collect();
        let popped_count = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|scope| {
            let tiers = [QosTier::P0, QosTier::P1, QosTier::P2];
            for (tier_idx, &tier) in tiers.iter().enumerate() {
                for p in 0..PRODUCERS_PER_TIER {
                    let s = Arc::clone(&sched);
                    let done = Arc::clone(&producers_done);
                    let b = Arc::clone(&barrier);
                    let base = (tier_idx * PRODUCERS_PER_TIER + p) * ITEMS_PER_PRODUCER;
                    scope.spawn(move || {
                        b.wait();
                        for i in 0..ITEMS_PER_PRODUCER {
                            let id = base + i;
                            if i % 7 == 0 {
                                s.push_front(tier, id);
                            } else {
                                s.push(tier, id).unwrap();
                            }
                        }
                        done.fetch_add(1, Ordering::Release);
                    });
                }
            }

            // 2 general consumers + 1 P0-preempting consumer running concurrently.
            for c in 0..3 {
                let s = Arc::clone(&sched);
                let done = Arc::clone(&producers_done);
                let b = Arc::clone(&barrier);
                let seen_ref = &seen;
                let count = Arc::clone(&popped_count);
                scope.spawn(move || {
                    b.wait();
                    loop {
                        let item = if c == 2 { s.try_pop_p0() } else { s.try_pop() };
                        if let Some(id) = item {
                            assert!(
                                !seen_ref[id].swap(true, Ordering::AcqRel),
                                "duplicate item {id} popped"
                            );
                            count.fetch_add(1, Ordering::AcqRel);
                        } else if done.load(Ordering::Acquire) == PRODUCERS_PER_TIER * 3 {
                            // Final drain for any remaining items after all producers finished.
                            while let Some(rem) = s.try_pop() {
                                assert!(
                                    !seen_ref[rem].swap(true, Ordering::AcqRel),
                                    "duplicate item {rem} popped"
                                );
                                count.fetch_add(1, Ordering::AcqRel);
                            }
                            break;
                        } else {
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });

        assert_eq!(popped_count.load(Ordering::Acquire), TOTAL_ITEMS);
        assert!(seen.iter().all(|flag| flag.load(Ordering::Acquire)));
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0);
        assert_eq!(sched.try_pop(), None);
    }
}
