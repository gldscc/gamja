#![forbid(unsafe_code)]
//! Zero-ms write-path ransomware detector (`pool::shield::ShieldDetector`), principal
//! quarantine enforcement, and `__gamja_shield` `StateStore` adapter for `gamja-agent`.

use super::shield_service::ShieldObjectService;
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    containers::{Directory, Kind as ContainerKind},
    events::CloudEvent,
    security_shield::{
        QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal, RANSOMWARE_SUSPECTED_EVENT_TYPE,
        ShieldStatusReply,
    },
};
use model::{DatasetId, Error, ObjectInfo, ObjectReference, Result};
use pool::{WormLockStore, blob::NativeBlob, shield::ShieldDetector};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::broadcast;

/// State namespace exposing security shield status, policy, events, and quarantine list over `:7000`.
pub const SHIELD_STATE_NS: &str = "__gamja_shield";

const MAX_RECENT_SHIELD_EVENTS: usize = 256;
pub(super) const DEFAULT_AGENT_PRINCIPAL: &str = "agent:data-plane";

std::thread_local! {
    static ACTIVE_PRINCIPAL: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Bind `principal_id` for synchronous object writes/mutations on the current thread.
pub fn with_principal<T>(principal_id: &str, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<String>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let prev = self.0.take();
            ACTIVE_PRINCIPAL.with(|slot| *slot.borrow_mut() = prev);
        }
    }
    let prev = ACTIVE_PRINCIPAL.with(|slot| slot.borrow_mut().replace(principal_id.to_owned()));
    let _reset = Reset(prev);
    f()
}

pub(super) fn current_principal() -> Option<String> {
    ACTIVE_PRINCIPAL.with(|slot| slot.borrow().clone())
}

/// Sink notified whenever `ShieldDetector` emits a `CloudEvent`.
pub trait ShieldEventSink: Send + Sync {
    fn emit(&self, event: &CloudEvent) -> Result<()>;
}

/// Fast-path atomic + `RwLock` quarantine set for `apps/agent`.
pub struct AgentQuarantineSet {
    has_entries: AtomicBool,
    block_reads: AtomicBool,
    entries: RwLock<BTreeMap<String, QuarantinedPrincipal>>,
}

impl Default for AgentQuarantineSet {
    fn default() -> Self {
        Self {
            has_entries: AtomicBool::new(false),
            block_reads: AtomicBool::new(false),
            entries: RwLock::new(BTreeMap::new()),
        }
    }
}

impl AgentQuarantineSet {
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        if !self.has_entries.load(Ordering::Acquire) {
            return false;
        }
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(principal_id)
    }

    pub fn quarantine(&self, record: QuarantinedPrincipal) -> Result<()> {
        record.validate()?;
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(record.principal_id.clone(), record);
        self.has_entries.store(true, Ordering::Release);
        Ok(())
    }

    pub fn unquarantine(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let removed = guard.remove(principal_id);
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        removed
    }

    pub fn replace_list(&self, records: Vec<QuarantinedPrincipal>) -> Result<()> {
        let mut next = BTreeMap::new();
        for record in records {
            record.validate()?;
            next.insert(record.principal_id.clone(), record);
        }
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        Ok(())
    }

    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        if !self.has_entries.load(Ordering::Acquire) {
            return Vec::new();
        }
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn set_block_reads(&self, block: bool) {
        self.block_reads.store(block, Ordering::Release);
    }

    pub fn blocks_reads(&self) -> bool {
        self.block_reads.load(Ordering::Acquire)
    }

    pub fn check_write_allowed(&self, principal_id: &str) -> Result<()> {
        if self.is_quarantined(principal_id) {
            return Err(Error::Conflict(QUARANTINED_PRINCIPAL_MESSAGE.to_owned()));
        }
        Ok(())
    }

    pub fn check_read_allowed(&self, principal_id: &str) -> Result<()> {
        if self.blocks_reads() && self.is_quarantined(principal_id) {
            return Err(Error::Conflict(QUARANTINED_PRINCIPAL_MESSAGE.to_owned()));
        }
        Ok(())
    }
}

/// Agent-local ransomware shield runtime combining `ShieldDetector`, `AgentQuarantineSet`,
/// and `CloudEvent` emission.
pub struct AgentShieldRuntime {
    node_id: String,
    detector: Arc<ShieldDetector>,
    quarantine: Arc<AgentQuarantineSet>,
    blob: Arc<NativeBlob>,
    catalog: Arc<Catalog>,
    bucket_cache: RwLock<BTreeMap<DatasetId, String>>,
    events: Mutex<VecDeque<CloudEvent>>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    external_sink: RwLock<Option<Arc<dyn ShieldEventSink>>>,
    seq: AtomicU64,
}

impl AgentShieldRuntime {
    pub fn new(node_id: impl Into<String>, blob: Arc<NativeBlob>, catalog: Arc<Catalog>) -> Self {
        let (broadcast_tx, _) = broadcast::channel(256);
        let mut initial_buckets = BTreeMap::new();
        if let Ok(entries) = catalog.containers(ContainerKind::Bucket) {
            for entry in entries {
                initial_buckets.insert(DatasetId(entry.dataset), entry.name);
            }
        }
        Self {
            node_id: node_id.into(),
            detector: Arc::new(ShieldDetector::with_defaults()),
            quarantine: Arc::new(AgentQuarantineSet::default()),
            blob,
            catalog,
            bucket_cache: RwLock::new(initial_buckets),
            events: Mutex::new(VecDeque::with_capacity(64)),
            broadcast_tx,
            external_sink: RwLock::new(None),
            seq: AtomicU64::new(1),
        }
    }

    pub fn detector(&self) -> &Arc<ShieldDetector> {
        &self.detector
    }

    pub fn quarantine(&self) -> &Arc<AgentQuarantineSet> {
        &self.quarantine
    }

    pub fn attach_event_sink(&self, sink: Arc<dyn ShieldEventSink>) {
        *self
            .external_sink
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CloudEvent> {
        self.broadcast_tx.subscribe()
    }

    pub fn recent_events(&self) -> Vec<CloudEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn record_external_event(&self, event: CloudEvent) -> Result<()> {
        event.validate()?;
        if event.event_type != RANSOMWARE_SUSPECTED_EVENT_TYPE {
            return Err(Error::InvalidArgument("unexpected shield event type"));
        }
        self.publish_event(event);
        Ok(())
    }

    pub fn status_reply(&self) -> ShieldStatusReply {
        let active_worm_locks = WormLockStore::new(self.blob.store().clone())
            .list_worm_locks()
            .unwrap_or_default();
        ShieldStatusReply {
            policy: self.detector.policy(),
            active_worm_locks,
            quarantined_principals: self.quarantine.list(),
            suspected_alerts_total: self.detector.suspected_alerts_total(),
        }
    }

    pub fn wrap_objects(self: &Arc<Self>, inner: Arc<dyn ObjectService>) -> Arc<dyn ObjectService> {
        Arc::new(ShieldObjectService::new(inner, Arc::clone(self)))
    }

    fn resolve_bucket(&self, dataset: DatasetId) -> String {
        if let Ok(guard) = self.bucket_cache.try_read()
            && let Some(name) = guard.get(&dataset)
        {
            return name.clone();
        }
        if let Ok(entries) = self.catalog.containers(ContainerKind::Bucket)
            && let Ok(mut guard) = self.bucket_cache.write()
        {
            for entry in entries {
                guard.insert(DatasetId(entry.dataset), entry.name);
            }
            if let Some(name) = guard.get(&dataset) {
                return name.clone();
            }
        }
        format!("dataset-{}", dataset.0)
    }

    pub(super) fn observe_put(
        &self,
        principal: &str,
        dataset: DatasetId,
        key: &str,
        sample: &[u8],
        info: &ObjectInfo,
        is_overwrite: bool,
    ) {
        let raw_bytes = info.size;
        if raw_bytes == 0 {
            return;
        }
        let magic = &sample[..sample.len().min(16)];
        let compressed_bytes = committed_stored_bytes(&self.blob, info, sample);
        let bucket = self.resolve_bucket(dataset);
        let now_ms = unix_now_ms();
        if let Some(alert) = self.detector.record_write(
            principal,
            &bucket,
            key,
            magic,
            raw_bytes,
            compressed_bytes,
            is_overwrite,
            now_ms,
        ) {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let event_id = format!("shield-agent-{now_ms:013}-{seq:06}");
            let source = format!("gamja/agent/{}", self.node_id);
            if let Ok(event) = alert.to_cloud_event(event_id, source) {
                self.publish_event(event);
            }
        }
    }

    pub(super) fn observe_delete(&self, principal: &str, dataset: DatasetId, key: &str) {
        let bucket = self.resolve_bucket(dataset);
        let _ = self
            .detector
            .record_write(principal, &bucket, key, &[], 0, 0, true, unix_now_ms());
    }

    fn publish_event(&self, event: CloudEvent) {
        {
            let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_RECENT_SHIELD_EVENTS {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }
        let _ = self.broadcast_tx.send(event.clone());
        if let Some(sink) = self
            .external_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            let _ = sink.emit(&event);
        }
    }
}

fn committed_stored_bytes(blob: &NativeBlob, info: &ObjectInfo, sample: &[u8]) -> u64 {
    let ObjectReference::Blob(receipt) = &info.reference else {
        return estimate_compressed_bytes(info.size, sample);
    };
    if receipt.logical_bytes == 0 {
        return 0;
    }
    let Ok(mut cursor) = blob.manifest(receipt) else {
        return estimate_compressed_bytes(info.size, sample);
    };
    let mut stored = 0u64;
    while let Ok(Some(chunk)) = cursor.next_chunk() {
        match cursor.locator(chunk.handle) {
            Ok(loc) => stored = stored.saturating_add(u64::from(loc.stored_bytes)),
            Err(_) => return estimate_compressed_bytes(info.size, sample),
        }
    }
    if stored == 0 {
        estimate_compressed_bytes(info.size, sample)
    } else {
        stored
    }
}

fn estimate_compressed_bytes(raw_bytes: u64, sample: &[u8]) -> u64 {
    const SAMPLE_BYTES: usize = 1024;
    if raw_bytes == 0 {
        return 0;
    }
    let len = sample.len().min(SAMPLE_BYTES);
    if len < 32 {
        return raw_bytes / 2;
    }
    let slice = &sample[..len];
    let mut words = [0u64; 256];
    let mut repeats = 0u32;
    for word in slice.as_chunks::<4>().0 {
        let val = u32::from_le_bytes(*word);
        let slot = ((val.wrapping_mul(0x9e37_79b9)) >> 24) as usize;
        let entry = u64::from(val) + 1;
        if words[slot] == entry {
            repeats += 1;
            if repeats >= 2 {
                return (raw_bytes.saturating_mul(65)) / 100;
            }
        } else {
            words[slot] = entry;
        }
    }
    let mut counts = [0u16; 256];
    for &b in slice {
        counts[usize::from(b)] = counts[usize::from(b)].saturating_add(1);
    }
    let n = len as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / n;
            entropy -= p * p.log2();
        }
    }
    let max_bits = (len.min(256) as f64).log2();
    let threshold = (0.90 * max_bits).min(7.2);
    if entropy >= threshold {
        raw_bytes
    } else {
        (raw_bytes.saturating_mul(65)) / 100
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
