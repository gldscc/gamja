#![forbid(unsafe_code)]
//! Zero-ms write-path ransomware detector (`pool::shield::ShieldDetector`), principal
//! quarantine enforcement, and `__gamja_shield` `StateStore` adapter for `gamja-agent`.

use super::shield_service::ShieldObjectService;
use crate::catalog::Catalog;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService, QuarantineSet,
    containers::{Directory, Kind as ContainerKind},
    events::CloudEvent,
    security_shield::{RANSOMWARE_SUSPECTED_EVENT_TYPE, ShieldStatusReply},
};
use model::{DatasetId, Error, MutexExt, ObjectInfo, ObjectReference, Result, time::unix_now_ms};
use pool::{WormLockStore, blob::NativeBlob, shield::ShieldDetector};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::broadcast;

/// State namespace exposing security shield status, policy, events, and quarantine list over `:7000`.
pub use contracts::security_shield::SHIELD_STATE_NS;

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

fn check_quarantine_write(quarantine: &QuarantineSet, principal_id: &str) -> Result<()> {
    if quarantine.is_quarantined(principal_id) {
        return Err(QuarantineSet::denied_error());
    }
    Ok(())
}

fn check_quarantine_read(quarantine: &QuarantineSet, principal_id: &str) -> Result<()> {
    if quarantine.block_reads() && quarantine.is_quarantined(principal_id) {
        return Err(QuarantineSet::denied_error());
    }
    Ok(())
}

/// Agent-local ransomware shield runtime combining `ShieldDetector`, wait-free
/// [`contracts::QuarantineSet`], and `CloudEvent` emission.
pub struct AgentShieldRuntime {
    node_id: String,
    detector: Arc<ShieldDetector>,
    quarantine: Arc<QuarantineSet>,
    blob: Arc<NativeBlob>,
    catalog: Arc<Catalog>,
    bucket_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    bucket_cache_write: Mutex<()>,
    events: Mutex<VecDeque<CloudEvent>>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    external_sink: ArcSwapOption<Arc<dyn ShieldEventSink>>,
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
            quarantine: Arc::new(QuarantineSet::new()),
            blob,
            catalog,
            bucket_cache: ArcSwap::from_pointee(initial_buckets),
            bucket_cache_write: Mutex::new(()),
            events: Mutex::new(VecDeque::with_capacity(64)),
            broadcast_tx,
            external_sink: ArcSwapOption::empty(),
            seq: AtomicU64::new(1),
        }
    }

    pub fn detector(&self) -> &Arc<ShieldDetector> {
        &self.detector
    }

    pub fn quarantine(&self) -> &Arc<QuarantineSet> {
        &self.quarantine
    }

    pub fn check_write_allowed(&self, principal_id: &str) -> Result<()> {
        check_quarantine_write(&self.quarantine, principal_id)
    }

    pub fn check_read_allowed(&self, principal_id: &str) -> Result<()> {
        check_quarantine_read(&self.quarantine, principal_id)
    }

    pub fn attach_event_sink(&self, sink: Arc<dyn ShieldEventSink>) {
        self.external_sink.store(Some(Arc::new(sink)));
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CloudEvent> {
        self.broadcast_tx.subscribe()
    }

    pub fn recent_events(&self) -> Vec<CloudEvent> {
        self.events.lock_or_recover().iter().cloned().collect()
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
        if let Some(name) = self.bucket_cache.load().get(&dataset) {
            return name.clone();
        }
        if let Ok(entries) = self.catalog.containers(ContainerKind::Bucket) {
            let _guard = self.bucket_cache_write.lock_or_recover();
            let current = self.bucket_cache.load();
            if let Some(name) = current.get(&dataset) {
                return name.clone();
            }
            let mut next = (**current).clone();
            for entry in entries {
                next.insert(DatasetId(entry.dataset), entry.name);
            }
            let resolved = next.get(&dataset).cloned();
            self.bucket_cache.store(Arc::new(next));
            if let Some(name) = resolved {
                return name;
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
        if let Some(alert) = self
            .detector
            .record_write(contracts::shield::WriteObservation {
                principal,
                bucket: &bucket,
                key,
                magic,
                raw_bytes,
                compressed_bytes,
                is_overwrite_or_delete: is_overwrite,
                now_ms,
            })
        {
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
        self.detector
            .record_delete(principal, &bucket, key, unix_now_ms());
    }

    fn publish_event(&self, event: CloudEvent) {
        {
            let mut guard = self.events.lock_or_recover();
            if guard.len() >= MAX_RECENT_SHIELD_EVENTS {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }
        let _ = self.broadcast_tx.send(event.clone());
        if let Some(sink) = self.external_sink.load().as_deref() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::security_shield::QuarantinedPrincipal;

    fn sample(id: &str, inc: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            principal_id: id.into(),
            reason: "burst".into(),
            incident_id: inc.into(),
            worm_lock_id: Some("w1".into()),
            quarantined_at_ms: 1_700_000_000_000,
            quarantined_by: "engine".into(),
        }
    }

    #[test]
    fn quarantine_enforcement_preserves_upsert_replace_lookup_and_block_reads() {
        let set = QuarantineSet::new();
        assert!(
            check_quarantine_write(&set, "user:alice").is_ok()
                && check_quarantine_read(&set, "user:alice").is_ok()
        );
        for (u, i) in [
            ("user:zoe", "inc-2"),
            ("user:alice", "inc-1"),
            ("user:alice", "inc-1b"),
        ] {
            set.quarantine(sample(u, i)).unwrap();
        }
        assert_eq!(set.get("user:alice").unwrap().incident_id, "inc-1b");
        assert_eq!(
            set.list()
                .into_iter()
                .map(|r| r.principal_id)
                .collect::<Vec<_>>(),
            vec!["user:alice", "user:zoe"]
        );
        assert!(QuarantineSet::is_quarantine_error(
            &check_quarantine_write(&set, "user:alice").unwrap_err()
        ));
        assert!(check_quarantine_read(&set, "user:alice").is_ok());
        set.set_block_reads(true);
        assert!(QuarantineSet::is_quarantine_error(
            &check_quarantine_read(&set, "user:alice").unwrap_err()
        ));
        let mut bad = sample("user:bad", "bad");
        bad.principal_id.clear();
        assert!(set.replace_list(vec![bad]).is_err() && set.is_quarantined("user:alice"));
        set.replace_list(vec![sample("user:mallory", "inc-3")])
            .unwrap();
        assert!(
            !set.is_quarantined("user:alice")
                && set.unquarantine("user:mallory").unwrap().incident_id == "inc-3"
        );
        assert!(check_quarantine_write(&set, "user:mallory").is_ok());
    }
}
