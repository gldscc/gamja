//! Remote `contracts::containers::{Directory, UploadActivity}` client over `/v1/catalog`.

use super::{ClientConfig, Connection};
use crate::wire::{Encoder, catalog as cat_wire};
use contracts::containers::{Container, Create, Directory, Kind, UploadActivity};
use model::{DatasetId, Error, MutexExt, Result, RwLockExt};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const DEFAULT_RESOLVE_TTL: Duration = Duration::from_secs(3);
const DEFAULT_LEASE_GRACE: Duration = Duration::from_secs(2);
const MAX_RESOLUTION_CACHE_ENTRIES: usize = 4096;

#[derive(Clone, Copy)]
struct CatalogTimings {
    resolve_ttl: Duration,
    lease_ttl_ms: u32,
    grace_period: Duration,
}

impl Default for CatalogTimings {
    fn default() -> Self {
        Self {
            resolve_ttl: DEFAULT_RESOLVE_TTL,
            lease_ttl_ms: cat_wire::DEFAULT_LEASE_TTL_MS,
            grace_period: DEFAULT_LEASE_GRACE,
        }
    }
}

#[derive(Clone)]
pub struct CatalogClient {
    connection: Connection,
    shared: Arc<CatalogClientShared>,
}

struct CatalogClientShared {
    resolution: ResolutionCache,
    leases: Arc<SharedLeaseManager>,
}

impl CatalogClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<crate::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Self::with_timings(config, tls, CatalogTimings::default())
    }

    fn with_timings(
        config: ClientConfig,
        tls: Option<crate::tls::ClientTlsConfig>,
        timings: CatalogTimings,
    ) -> Result<Self> {
        let connection = Connection::peer(config, tls)?;
        let shared = Arc::new(CatalogClientShared {
            resolution: ResolutionCache::new(timings.resolve_ttl),
            leases: Arc::new(SharedLeaseManager::new(timings)),
        });
        Ok(Self { connection, shared })
    }

    /// Resolve a container name (`Bucket` or `Share`) to its authoritative `DatasetId`,
    /// using the short-TTL resolution cache on warm hits.
    pub fn resolve(&self, kind: Kind, name: &str) -> Result<DatasetId> {
        if let Some(dataset) = self.shared.resolution.get(kind, name) {
            return Ok(dataset);
        }
        let mut enc = Encoder::request(cat_wire::CMD_RESOLVE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        match self
            .connection
            .message(cat_wire::PATH, enc, cat_wire::decode_dataset)
        {
            Ok(dataset) => {
                self.shared.resolution.insert(kind, name, dataset);
                Ok(dataset)
            }
            Err(Error::NotFound) => {
                self.shared.resolution.invalidate(kind, name);
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }

    /// Acquire a TTL-bounded server lease (`CMD 84`) with an explicit TTL in milliseconds.
    pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease> {
        acquire_remote_lease(&self.connection, dataset, ttl_ms).map(|(lease, _)| lease)
    }

    /// Acquire a coalesced gateway-side shared dataset lease (`AtomicUsize` refcounted,
    /// renewed in background while active, and asynchronously released after short grace).
    pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease> {
        self.shared.leases.enter(&self.connection, dataset)
    }
}

fn acquire_remote_lease(
    connection: &Connection,
    dataset: DatasetId,
    ttl_ms: u32,
) -> Result<(RemoteCatalogLease, u32)> {
    let mut enc = Encoder::request(cat_wire::CMD_LEASE_ENTER);
    cat_wire::encode_dataset(&mut enc, dataset);
    enc.u32(ttl_ms);
    let (lease_id, granted_ttl) =
        connection.message(cat_wire::PATH, enc, |d| Ok((d.u64()?, d.u32()?)))?;
    Ok((
        RemoteCatalogLease {
            connection: connection.clone(),
            lease_id,
            released: false,
        },
        granted_ttl,
    ))
}

/// Active remote slot lease whose `Drop` releases the server-side guard (`CMD 85`).
///
/// When dropped on a Tokio reactor thread, release is offloaded asynchronously so
/// reactor workers never block on synchronous network RPC.
pub struct RemoteCatalogLease {
    connection: Connection,
    lease_id: u64,
    released: bool,
}

impl RemoteCatalogLease {
    pub fn release(mut self) -> Result<()> {
        self.released = true;
        send_lease_release(&self.connection, self.lease_id)
    }
}

impl Drop for RemoteCatalogLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let connection = self.connection.clone();
        let lease_id = self.lease_id;
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Ok(rt) = crate::rpc::rpc_runtime() {
                rt.spawn_blocking(move || {
                    let _ = send_lease_release(&connection, lease_id);
                });
            }
        } else {
            let _ = send_lease_release(&connection, lease_id);
        }
    }
}

fn send_lease_release(connection: &Connection, lease_id: u64) -> Result<()> {
    let mut enc = Encoder::request(cat_wire::CMD_LEASE_RELEASE);
    enc.u64(lease_id);
    connection.message(cat_wire::PATH, enc, |_| Ok(()))
}

/// Reference-counted handle to a coalesced gateway-side dataset lease.
pub struct SharedDatasetLease {
    slot: Arc<SharedLeaseSlot>,
}

impl Drop for SharedDatasetLease {
    fn drop(&mut self) {
        let now_ms = elapsed_ms(self.slot.epoch_start);
        self.slot.last_idle_ms.store(now_ms, Ordering::Release);
        let prev = self.slot.active_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.slot.retired.load(Ordering::SeqCst) {
            offload_release_slot(Arc::clone(&self.slot));
        }
    }
}

fn offload_release_slot(slot: Arc<SharedLeaseSlot>) {
    if let Ok(rt) = crate::rpc::rpc_runtime() {
        rt.spawn_blocking(move || {
            let remote = slot.inner.lock_or_recover().take();
            if let Some(remote) = remote {
                let _ = remote.lease.release();
            }
        });
    }
}

struct CachedResolution {
    dataset: DatasetId,
    expires_at: Instant,
}

struct KindMaps<V> {
    buckets: HashMap<String, V>,
    shares: HashMap<String, V>,
}

impl<V> Default for KindMaps<V> {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            shares: HashMap::new(),
        }
    }
}

impl<V> KindMaps<V> {
    fn map(&self, kind: Kind) -> &HashMap<String, V> {
        match kind {
            Kind::Bucket => &self.buckets,
            Kind::Share => &self.shares,
        }
    }

    fn map_mut(&mut self, kind: Kind) -> &mut HashMap<String, V> {
        match kind {
            Kind::Bucket => &mut self.buckets,
            Kind::Share => &mut self.shares,
        }
    }
}

#[derive(Default)]
struct ResolutionCacheInner {
    entries: KindMaps<CachedResolution>,
    known_datasets: KindMaps<DatasetId>,
}

struct ResolutionCache {
    ttl: Duration,
    inner: RwLock<ResolutionCacheInner>,
}

impl ResolutionCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: RwLock::new(ResolutionCacheInner::default()),
        }
    }

    fn get(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let now = Instant::now();
        let guard = self.inner.read_or_recover();
        guard
            .entries
            .map(kind)
            .get(name)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.dataset)
    }

    fn insert(&self, kind: Kind, name: &str, dataset: DatasetId) {
        let now = Instant::now();
        let expires_at = now + self.ttl;
        let mut guard = self.inner.write_or_recover();
        let entries = guard.entries.map_mut(kind);
        if entries.len() >= MAX_RESOLUTION_CACHE_ENTRIES {
            entries.retain(|_, entry| entry.expires_at > now);
        }
        entries.insert(
            name.to_owned(),
            CachedResolution {
                dataset,
                expires_at,
            },
        );
        guard
            .known_datasets
            .map_mut(kind)
            .insert(name.to_owned(), dataset);
    }

    fn invalidate(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let mut guard = self.inner.write_or_recover();
        let from_entry = guard.entries.map_mut(kind).remove(name).map(|e| e.dataset);
        let from_known = guard.known_datasets.map_mut(kind).remove(name);
        from_known.or(from_entry)
    }

    fn record_containers(&self, kind: Kind, containers: &[Container]) {
        let mut guard = self.inner.write_or_recover();
        let known = guard.known_datasets.map_mut(kind);
        if known.len() >= MAX_RESOLUTION_CACHE_ENTRIES {
            known.clear();
        }
        for c in containers {
            known.insert(c.name.clone(), DatasetId(c.dataset));
        }
    }
}

struct SlotRemoteLease {
    lease: RemoteCatalogLease,
    renew_at: Instant,
    expires_at: Instant,
}

struct SharedLeaseSlot {
    dataset: DatasetId,
    connection: Connection,
    timings: CatalogTimings,
    epoch_start: Instant,
    active_refs: AtomicUsize,
    retired: AtomicBool,
    valid_until_ms: AtomicU64,
    last_idle_ms: AtomicU64,
    renew_in_flight: AtomicBool,
    lease_op_lock: Mutex<()>,
    inner: Mutex<Option<SlotRemoteLease>>,
    maintainer_notify: Arc<tokio::sync::Notify>,
}

impl SharedLeaseSlot {
    fn new(
        dataset: DatasetId,
        connection: Connection,
        timings: CatalogTimings,
        epoch_start: Instant,
        maintainer_notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            dataset,
            connection,
            timings,
            epoch_start,
            active_refs: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            valid_until_ms: AtomicU64::new(0),
            last_idle_ms: AtomicU64::new(elapsed_ms(epoch_start)),
            renew_in_flight: AtomicBool::new(false),
            lease_op_lock: Mutex::new(()),
            inner: Mutex::new(None),
            maintainer_notify,
        }
    }
}

struct SharedLeaseManager {
    timings: CatalogTimings,
    epoch_start: Instant,
    slots: RwLock<HashMap<DatasetId, Arc<SharedLeaseSlot>>>,
    maintainer_started: AtomicBool,
    maintainer_notify: Arc<tokio::sync::Notify>,
}

impl SharedLeaseManager {
    fn new(timings: CatalogTimings) -> Self {
        Self {
            timings,
            epoch_start: Instant::now(),
            slots: RwLock::new(HashMap::new()),
            maintainer_started: AtomicBool::new(false),
            maintainer_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn ensure_maintainer(self: &Arc<Self>) {
        if self
            .maintainer_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && let Ok(rt) = crate::rpc::rpc_runtime()
        {
            let weak = Arc::downgrade(self);
            let notify = Arc::clone(&self.maintainer_notify);
            let timings = self.timings;
            rt.spawn(run_maintainer(weak, notify, timings));
        }
    }

    fn try_fast_enter(&self, dataset: DatasetId) -> Option<SharedDatasetLease> {
        let slot = self.slots.read_or_recover().get(&dataset).cloned()?;
        let now_ms = elapsed_ms(slot.epoch_start);
        if slot.retired.load(Ordering::SeqCst)
            || now_ms >= slot.valid_until_ms.load(Ordering::Acquire)
        {
            return None;
        }
        slot.active_refs.fetch_add(1, Ordering::SeqCst);
        let after_ms = elapsed_ms(slot.epoch_start);
        if !slot.retired.load(Ordering::SeqCst)
            && after_ms < slot.valid_until_ms.load(Ordering::Acquire)
        {
            return Some(SharedDatasetLease { slot });
        }
        let prev = slot.active_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && slot.retired.load(Ordering::SeqCst) {
            offload_release_slot(slot);
        }
        None
    }

    fn get_or_insert_slot(
        &self,
        connection: &Connection,
        dataset: DatasetId,
    ) -> Arc<SharedLeaseSlot> {
        let mut guard = self.slots.write_or_recover();
        if let Some(existing) = guard.get(&dataset)
            && !existing.retired.load(Ordering::SeqCst)
        {
            return Arc::clone(existing);
        }
        let slot = Arc::new(SharedLeaseSlot::new(
            dataset,
            connection.clone(),
            self.timings,
            self.epoch_start,
            Arc::clone(&self.maintainer_notify),
        ));
        guard.insert(dataset, Arc::clone(&slot));
        slot
    }

    fn enter(
        self: &Arc<Self>,
        connection: &Connection,
        dataset: DatasetId,
    ) -> Result<SharedDatasetLease> {
        if let Some(lease) = self.try_fast_enter(dataset) {
            return Ok(lease);
        }
        self.ensure_maintainer();
        loop {
            let slot = self.get_or_insert_slot(connection, dataset);
            let _op_guard = slot.lease_op_lock.lock_or_recover();
            if slot.retired.load(Ordering::SeqCst) {
                continue;
            }
            let now = Instant::now();
            let has_valid = slot
                .inner
                .lock_or_recover()
                .as_ref()
                .is_some_and(|remote| now < remote.expires_at);
            if has_valid {
                slot.active_refs.fetch_add(1, Ordering::SeqCst);
                if !slot.retired.load(Ordering::SeqCst) {
                    return Ok(SharedDatasetLease {
                        slot: Arc::clone(&slot),
                    });
                }
                let prev = slot.active_refs.fetch_sub(1, Ordering::SeqCst);
                if prev == 1 {
                    offload_release_slot(Arc::clone(&slot));
                }
                continue;
            }
            let (lease, granted_ttl_ms) =
                acquire_remote_lease(&slot.connection, dataset, slot.timings.lease_ttl_ms)?;
            if slot.retired.load(Ordering::SeqCst) {
                let _ = lease.release();
                continue;
            }
            let now = Instant::now();
            let ttl = Duration::from_millis(u64::from(granted_ttl_ms.max(1)));
            let renew_delay = (ttl / 2).max(Duration::from_millis(5));
            let expires_at = now + ttl;
            let remote = SlotRemoteLease {
                lease,
                renew_at: now + renew_delay,
                expires_at,
            };
            let old = slot.inner.lock_or_recover().replace(remote);
            slot.valid_until_ms
                .store(ms_since(slot.epoch_start, expires_at), Ordering::Release);
            slot.active_refs.fetch_add(1, Ordering::SeqCst);
            slot.maintainer_notify.notify_one();
            drop(_op_guard);
            if let Some(old) = old {
                drop(old.lease);
            }
            return Ok(SharedDatasetLease { slot });
        }
    }

    fn invalidate_and_release(&self, dataset: DatasetId) {
        let slot = self.slots.write_or_recover().remove(&dataset);
        if let Some(slot) = slot {
            retire_and_release_slot(&slot);
        }
    }

    fn release_all_idle(&self) {
        let idle_datasets: Vec<DatasetId> = {
            let guard = self.slots.read_or_recover();
            guard
                .iter()
                .filter(|(_, slot)| slot.active_refs.load(Ordering::SeqCst) == 0)
                .map(|(&ds, _)| ds)
                .collect()
        };
        for ds in idle_datasets {
            let removed = {
                let mut guard = self.slots.write_or_recover();
                if guard
                    .get(&ds)
                    .is_some_and(|slot| slot.active_refs.load(Ordering::SeqCst) == 0)
                {
                    guard.remove(&ds)
                } else {
                    None
                }
            };
            if let Some(slot) = removed {
                retire_and_release_slot(&slot);
            }
        }
    }
}

impl Drop for SharedLeaseManager {
    fn drop(&mut self) {
        self.maintainer_notify.notify_one();
        let slots = std::mem::take(&mut *self.slots.write_or_recover());
        let mut leases = Vec::new();
        for (_, slot) in slots {
            slot.retired.store(true, Ordering::SeqCst);
            slot.valid_until_ms.store(0, Ordering::Release);
            if let Some(remote) = slot.inner.lock_or_recover().take() {
                leases.push(remote.lease);
            }
        }
        if leases.is_empty() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Ok(rt) = crate::rpc::rpc_runtime() {
                rt.spawn_blocking(move || {
                    for lease in leases {
                        let _ = lease.release();
                    }
                });
            }
        } else {
            for lease in leases {
                let _ = lease.release();
            }
        }
    }
}

fn retire_and_release_slot(slot: &Arc<SharedLeaseSlot>) {
    slot.retired.store(true, Ordering::SeqCst);
    slot.valid_until_ms.store(0, Ordering::Release);
    if slot.active_refs.load(Ordering::SeqCst) == 0 {
        let remote = slot.inner.lock_or_recover().take();
        if let Some(remote) = remote {
            let _ = remote.lease.release();
        }
    }
}

async fn run_maintainer(
    weak_mgr: Weak<SharedLeaseManager>,
    notify: Arc<tokio::sync::Notify>,
    timings: CatalogTimings,
) {
    let half_grace = timings.grace_period / 2;
    let half_ttl = Duration::from_millis(u64::from(timings.lease_ttl_ms) / 4);
    let tick = half_grace
        .min(half_ttl)
        .clamp(Duration::from_millis(5), Duration::from_millis(250));
    let grace_ms = timings.grace_period.as_millis().min(u64::MAX as u128) as u64;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            _ = notify.notified() => {}
        }
        let Some(mgr) = weak_mgr.upgrade() else {
            break;
        };
        let snapshot: Vec<(DatasetId, Arc<SharedLeaseSlot>)> = {
            let guard = mgr.slots.read_or_recover();
            guard.iter().map(|(&ds, s)| (ds, Arc::clone(s))).collect()
        };
        let now = Instant::now();
        let now_ms = elapsed_ms(mgr.epoch_start);

        for (dataset, slot) in snapshot {
            if slot.active_refs.load(Ordering::SeqCst) == 0 {
                let idle_since = slot.last_idle_ms.load(Ordering::Acquire);
                if now_ms.saturating_sub(idle_since) >= grace_ms {
                    slot.retired.store(true, Ordering::SeqCst);
                    slot.valid_until_ms.store(0, Ordering::Release);
                    {
                        let mut guard = mgr.slots.write_or_recover();
                        if guard
                            .get(&dataset)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &slot))
                        {
                            guard.remove(&dataset);
                        }
                    }
                    if slot.active_refs.load(Ordering::SeqCst) == 0 {
                        offload_release_slot(slot);
                    }
                }
                continue;
            }

            let needs_renew = slot
                .inner
                .lock_or_recover()
                .as_ref()
                .is_some_and(|remote| now >= remote.renew_at);
            if needs_renew
                && slot
                    .renew_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                && let Ok(rt) = crate::rpc::rpc_runtime()
            {
                let weak_for_renew = Arc::downgrade(&mgr);
                let slot_c = Arc::clone(&slot);
                rt.spawn_blocking(move || {
                    renew_slot(weak_for_renew, &slot_c);
                });
            }
        }
    }
}

struct FlagReset<'a>(&'a AtomicBool);
impl Drop for FlagReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn renew_slot(weak_mgr: Weak<SharedLeaseManager>, slot: &Arc<SharedLeaseSlot>) {
    let _reset = FlagReset(&slot.renew_in_flight);
    let _op_guard = slot.lease_op_lock.lock_or_recover();
    if slot.retired.load(Ordering::SeqCst) || slot.active_refs.load(Ordering::SeqCst) == 0 {
        return;
    }
    match acquire_remote_lease(&slot.connection, slot.dataset, slot.timings.lease_ttl_ms) {
        Ok((new_lease, granted_ttl_ms)) => {
            if slot.retired.load(Ordering::SeqCst) {
                let _ = new_lease.release();
                return;
            }
            let now = Instant::now();
            let ttl = Duration::from_millis(u64::from(granted_ttl_ms.max(1)));
            let renew_delay = (ttl / 2).max(Duration::from_millis(5));
            let expires_at = now + ttl;
            let old = slot.inner.lock_or_recover().replace(SlotRemoteLease {
                lease: new_lease,
                renew_at: now + renew_delay,
                expires_at,
            });
            slot.valid_until_ms
                .store(ms_since(slot.epoch_start, expires_at), Ordering::Release);
            drop(_op_guard);
            if let Some(old) = old {
                let _ = old.lease.release();
            }
        }
        Err(_) => {
            slot.retired.store(true, Ordering::SeqCst);
            slot.valid_until_ms.store(0, Ordering::Release);
            if let Some(mgr) = weak_mgr.upgrade() {
                let mut guard = mgr.slots.write_or_recover();
                if guard
                    .get(&slot.dataset)
                    .is_some_and(|cur| Arc::ptr_eq(cur, slot))
                {
                    guard.remove(&slot.dataset);
                }
            }
        }
    }
}

fn elapsed_ms(epoch_start: Instant) -> u64 {
    ms_since(epoch_start, Instant::now())
}

fn ms_since(epoch_start: Instant, instant: Instant) -> u64 {
    instant
        .saturating_duration_since(epoch_start)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

impl Directory for CatalogClient {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        let mut enc = Encoder::request(cat_wire::CMD_LIST);
        cat_wire::encode_kind(&mut enc, kind);
        let list = self.connection.message(cat_wire::PATH, enc, |d| {
            let count = d.u32()? as usize;
            if count > cat_wire::MAX_CATALOG_CONTAINERS {
                return Err(Error::Corruption(
                    "remote catalog container list exceeds limit".into(),
                ));
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(cat_wire::decode_container(d)?);
            }
            Ok(out)
        })?;
        self.shared.resolution.record_containers(kind, &list);
        Ok(list)
    }

    fn create(&self, request: Create) -> Result<Container> {
        let kind = request.kind;
        let name = request.name.clone();
        let mut enc = Encoder::request(cat_wire::CMD_CREATE);
        cat_wire::encode_create(&mut enc, &request)?;
        let created = self
            .connection
            .message(cat_wire::PATH, enc, cat_wire::decode_container)?;
        self.shared.resolution.invalidate(kind, &name);
        Ok(created)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        if let Some(dataset) = self.shared.resolution.invalidate(kind, name) {
            self.shared.leases.invalidate_and_release(dataset);
        } else {
            self.shared.leases.release_all_idle();
        }
        let mut enc = Encoder::request(cat_wire::CMD_DELETE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        enc.u64(revision);
        let res = self.connection.message(cat_wire::PATH, enc, |_| Ok(()));
        self.shared.resolution.invalidate(kind, name);
        res
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.enter_with_ttl(dataset, cat_wire::DEFAULT_LEASE_TTL_MS)?;
        Ok(Box::new(lease))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.resolve(Kind::Bucket, name)
    }
}

impl UploadActivity for CatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        let mut enc = Encoder::request(cat_wire::CMD_UPLOAD_ACTIVITY);
        cat_wire::encode_dataset(&mut enc, dataset);
        self.connection
            .message(cat_wire::PATH, enc, |d| match d.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Error::Corruption(
                    "invalid remote upload activity boolean".into(),
                )),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AgentEndpoint, AgentPool, AgentPoolConfig,
        server::{CatalogServices, MultiplexServices, ServerConfig, start_multiplex},
    };
    use std::sync::mpsc;

    const TEST_TOKEN: &str = "catalog-client-test-token-32bytes";

    struct CountingCatalog {
        containers: Mutex<Vec<Container>>,
        next_dataset: AtomicU64,
        resolve_calls: AtomicUsize,
        enter_calls: AtomicUsize,
        active_leases: Arc<AtomicUsize>,
        dropped_to_zero: Arc<AtomicBool>,
        reject_delete_if_active: AtomicBool,
        release_blocker: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl CountingCatalog {
        fn new(initial: Vec<Container>) -> Self {
            Self {
                containers: Mutex::new(initial),
                next_dataset: AtomicU64::new(100),
                resolve_calls: AtomicUsize::new(0),
                enter_calls: AtomicUsize::new(0),
                active_leases: Arc::new(AtomicUsize::new(0)),
                dropped_to_zero: Arc::new(AtomicBool::new(false)),
                reject_delete_if_active: AtomicBool::new(false),
                release_blocker: Mutex::new(None),
            }
        }
    }

    struct CountingLease {
        active: Arc<AtomicUsize>,
        dropped_to_zero: Arc<AtomicBool>,
        blocker: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl Drop for CountingLease {
        fn drop(&mut self) {
            if let Some(rx) = self.blocker.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.dropped_to_zero.store(true, Ordering::SeqCst);
            }
        }
    }

    impl Directory for CountingCatalog {
        fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
            Ok(self
                .containers
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.kind == kind)
                .cloned()
                .collect())
        }

        fn create(&self, request: Create) -> Result<Container> {
            let mut list = self.containers.lock().unwrap();
            if list
                .iter()
                .any(|c| c.kind == request.kind && c.name == request.name)
            {
                return Err(Error::Conflict("exists".into()));
            }
            let ds = self.next_dataset.fetch_add(1, Ordering::SeqCst);
            let c = Container {
                kind: request.kind,
                name: request.name.clone(),
                id: request.name,
                dataset: ds,
                revision: 1,
                slot: 0,
                read_only: request.read_only,
            };
            list.push(c.clone());
            Ok(c)
        }

        fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
            if self.reject_delete_if_active.load(Ordering::SeqCst)
                && self.active_leases.load(Ordering::SeqCst) > 0
            {
                return Err(Error::Conflict("active lease blocks delete".into()));
            }
            let mut list = self.containers.lock().unwrap();
            let pos = list
                .iter()
                .position(|c| c.kind == kind && c.name == name)
                .ok_or(Error::NotFound)?;
            if list[pos].revision != revision {
                return Err(Error::Conflict("revision mismatch".into()));
            }
            list.remove(pos);
            Ok(())
        }

        fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            let list = self.containers.lock().unwrap();
            if !list.iter().any(|c| c.dataset == dataset.0) {
                return Err(Error::NotFound);
            }
            self.enter_calls.fetch_add(1, Ordering::SeqCst);
            self.active_leases.fetch_add(1, Ordering::SeqCst);
            let blocker = self.release_blocker.lock().unwrap().take();
            Ok(Box::new(CountingLease {
                active: Arc::clone(&self.active_leases),
                dropped_to_zero: Arc::clone(&self.dropped_to_zero),
                blocker: Mutex::new(blocker),
            }))
        }

        fn bucket(&self, name: &str) -> Result<DatasetId> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            self.containers
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.kind == Kind::Bucket && c.name == name)
                .map(|c| DatasetId(c.dataset))
                .ok_or(Error::NotFound)
        }
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(5));
        }
        pred()
    }

    fn test_bucket(name: &str, dataset: u64) -> Container {
        Container {
            kind: Kind::Bucket,
            name: name.into(),
            id: name.into(),
            dataset,
            revision: 1,
            slot: 0,
            read_only: false,
        }
    }

    #[test]
    fn shared_lease_coalesces_concurrent_requests_and_releases_after_grace() -> Result<()> {
        let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
        let srv = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
        )?;

        let client = CatalogClient::with_timings(
            ClientConfig::new(srv.address(), TEST_TOKEN),
            None,
            CatalogTimings {
                resolve_ttl: Duration::from_secs(2),
                lease_ttl_ms: 500,
                grace_period: Duration::from_millis(60),
            },
        )?;

        // 16 concurrent threads acquire a shared lease -> 1 remote CMD_LEASE_ENTER RPC.
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let c = client.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    c.enter_shared(DatasetId(10))
                })
            })
            .collect();

        let mut leases = Vec::with_capacity(16);
        for h in handles {
            leases.push(h.join().unwrap()?);
        }
        assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

        // Dropping 15 leaves 1 active ref -> remote lease stays held.
        leases.truncate(1);
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

        // Dropping final ref enters short grace period; re-entering within grace reuses lease.
        leases.clear();
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);
        let reused = client.enter_shared(DatasetId(10))?;
        assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

        // Once dropped and grace period elapses, background maintainer releases remote lease.
        drop(reused);
        assert!(
            wait_until(Duration::from_secs(2), || {
                catalog.active_leases.load(Ordering::SeqCst) == 0
            }),
            "expected shared lease to release after grace period"
        );

        // Also verify PooledCatalogClient::enter uses coalesced SharedDatasetLease.
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        let pooled = pool.pooled_catalog();
        let before_enters = catalog.enter_calls.load(Ordering::SeqCst);
        let g1 = pooled.enter(DatasetId(10))?;
        let g2 = pooled.enter(DatasetId(10))?;
        assert_eq!(
            catalog.enter_calls.load(Ordering::SeqCst),
            before_enters + 1
        );
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);
        drop(g1);
        drop(g2);
        drop(pooled);
        assert!(wait_until(Duration::from_secs(2), || {
            catalog.active_leases.load(Ordering::SeqCst) == 0
        }));
        Ok(())
    }

    #[test]
    fn shared_lease_renews_in_background_while_active() -> Result<()> {
        let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
        let srv = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
        )?;

        let client = CatalogClient::with_timings(
            ClientConfig::new(srv.address(), TEST_TOKEN),
            None,
            CatalogTimings {
                resolve_ttl: Duration::from_secs(2),
                lease_ttl_ms: 120,
                grace_period: Duration::from_millis(60),
            },
        )?;

        let lease = client.enter_shared(DatasetId(10))?;
        assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
        catalog.dropped_to_zero.store(false, Ordering::SeqCst);

        assert!(
            wait_until(Duration::from_secs(2), || {
                catalog.enter_calls.load(Ordering::SeqCst) >= 2
            }),
            "expected background renewal while lease is active"
        );
        // Overlap-enter before release-old means active_leases never drops to 0 while held.
        assert!(!catalog.dropped_to_zero.load(Ordering::SeqCst));
        assert!(catalog.active_leases.load(Ordering::SeqCst) >= 1);

        drop(lease);
        assert!(wait_until(Duration::from_secs(2), || {
            catalog.active_leases.load(Ordering::SeqCst) == 0
        }));
        Ok(())
    }

    #[test]
    fn resolution_cache_ttl_and_mutation_invalidation_and_delete_releases_lease() -> Result<()> {
        let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
        catalog
            .reject_delete_if_active
            .store(true, Ordering::SeqCst);
        let srv = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
        )?;

        let client = CatalogClient::with_timings(
            ClientConfig::new(srv.address(), TEST_TOKEN),
            None,
            CatalogTimings {
                resolve_ttl: Duration::from_millis(90),
                lease_ttl_ms: 5_000,
                grace_period: Duration::from_secs(5),
            },
        )?;

        // Warm resolution cache: 1 RPC for repeated hits.
        assert_eq!(client.bucket("alpha")?, DatasetId(10));
        assert_eq!(client.bucket("alpha")?, DatasetId(10));
        assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 1);

        // Acquire and drop shared lease (now sitting idle in 5s grace).
        let lease = client.enter_shared(DatasetId(10))?;
        drop(lease);
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

        // TTL expiry triggers fresh RPC.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(client.bucket("alpha")?, DatasetId(10));
        assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 2);

        // delete() immediately invalidates resolution cache AND releases the idle shared lease
        // before sending CMD_DELETE (verified by reject_delete_if_active = true).
        client.delete(Kind::Bucket, "alpha", 1)?;
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 0);

        // Resolution cache was invalidated, so bucket() returns NotFound (not stale DatasetId(10)).
        assert!(matches!(client.bucket("alpha"), Err(Error::NotFound)));
        assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 3);

        // Recreate under same name: create() invalidates cache and subsequent resolve returns new ID.
        let created = client.create(Create {
            kind: Kind::Bucket,
            name: "alpha".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })?;
        assert_eq!(client.bucket("alpha")?, DatasetId(created.dataset));
        assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[test]
    fn drop_on_tokio_reactor_thread_never_blocks_for_remote_release() -> Result<()> {
        let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
        let (tx, rx) = mpsc::channel();
        *catalog.release_blocker.lock().unwrap() = Some(rx);
        let srv = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
        )?;

        let client = CatalogClient::with_config(ClientConfig::new(srv.address(), TEST_TOKEN))?;
        let raw_lease = client.enter(DatasetId(10))?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            // Drop RemoteCatalogLease directly on the single-threaded Tokio reactor.
            // If Drop executed a blocking RPC here, this would stall until rx times out (5s).
            let started = Instant::now();
            drop(raw_lease);
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "RemoteCatalogLease::drop blocked Tokio reactor thread"
            );
            tx.send(()).unwrap();
        });
        assert!(wait_until(Duration::from_secs(2), || {
            catalog.active_leases.load(Ordering::SeqCst) == 0
        }));

        // Also test SharedDatasetLease dropped on single-threaded Tokio reactor when retired.
        let (tx2, rx2) = mpsc::channel();
        *catalog.release_blocker.lock().unwrap() = Some(rx2);
        let shared_lease = client.enter_shared(DatasetId(10))?;
        // Retire the slot externally via manager while lease is still active.
        client.shared.leases.invalidate_and_release(DatasetId(10));
        rt.block_on(async {
            let started = Instant::now();
            drop(shared_lease);
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "SharedDatasetLease::drop blocked Tokio reactor thread"
            );
            tx2.send(()).unwrap();
        });
        assert!(wait_until(Duration::from_secs(2), || {
            catalog.active_leases.load(Ordering::SeqCst) == 0
        }));
        Ok(())
    }
}
