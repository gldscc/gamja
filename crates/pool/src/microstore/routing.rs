//! Durable MicroStore shard-route pinning SSOT, binary codec, and backfill discovery.
//!
//! All pinned `(DatasetId -> shard_id)` and `(key -> shard_id)` assignments live inside Shard `0`'s
//! self-contained `volume::Store` under [`ROUTE_PREFIX`] (zero sidecar files) and are published
//! atomically alongside the mounted shard list inside [`RouterTopology`] (`ArcSwap`).
//!
//! Canonical lock ordering inside [`MicroStoreRouter`]:
//! `add_lock` -> `route_lock` -> `registered_disks`.
#![forbid(unsafe_code)]

use super::{MicroStoreRouter, MicroStoreShard};
use contracts::storage::TABLE_KEY_PREFIX;
use model::{
    DatasetId, Error, Result,
    binary::{Endian, Magic, open_sealed_frame, read_u64_be, seal_versioned_frame},
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};
use volume::{KvOp, Snapshot, Store};

pub(crate) const DATASET_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/dataset/v1";
pub(crate) const KEY_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/key/v1";

const ROUTE_PREFIX: &[u8] = b"\x80pool/microstore/route/v1/";
const DATASET_SUBPREFIX: &[u8] = b"\x80pool/microstore/route/v1/d/";
const KEY_SUBPREFIX: &[u8] = b"\x80pool/microstore/route/v1/k/";
const ROUTE_MAGIC: &[u8; 6] = &Magic::PoolMicroStoreRoute.as_6();
const ROUTE_VERSION: u16 = 1;
const ROUTE_COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Maximum number of durable route pins retained per node (bounded memory and KV footprint).
pub(crate) const MAX_PINNED_ROUTES: usize = 65_536;
/// Maximum byte length of an arbitrary pinned route key.
pub(crate) const MAX_ROUTE_KEY_BYTES: usize = 256;

/// Immutable atomic snapshot of mounted shards and durable route pins published via `ArcSwap`.
#[derive(Clone)]
pub(crate) struct RouterTopology {
    pub(crate) shards: Vec<Arc<MicroStoreShard>>,
    pub(crate) dataset_routes: HashMap<DatasetId, u32>,
    pub(crate) key_routes: HashMap<Vec<u8>, u32>,
}

impl RouterTopology {
    pub(crate) fn new(
        shards: Vec<Arc<MicroStoreShard>>,
        dataset_routes: HashMap<DatasetId, u32>,
        key_routes: HashMap<Vec<u8>, u32>,
    ) -> Self {
        Self {
            shards,
            dataset_routes,
            key_routes,
        }
    }

    pub(crate) fn total_pins(&self) -> usize {
        self.dataset_routes.len() + self.key_routes.len()
    }

    pub(crate) fn shard_by_id(&self, shard_id: u32) -> Option<Arc<MicroStoreShard>> {
        self.shards.iter().find(|s| s.shard_id == shard_id).cloned()
    }

    pub(crate) fn resolve_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        debug_assert!(!self.shards.is_empty());
        if let Some(&shard_id) = self.dataset_routes.get(&id)
            && let Some(shard) = self.shard_by_id(shard_id)
        {
            return shard;
        }
        rendezvous_select(
            self.shards.iter(),
            DATASET_ROUTE_DOMAIN,
            &id.0.to_be_bytes(),
        )
        .unwrap_or_else(|| Arc::clone(&self.shards[0]))
    }

    pub(crate) fn resolve_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        debug_assert!(!self.shards.is_empty());
        if let Some(&shard_id) = self.key_routes.get(key)
            && let Some(shard) = self.shard_by_id(shard_id)
        {
            return shard;
        }
        rendezvous_select(self.shards.iter(), KEY_ROUTE_DOMAIN, key)
            .unwrap_or_else(|| Arc::clone(&self.shards[0]))
    }

    pub(crate) fn resolve_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        if let Some(&shard_id) = self.dataset_routes.get(&id) {
            return self.resolve_pinned_healthy(shard_id);
        }
        rendezvous_select(
            self.shards.iter().filter(|s| !s.is_fenced()),
            DATASET_ROUTE_DOMAIN,
            &id.0.to_be_bytes(),
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }

    pub(crate) fn resolve_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        if let Some(&shard_id) = self.key_routes.get(key) {
            return self.resolve_pinned_healthy(shard_id);
        }
        rendezvous_select(
            self.shards.iter().filter(|s| !s.is_fenced()),
            KEY_ROUTE_DOMAIN,
            key,
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }

    fn resolve_pinned_healthy(&self, shard_id: u32) -> Result<Arc<MicroStoreShard>> {
        let shard = self.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("pinned micro-store shard {shard_id} is not mounted").into())
        })?;
        shard.check_healthy()?;
        Ok(shard)
    }
}

pub(crate) fn rendezvous_select<'a>(
    shards: impl Iterator<Item = &'a Arc<MicroStoreShard>>,
    domain: &[u8],
    key: &[u8],
) -> Option<Arc<MicroStoreShard>> {
    let mut best: Option<(u64, u32, &'a Arc<MicroStoreShard>)> = None;
    for shard in shards {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&shard.shard_id.to_be_bytes());
        hasher.update(key);
        let digest = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
        let score = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let rank = (score, shard.shard_id);
        if best.is_none_or(|(bs, bi, _)| rank > (bs, bi)) {
            best = Some((score, shard.shard_id, shard));
        }
    }
    best.map(|(_, _, shard)| Arc::clone(shard))
}

pub(crate) fn encode_route_entry(shard_id: u32) -> Result<Vec<u8>> {
    seal_versioned_frame(ROUTE_MAGIC, ROUTE_VERSION, Endian::Big, 16, |w| {
        w.write_u32_be(shard_id);
        Ok(())
    })
}

pub(crate) fn decode_route_entry(bytes: &[u8]) -> Result<u32> {
    let mut reader = open_sealed_frame(
        bytes,
        ROUTE_MAGIC,
        ROUTE_VERSION,
        Endian::Big,
        "microstore route pin",
    )?;
    let shard_id = reader.read_u32_be()?;
    reader.finish()?;
    Ok(shard_id)
}

fn dataset_route_kv_key(id: DatasetId) -> Vec<u8> {
    let mut key = Vec::with_capacity(DATASET_SUBPREFIX.len() + 8);
    key.extend_from_slice(DATASET_SUBPREFIX);
    key.extend_from_slice(&id.0.to_be_bytes());
    key
}

fn key_route_kv_key(route_key: &[u8]) -> Result<Vec<u8>> {
    if route_key.is_empty() || route_key.len() > MAX_ROUTE_KEY_BYTES {
        return Err(Error::InvalidArgument(
            format!("microstore route key length must be 1..={MAX_ROUTE_KEY_BYTES}").into(),
        ));
    }
    let mut key = Vec::with_capacity(KEY_SUBPREFIX.len() + route_key.len());
    key.extend_from_slice(KEY_SUBPREFIX);
    key.extend_from_slice(route_key);
    Ok(key)
}

pub(crate) struct PersistedRoutes {
    pub(crate) datasets: HashMap<DatasetId, u32>,
    pub(crate) keys: HashMap<Vec<u8>, u32>,
}

/// Load all persisted durable route pins from Shard `0`'s backing `Store`.
pub(crate) fn load_persisted_routes(primary_store: &Store) -> Result<PersistedRoutes> {
    let snap = primary_store.snapshot()?;
    let mut dataset_routes = HashMap::new();
    let mut key_routes = HashMap::new();
    for entry in crate::scan::scan_prefix_paged(&snap, ROUTE_PREFIX) {
        let (raw_key, raw_value) = entry?;
        if dataset_routes.len() + key_routes.len() >= MAX_PINNED_ROUTES {
            return Err(Error::Corruption(
                "persisted microstore route table exceeds maximum entry bound".into(),
            ));
        }
        let shard_id = decode_route_entry(raw_value.as_slice())?;
        if let Some(rest) = raw_key.strip_prefix(DATASET_SUBPREFIX) {
            if rest.len() != 8 {
                return Err(Error::Corruption(
                    "invalid microstore dataset route key length".into(),
                ));
            }
            let dataset = DatasetId(read_u64_be(rest)?);
            dataset_routes.insert(dataset, shard_id);
        } else if let Some(rest) = raw_key.strip_prefix(KEY_SUBPREFIX) {
            if rest.is_empty() || rest.len() > MAX_ROUTE_KEY_BYTES {
                return Err(Error::Corruption(
                    "invalid microstore key route length".into(),
                ));
            }
            key_routes.insert(rest.to_vec(), shard_id);
        } else {
            return Err(Error::Corruption(
                "unknown microstore route key subprefix".into(),
            ));
        }
    }
    Ok(PersistedRoutes {
        datasets: dataset_routes,
        keys: key_routes,
    })
}

#[derive(Default)]
pub(crate) struct DiscoveredRoutes {
    pub(crate) datasets: BTreeMap<DatasetId, u32>,
    pub(crate) keys: BTreeMap<Vec<u8>, u32>,
}

/// Discover pre-existing datasets and keyed entities persisted on `shards` that are not yet
/// pinned in `current`. Called under `add_lock -> route_lock` right before publishing new shards.
pub(crate) fn discover_unpinned_routes(current: &RouterTopology) -> Result<DiscoveredRoutes> {
    let mut discovered = DiscoveredRoutes::default();
    let budget = MAX_PINNED_ROUTES.saturating_sub(current.total_pins());
    for shard in &current.shards {
        let rt = shard.owner.runtime();
        if !shard.is_fenced() && !rt.is_follower() {
            rt.settle_pending(|| Ok(!rt.pending_status()?.is_empty()))?;
        }
        let snap = shard.snapshot()?;
        discover_shard_datasets(&snap, shard.shard_id, current, &mut discovered, budget)?;
        discover_shard_keys(shard, &snap, current, &mut discovered, budget)?;
    }
    Ok(discovered)
}

fn record_dataset_pin(
    dataset: DatasetId,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    if current.dataset_routes.contains_key(&dataset) || discovered.datasets.contains_key(&dataset) {
        return Ok(());
    }
    if discovered.datasets.len() + discovered.keys.len() >= budget {
        return Err(Error::ResourceExhausted(
            "microstore route table capacity exceeded during disk expansion".into(),
        ));
    }
    discovered.datasets.insert(dataset, shard_id);
    Ok(())
}

fn record_key_pin(
    key: Vec<u8>,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_ROUTE_KEY_BYTES
        || current.key_routes.contains_key(&key)
        || discovered.keys.contains_key(&key)
    {
        return Ok(());
    }
    if discovered.datasets.len() + discovered.keys.len() >= budget {
        return Err(Error::ResourceExhausted(
            "microstore route table capacity exceeded during disk expansion".into(),
        ));
    }
    discovered.keys.insert(key, shard_id);
    Ok(())
}

fn discover_shard_datasets(
    snap: &Snapshot,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    // 1. Metadata namespaces (`metadata` and `system_metadata`) — covers inline & blob objects.
    for namespace in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
        let remaining = budget
            .saturating_sub(discovered.datasets.len() + discovered.keys.len())
            .max(1);
        let tx = match kv::Database::read_from_snapshot(snap.try_clone()?, namespace) {
            Ok(tx) => tx,
            Err(Error::NotFound) => continue,
            Err(err) => return Err(err),
        };
        for dataset in metadata::discover_snapshot_datasets(&tx, remaining)? {
            record_dataset_pin(dataset, shard_id, current, discovered, budget)?;
        }
    }

    // 2. Native blob manifests, stages, and shared manifests (O(datasets) seek-jump).
    for kind in [
        crate::blob::keys::MANIFEST,
        crate::blob::keys::STAGE,
        crate::blob::keys::SHARED_MANIFEST,
    ] {
        let prefix = crate::blob::keys::kind_prefix(kind);
        seek_distinct_u64_prefixes(snap, &prefix, |id| {
            record_dataset_pin(DatasetId(id), shard_id, current, discovered, budget)
        })?;
    }

    // 3. Registered filesystems (`crate::filesystem::CATALOGUE`).
    let cat_prefix = crate::filesystem::CATALOGUE;
    for entry in crate::scan::scan_prefix_paged(snap, cat_prefix) {
        let (key, _) = entry?;
        if key.len() == cat_prefix.len() + 8 {
            let dataset = DatasetId(read_u64_be(&key[cat_prefix.len()..])?);
            record_dataset_pin(dataset, shard_id, current, discovered, budget)?;
        }
    }
    Ok(())
}

fn discover_shard_keys(
    shard: &MicroStoreShard,
    snap: &Snapshot,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    // 1. Table IDs (`\x82tbl/<table_id_be8>/...`, skipping global schema id 0).
    seek_distinct_u64_prefixes(snap, TABLE_KEY_PREFIX, |table_id| {
        if table_id == 0 {
            return Ok(());
        }
        record_key_pin(
            table_id.to_be_bytes().to_vec(),
            shard.shard_id,
            current,
            discovered,
            budget,
        )
    })?;

    // 2. Block volumes (`\x82pool/block/v1/...`).
    let remaining = budget
        .saturating_sub(discovered.datasets.len() + discovered.keys.len())
        .max(1);
    for info in crate::block::list_block_volumes(&shard.store, None, remaining)? {
        let volume = contracts::block::VolumeId::from_hex(&info.volume_id)?;
        record_key_pin(
            volume.0.to_vec(),
            shard.shard_id,
            current,
            discovered,
            budget,
        )?;
    }

    // 3. Projections (`\x82proj/<projection_id>`).
    let proj_prefix = crate::projection::keys::PROJ_PREFIX;
    for entry in crate::scan::scan_prefix_paged(snap, proj_prefix) {
        let (key, _) = entry?;
        if let Some(suffix) = key.strip_prefix(proj_prefix) {
            record_key_pin(suffix.to_vec(), shard.shard_id, current, discovered, budget)?;
        }
    }
    Ok(())
}

/// Seek-jump over sorted KV keys starting with `prefix || u64_be`, invoking `visit` once per
/// distinct 8-byte big-endian ID. Runs in O(distinct IDs) B-tree seeks regardless of row count.
fn seek_distinct_u64_prefixes(
    snap: &Snapshot,
    prefix: &[u8],
    mut visit: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut cursor = prefix.to_vec();
    loop {
        let page = snap.scan(Some(cursor.as_slice()), 1)?;
        let Some((key, _)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(prefix) {
            break;
        }
        if key.len() < prefix.len() + 8 {
            cursor = key.to_vec();
            cursor.push(0);
            continue;
        }
        let id = read_u64_be(&key[prefix.len()..prefix.len() + 8])?;
        visit(id)?;
        let Some(next_id) = id.checked_add(1) else {
            break;
        };
        cursor.clear();
        cursor.extend_from_slice(prefix);
        cursor.extend_from_slice(&next_id.to_be_bytes());
    }
    Ok(())
}

/// Atomically persist all newly discovered pins into Shard `0`'s `Store` in a single WAL commit.
pub(crate) fn persist_discovered_routes(
    primary_shard: &MicroStoreShard,
    discovered: &DiscoveredRoutes,
) -> Result<()> {
    if discovered.datasets.is_empty() && discovered.keys.is_empty() {
        return Ok(());
    }
    ensure_primary_route_store_writable(primary_shard)?;
    let mut kv_pairs: Vec<(Vec<u8>, Vec<u8>)> =
        Vec::with_capacity(discovered.datasets.len() + discovered.keys.len());
    for (&dataset, &shard_id) in &discovered.datasets {
        kv_pairs.push((dataset_route_kv_key(dataset), encode_route_entry(shard_id)?));
    }
    for (route_key, &shard_id) in &discovered.keys {
        kv_pairs.push((key_route_kv_key(route_key)?, encode_route_entry(shard_id)?));
    }
    let ops: Vec<KvOp<'_>> = kv_pairs
        .iter()
        .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
        .collect();
    primary_shard.store.commit_kv_ops(&ops, ROUTE_COMMIT_WAIT)?;
    Ok(())
}

fn ensure_primary_route_store_writable(primary_shard: &MicroStoreShard) -> Result<()> {
    primary_shard.check_healthy()?;
    if primary_shard.owner.runtime().is_follower() {
        return Err(Error::Conflict(
            "micro-store router cannot persist route assignments while in follower mode".into(),
        ));
    }
    Ok(())
}

impl MicroStoreRouter {
    /// Resolve and durably pin `id` to its assigned healthy [`MicroStoreShard`] for write paths.
    ///
    /// Fast path is wait-free (`ArcSwap` load + `HashMap` lookup, zero locks, zero disk I/O) once
    /// `id` is pinned. First-ever write serializes under `route_lock` with `add_disk` to prevent
    /// concurrent expansion split-brain.
    pub fn pin_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        let current = self.topology.load();
        if current.dataset_routes.contains_key(&id) {
            return current.resolve_dataset_healthy(id);
        }
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if current.dataset_routes.contains_key(&id) {
            return current.resolve_dataset_healthy(id);
        }
        let target = current.resolve_dataset_healthy(id)?;
        if current.total_pins() >= MAX_PINNED_ROUTES {
            return Err(Error::ResourceExhausted(
                "microstore route table capacity exceeded".into(),
            ));
        }
        let primary = current.shards[0].as_ref();
        ensure_primary_route_store_writable(primary)?;
        let kv_key = dataset_route_kv_key(id);
        let encoded = encode_route_entry(target.shard_id)?;
        primary
            .store
            .commit_kv_ops(&[KvOp::Put(&kv_key, &encoded)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.dataset_routes.insert(id, target.shard_id);
        self.topology.store(Arc::new(updated));
        Ok(target)
    }

    /// Resolve and durably pin `key` to its assigned healthy [`MicroStoreShard`] for write paths.
    ///
    /// Fast path is wait-free (`ArcSwap` load + `HashMap` lookup, zero locks, zero disk I/O) once
    /// `key` is pinned.
    pub fn pin_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        let current = self.topology.load();
        if current.key_routes.contains_key(key) {
            return current.resolve_key_healthy(key);
        }
        let kv_key = key_route_kv_key(key)?;
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if current.key_routes.contains_key(key) {
            return current.resolve_key_healthy(key);
        }
        let target = current.resolve_key_healthy(key)?;
        if current.total_pins() >= MAX_PINNED_ROUTES {
            return Err(Error::ResourceExhausted(
                "microstore route table capacity exceeded".into(),
            ));
        }
        let primary = current.shards[0].as_ref();
        ensure_primary_route_store_writable(primary)?;
        let encoded = encode_route_entry(target.shard_id)?;
        primary
            .store
            .commit_kv_ops(&[KvOp::Put(&kv_key, &encoded)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.key_routes.insert(key.to_vec(), target.shard_id);
        self.topology.store(Arc::new(updated));
        Ok(target)
    }

    /// Remove a durable dataset route pin (e.g. after dataset retirement) with zero residual KV.
    pub fn unpin_dataset(&self, id: DatasetId) -> Result<()> {
        if !self.topology.load().dataset_routes.contains_key(&id) {
            return Ok(());
        }
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if !current.dataset_routes.contains_key(&id) {
            return Ok(());
        }
        let primary = current.shards[0].as_ref();
        ensure_primary_route_store_writable(primary)?;
        let kv_key = dataset_route_kv_key(id);
        primary
            .store
            .commit_kv_ops(&[KvOp::Delete(&kv_key)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.dataset_routes.remove(&id);
        self.topology.store(Arc::new(updated));
        Ok(())
    }

    /// Remove a durable key route pin (e.g. after table/volume drop) with zero residual KV.
    pub fn unpin_key(&self, key: &[u8]) -> Result<()> {
        if !self.topology.load().key_routes.contains_key(key) {
            return Ok(());
        }
        let kv_key = key_route_kv_key(key)?;
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if !current.key_routes.contains_key(key) {
            return Ok(());
        }
        let primary = current.shards[0].as_ref();
        ensure_primary_route_store_writable(primary)?;
        primary
            .store
            .commit_kv_ops(&[KvOp::Delete(&kv_key)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.key_routes.remove(key);
        self.topology.store(Arc::new(updated));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn route_entry_codec_satisfies_sealed_contract() {
        assert_sealed_codec_contract(
            &7u32,
            Magic::PoolMicroStoreRoute,
            |v| encode_route_entry(*v),
            decode_route_entry,
        );
        assert_rejects_legacy_json(decode_route_entry);
    }
}
