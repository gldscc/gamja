//! `P2` background idle bit-rot scrubber across local physical payload extents and Tier 2
//! erasure-coded [`StripeManifest`] shards.
#![forbid(unsafe_code)]

use crate::{
    blob::gc::{self as blob_gc, Locator},
    gc::visit_group_payloads_checked,
    replication::{ErasureReader, ManifestStore},
};
use contracts::{
    events::{CloudEvent, EventSeverity},
    replication::{
        ReplicaId, STRIPE_CHUNK_BYTES, SegmentId, ShardDigest, ShardKey, ShardStore,
        StripeManifest, StripeState,
    },
};
use model::{ChunkId, Error, Result, io};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use volume::{Address, Snapshot, Store, budget::MemoryLease};

const DEFAULT_MAX_EXTENTS_PER_TICK: usize = 1024;
const DEFAULT_MAX_STRIPES_PER_TICK: usize = 64;
const MAX_IN_MEMORY_REPAIR_BYTES: u64 = 2 * 1024 * 1024;

/// Configuration bounds for [`BitRotScrubber`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubConfig {
    pub source: String,
    pub max_extents_per_tick: usize,
    pub max_stripes_per_tick: usize,
    pub verify_payload_read: bool,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self {
            source: "gamja-pool/scrub".to_owned(),
            max_extents_per_tick: DEFAULT_MAX_EXTENTS_PER_TICK,
            max_stripes_per_tick: DEFAULT_MAX_STRIPES_PER_TICK,
            verify_payload_read: true,
        }
    }
}

impl ScrubConfig {
    pub fn validate(&self) -> Result<()> {
        if self.source.is_empty()
            || self.source.len() > contracts::events::MAX_EVENT_FIELD_BYTES
            || self.max_extents_per_tick == 0
            || self.max_stripes_per_tick == 0
        {
            return Err(Error::InvalidArgument("invalid BitRotScrubber config"));
        }
        Ok(())
    }
}

/// Summary returned by one bounded [`BitRotScrubber`] tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub extents_checked: u64,
    pub shards_checked: u64,
    pub corruptions_detected: u64,
    pub corruptions_repaired: u64,
    pub events: Vec<CloudEvent>,
}

#[derive(Default)]
struct ScrubCursors {
    extent_offset: usize,
    locator_after: Option<Vec<u8>>,
    stripe_after: Option<SegmentId>,
}

/// Bounded `P2` idle bit-rot scrubber verifying committed payload extents and Tier 2 shards.
pub struct BitRotScrubber {
    store: Arc<Store>,
    config: ScrubConfig,
    cursors: Mutex<ScrubCursors>,
    event_seq: AtomicU64,
}

impl BitRotScrubber {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        Self::with_config(store, ScrubConfig::default())
    }

    pub fn with_config(store: Arc<Store>, config: ScrubConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            store,
            config,
            cursors: Mutex::new(ScrubCursors::default()),
            event_seq: AtomicU64::new(1),
        })
    }

    pub fn config(&self) -> &ScrubConfig {
        &self.config
    }

    /// Run one bounded `P2` scrub pass over committed local payload extents (`b"\x82ext/"` +
    /// native Blob locators via `visit_group_payloads_checked`).
    pub fn scrub_extents(&self) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || self.scrub_extents_inner())
    }

    /// Run one bounded `P2` scrub pass over Tier 2 [`StripeManifest`] shards, repairing any
    /// silently bit-rotted shard via [`ErasureReader::read_shard_repaired`] + [`ShardStore::put_shard`].
    pub fn scrub_tier2_stripes(
        &self,
        manifests: &dyn ManifestStore,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    ) -> Result<ScrubReport> {
        io::with_class(io::Class::Background, || {
            self.scrub_tier2_stripes_inner(manifests, stores)
        })
    }

    /// Run both local extent scrubbing and (when provided) Tier 2 stripe scrubbing in one tick.
    pub fn scrub_once(
        &self,
        manifests: Option<&dyn ManifestStore>,
        stores: Option<&BTreeMap<ReplicaId, Arc<dyn ShardStore>>>,
    ) -> Result<ScrubReport> {
        let mut combined = self.scrub_extents()?;
        if let (Some(manifests), Some(stores)) = (manifests, stores) {
            let tier2 = self.scrub_tier2_stripes(manifests, stores)?;
            combined.extents_checked = combined
                .extents_checked
                .saturating_add(tier2.extents_checked);
            combined.shards_checked = combined.shards_checked.saturating_add(tier2.shards_checked);
            combined.corruptions_detected = combined
                .corruptions_detected
                .saturating_add(tier2.corruptions_detected);
            combined.corruptions_repaired = combined
                .corruptions_repaired
                .saturating_add(tier2.corruptions_repaired);
            combined.events.extend(tier2.events);
        }
        Ok(combined)
    }

    fn scrub_extents_inner(&self) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let snap = self.store.snapshot()?;
        let (start_offset, locator_after) = {
            let cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            (cursors.extent_offset, cursors.locator_after.clone())
        };

        // 1. Enumerate bounded committed physical payload extents via `visit_group_payloads_checked`.
        let mut all_extents = Vec::new();
        visit_group_payloads_checked(&snap, snap.root(), &|| Ok(()), &mut |addr, len| {
            all_extents.push((addr, len));
            Ok(())
        })?;

        let effective_start = if start_offset >= all_extents.len() {
            0
        } else {
            start_offset
        };
        let end_offset = effective_start
            .saturating_add(self.config.max_extents_per_tick)
            .min(all_extents.len());
        let extents_pass_done = end_offset >= all_extents.len();

        if self.config.verify_payload_read {
            let max_step = STRIPE_CHUNK_BYTES.min(self.store.limits().max_transfer_bytes);
            let mut buf = vec![0u8; max_step];
            for &(addr, len) in &all_extents[effective_start..end_offset] {
                report.extents_checked += 1;
                if let Err(Error::Corruption(detail)) =
                    verify_extent_readable(&snap, addr, len, &mut buf)
                {
                    report.corruptions_detected += 1;
                    report.events.push(self.make_event(
                        "scrub.corruption_detected",
                        EventSeverity::Warning,
                        format!("extent:{}:{}:{}", addr.device, addr.segment, addr.offset),
                        serde_json::json!({
                            "device": addr.device,
                            "segment": addr.segment,
                            "generation": addr.generation,
                            "offset": addr.offset,
                            "bytes": len,
                            "detail": detail,
                        }),
                    ));
                }
            }
        } else {
            report.extents_checked += (end_offset - effective_start) as u64;
        }

        // 2. Bounded BLAKE3 verification of committed native Blob locators.
        let (next_locator_after, locators_pass_done) =
            self.verify_bounded_locators(&snap, locator_after.as_deref(), &mut report)?;

        drop(snap);

        {
            let mut cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.extent_offset = if extents_pass_done { 0 } else { end_offset };
            cursors.locator_after = if locators_pass_done {
                None
            } else {
                next_locator_after
            };
        }

        if extents_pass_done && locators_pass_done {
            report.events.push(self.make_event(
                "scrub.pass_completed",
                EventSeverity::Info,
                "local-extents",
                serde_json::json!({
                    "scope": "extents",
                    "extents_checked": report.extents_checked,
                    "corruptions_detected": report.corruptions_detected,
                }),
            ));
        }

        Ok(report)
    }

    fn verify_bounded_locators(
        &self,
        snap: &Snapshot,
        after_key: Option<&[u8]>,
        report: &mut ScrubReport,
    ) -> Result<(Option<Vec<u8>>, bool)> {
        let locator_prefix = blob_gc::kind_prefix(blob_gc::LOCATOR);
        let start_key = after_key.unwrap_or(&locator_prefix);
        let mut rows = snap.try_clone()?.export(Some(start_key))?;
        let mut checked = 0usize;
        let mut last_key = None;
        let mut finished = true;

        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(&locator_prefix) {
                break;
            }
            if after_key.is_some_and(|prev| row.key() <= prev) {
                continue;
            }
            if checked >= self.config.max_extents_per_tick {
                finished = false;
                break;
            }
            let (dataset, handle) = blob_gc::decode_locator(row.key())?;
            let loc = Locator::decode(dataset, handle, row.value())?;
            last_key = Some(row.key().to_vec());
            checked += 1;
            report.extents_checked += 1;
            if let Err(Error::Corruption(detail)) = blob_gc::chunk(snap, loc) {
                report.corruptions_detected += 1;
                report.events.push(self.make_event(
                    "scrub.corruption_detected",
                    EventSeverity::Warning,
                    format!("locator:{}:{handle}", dataset.0),
                    serde_json::json!({
                        "dataset": dataset.0,
                        "handle": handle,
                        "hash": ShardDigest(loc.hash).to_hex(),
                        "detail": detail,
                    }),
                ));
            }
        }
        Ok((last_key, finished))
    }

    fn scrub_tier2_stripes_inner(
        &self,
        manifests: &dyn ManifestStore,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    ) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let after = {
            let cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.stripe_after
        };

        let mut batch = manifests.list_manifests(after, self.config.max_stripes_per_tick)?;
        if batch.is_empty() && after.is_some() {
            batch = manifests.list_manifests(None, self.config.max_stripes_per_tick)?;
        }
        let pass_finished = batch.len() < self.config.max_stripes_per_tick;
        let next_cursor = if pass_finished {
            None
        } else {
            batch.last().map(|m| m.segment)
        };
        {
            let mut cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.stripe_after = next_cursor;
        }

        let reader = ErasureReader::borrowed(self.store.clone(), stores);
        for manifest in batch {
            if manifest.state == StripeState::Retired {
                continue;
            }
            manifest.validate()?;
            self.scrub_one_stripe(&reader, &manifest, stores, &mut report)?;
        }

        if pass_finished {
            report.events.push(self.make_event(
                "scrub.pass_completed",
                EventSeverity::Info,
                "tier2-stripes",
                serde_json::json!({
                    "scope": "tier2_stripes",
                    "shards_checked": report.shards_checked,
                    "corruptions_detected": report.corruptions_detected,
                    "corruptions_repaired": report.corruptions_repaired,
                }),
            ));
        }

        Ok(report)
    }

    fn scrub_one_stripe(
        &self,
        reader: &ErasureReader<'_>,
        manifest: &StripeManifest,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
        report: &mut ScrubReport,
    ) -> Result<()> {
        let mut corrupt_indices = Vec::new();
        let mut bad_shards = BTreeSet::new();

        for placement in &manifest.shards {
            report.shards_checked += 1;
            let Some(shard_store) = stores.get(&placement.replica) else {
                bad_shards.insert(placement.shard_index);
                continue;
            };
            let key = ShardKey {
                segment: manifest.segment,
                shard_index: placement.shard_index,
            };
            match verify_shard_integrity(
                shard_store.as_ref(),
                key,
                manifest.shard_bytes,
                placement.digest,
            ) {
                ShardHealthCheck::Healthy => {}
                ShardHealthCheck::Corrupt => {
                    corrupt_indices.push(placement.shard_index);
                    bad_shards.insert(placement.shard_index);
                }
                ShardHealthCheck::Unavailable => {
                    bad_shards.insert(placement.shard_index);
                }
            }
        }

        for shard_idx in corrupt_indices {
            report.corruptions_detected += 1;
            let placement = &manifest.shards[usize::from(shard_idx)];
            let Some(shard_store) = stores.get(&placement.replica) else {
                continue;
            };

            let mut repair_buf = ScrubRepairBuffer::new(&self.store, manifest.shard_bytes)?;
            let repair_res = if bad_shards.len() <= 1 {
                reader.read_shard_repaired(manifest, shard_idx, &mut repair_buf)
            } else {
                let mut excluded = bad_shards.clone();
                excluded.remove(&shard_idx);
                reader.read_shard_repaired_excluding(
                    manifest,
                    shard_idx,
                    &excluded,
                    &mut repair_buf,
                )
            };
            if repair_res.is_err() {
                continue;
            }

            let meta = manifest.shard_meta(shard_idx)?;
            let mut repair_reader = repair_buf.into_reader()?;
            if shard_store.put_shard(meta, &mut repair_reader).is_err() {
                continue;
            }

            // Confirm clean readback and BLAKE3 verification after atomic replacement.
            let verified_head = shard_store
                .head_shard(meta.key, true)
                .is_ok_and(|h| h.len == meta.len && h.digest == meta.digest);
            let verified_read = matches!(
                verify_shard_integrity(
                    shard_store.as_ref(),
                    meta.key,
                    manifest.shard_bytes,
                    placement.digest
                ),
                ShardHealthCheck::Healthy
            );
            if verified_head && verified_read {
                bad_shards.remove(&shard_idx);
                report.corruptions_repaired += 1;
                report.events.push(self.make_event(
                    "scrub.corruption_repaired",
                    EventSeverity::Warning,
                    format!("{}:{}", manifest.segment, shard_idx),
                    serde_json::json!({
                        "segment": manifest.segment.to_hex(),
                        "shard_index": shard_idx,
                        "replica": placement.replica.to_string(),
                        "node": placement.node,
                        "digest": placement.digest.to_hex(),
                        "shard_bytes": manifest.shard_bytes,
                    }),
                ));
            }
        }

        Ok(())
    }

    fn make_event(
        &self,
        event_type: &str,
        severity: EventSeverity,
        subject: impl Into<String>,
        data: serde_json::Value,
    ) -> CloudEvent {
        let now_ms = current_unix_ms();
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        CloudEvent::new(
            format!("scrub-{now_ms}-{seq}"),
            self.config.source.clone(),
            event_type,
            now_ms,
            subject,
            severity,
            data,
        )
    }
}

enum ShardHealthCheck {
    Healthy,
    Corrupt,
    Unavailable,
}

fn verify_shard_integrity(
    shard_store: &dyn ShardStore,
    key: ShardKey,
    expected_len: u64,
    expected_digest: ShardDigest,
) -> ShardHealthCheck {
    let mut sink = HashingSink::default();
    match shard_store.get_shard(key, &mut sink) {
        Ok(meta)
            if meta.len == expected_len
                && meta.digest == expected_digest
                && sink.written == expected_len
                && sink.digest() == expected_digest =>
        {
            ShardHealthCheck::Healthy
        }
        Ok(_) | Err(Error::Corruption(_)) => ShardHealthCheck::Corrupt,
        Err(_) => ShardHealthCheck::Unavailable,
    }
}

fn verify_extent_readable(
    snap: &Snapshot,
    addr: Address,
    len: usize,
    buf: &mut [u8],
) -> Result<()> {
    let mut remaining = len;
    let mut off = 0u32;
    while remaining > 0 {
        let step = remaining.min(buf.len());
        let chunk_addr = Address {
            offset: addr
                .offset
                .checked_add(off)
                .ok_or_else(|| Error::Corruption("extent offset overflow during scrub".into()))?,
            ..addr
        };
        snap.read_bytes(chunk_addr, &mut buf[..step])?;
        remaining -= step;
        off = off.saturating_add(step as u32);
    }
    Ok(())
}

#[derive(Default)]
struct HashingSink {
    hasher: blake3::Hasher,
    written: u64,
}

impl HashingSink {
    fn digest(&self) -> ShardDigest {
        ShardDigest(ChunkId(*self.hasher.finalize().as_bytes()))
    }
}

impl Write for HashingSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum ScrubRepairBuffer {
    Memory { bytes: Vec<u8>, _lease: MemoryLease },
    TempFile { file: File, path: PathBuf },
}

impl ScrubRepairBuffer {
    fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_REPAIR_BYTES
            && let Ok(lease) = store.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = std::env::temp_dir().join(format!(
            "gamja-scrub-repair-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self::TempFile { file, path })
    }

    fn into_reader(self) -> Result<ScrubRepairReader> {
        match self {
            Self::Memory { bytes, _lease } => Ok(ScrubRepairReader::Memory {
                cursor: std::io::Cursor::new(bytes),
                _lease,
            }),
            Self::TempFile { mut file, path } => {
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(ScrubRepairReader::TempFile { file, path })
            }
        }
    }
}

impl Write for ScrubRepairBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Memory { bytes, .. } => {
                bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            Self::TempFile { file, .. } => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile { file, .. } => file.flush(),
        }
    }
}

enum ScrubRepairReader {
    Memory {
        cursor: std::io::Cursor<Vec<u8>>,
        _lease: MemoryLease,
    },
    TempFile {
        file: File,
        path: PathBuf,
    },
}

impl Read for ScrubRepairReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(STRIPE_CHUNK_BYTES);
        match self {
            Self::Memory { cursor, .. } => cursor.read(&mut buf[..cap]),
            Self::TempFile { file, .. } => file.read(&mut buf[..cap]),
        }
    }
}

impl Drop for ScrubRepairReader {
    fn drop(&mut self) {
        if let Self::TempFile { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Pool,
        replication::{LocalShardStore, ReplState, SealRequest, SegmentSealer},
    };
    use contracts::replication::{ErasureScheme, ReplicaGroupId};
    use model::{DatasetId, ObjectCondition};
    use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
    use std::path::Path;
    use volume::extent::{EXTENT_REF_PREFIX, ExtentRef};

    fn rep(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn grp(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn seg(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn target(idx: u8) -> ReplicaTarget {
        ReplicaTarget {
            replica: rep(idx),
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(format!("rack-{}", idx % 3)),
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        }
    }

    fn flip_payload_byte(path: &Path, payload_offset: u64) -> Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.seek(SeekFrom::Start(4096 + payload_offset))?;
        let mut b = [0u8; 1];
        file.read_exact(&mut b)?;
        b[0] ^= 0x5A;
        file.seek(SeekFrom::Start(4096 + payload_offset))?;
        file.write_all(&b)?;
        file.sync_data()?;
        Ok(())
    }

    #[test]
    fn bitrot_scrubber_detects_and_repairs_silent_rs42_shard_corruption_and_scrubs_extents()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("scrub.img");
        let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default())?;
        let store = pool.raw_store();

        // Populate both a Blob locator and a `\x82ext/` extent to exercise `scrub_extents`.
        pool.user_objects().put_object_bytes(
            DatasetId(1),
            "scrub-blob",
            b"verified-blob-payload",
            ObjectCondition::Missing,
            &[],
        )?;
        let mut ext_key = EXTENT_REF_PREFIX.to_vec();
        ext_key.extend_from_slice(b"vec/1/0");
        let ext_payload = vec![0x3Cu8; 8192];
        store.transaction(|tx| {
            let addr = tx.append_bytes(&ext_payload)?;
            let ext = ExtentRef {
                address: addr,
                byte_len: ext_payload.len() as u32,
                flags: 1,
            };
            tx.put(&ext_key, &ext.encode())
        })?;
        pool.checkpoint()?;

        // Seal an RS(4,2) segment across 6 LocalShardStores.
        let mut targets = Vec::new();
        let mut local_stores = BTreeMap::new();
        let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for idx in 1..=6u8 {
            targets.push(target(idx));
            let local = Arc::new(LocalShardStore::open(
                rep(idx),
                dir.path().join(format!("shards-{idx}")),
                store.clone(),
            )?);
            local_stores.insert(rep(idx), local.clone());
            shard_stores.insert(rep(idx), local);
        }

        let repl_state = ReplState::new(store.clone());
        let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
        let payload: Vec<u8> = (0..(260 * 1024))
            .map(|i| ((i * 17) ^ (i >> 5)) as u8)
            .collect();
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp(1),
                segment: seg(1),
                scheme: ErasureScheme::RS_4_2,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &shard_stores,
                manifests: &repl_state,
            },
        )?;

        // Inject silent bit-rot into shard 1's on-disk payload file.
        let victim = &manifest.shards[1];
        let victim_path = local_stores[&victim.replica].shard_path(ShardKey {
            segment: manifest.segment,
            shard_index: victim.shard_index,
        });
        flip_payload_byte(&victim_path, 128)?;

        // Verify local extent scrubbing passes cleanly.
        let scrubber = BitRotScrubber::new(store.clone())?;
        let ext_report = scrubber.scrub_extents()?;
        assert!(ext_report.extents_checked >= 2);
        assert_eq!(ext_report.corruptions_detected, 0);
        assert!(
            ext_report.events.iter().any(
                |e| e.event_type == "scrub.pass_completed" && e.severity == EventSeverity::Info
            )
        );

        // Run Tier 2 P2 scrubbing: detects, repairs via ErasureReader::read_shard_repaired,
        // re-writes via put_shard, verifies readback, and emits CloudEvents!
        let report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
        assert_eq!(report.shards_checked, 6);
        assert_eq!(report.corruptions_detected, 1);
        assert_eq!(report.corruptions_repaired, 1);
        assert!(report.events.iter().any(|e| {
            e.event_type == "scrub.corruption_repaired"
                && e.severity == EventSeverity::Warning
                && e.validate().is_ok()
        }));
        assert!(report.events.iter().any(|e| {
            e.event_type == "scrub.pass_completed"
                && e.severity == EventSeverity::Info
                && e.validate().is_ok()
        }));

        // Subsequent ErasureReader::read_segment must succeed cleanly with zero degradation!
        let reader = ErasureReader::new(store, shard_stores);
        let (reconstructed, read_report) = reader.read_segment_to_vec(&manifest)?;
        assert_eq!(reconstructed, payload);
        assert!(!read_report.degraded);
        assert!(read_report.corrupted_shards.is_empty());
        Ok(())
    }

    #[test]
    fn bitrot_scrubber_repairs_lrc_12_2_2_silent_shard_corruption() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("scrub-lrc.img");
        let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default())?;
        let store = pool.raw_store();

        let mut targets = Vec::new();
        let mut local_stores = BTreeMap::new();
        let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for idx in 1..=16u8 {
            targets.push(target(idx));
            let local = Arc::new(LocalShardStore::open(
                rep(idx),
                dir.path().join(format!("lrc-shards-{idx}")),
                store.clone(),
            )?);
            local_stores.insert(rep(idx), local.clone());
            shard_stores.insert(rep(idx), local);
        }

        let repl_state = ReplState::new(store.clone());
        let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
        let payload: Vec<u8> = (0..(780 * 1024))
            .map(|i| ((i * 29) ^ (i >> 7)) as u8)
            .collect();
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp(2),
                segment: seg(2),
                scheme: ErasureScheme::LRC_12_2_2,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &shard_stores,
                manifests: &repl_state,
            },
        )?;

        let victim = &manifest.shards[3];
        let victim_path = local_stores[&victim.replica].shard_path(ShardKey {
            segment: manifest.segment,
            shard_index: victim.shard_index,
        });
        flip_payload_byte(&victim_path, 512)?;

        let scrubber = BitRotScrubber::new(store.clone())?;
        let report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
        assert_eq!(report.shards_checked, 16);
        assert_eq!(report.corruptions_detected, 1);
        assert_eq!(report.corruptions_repaired, 1);
        assert!(report.events.iter().any(|e| {
            e.event_type == "scrub.corruption_repaired"
                && e.severity == EventSeverity::Warning
                && e.validate().is_ok()
        }));

        let reader = ErasureReader::new(store, shard_stores);
        let mut out = Vec::new();
        let read_report = reader.read_segment(&manifest, &mut out)?;
        assert_eq!(out, payload);
        assert!(!read_report.degraded);
        Ok(())
    }
}
