#![allow(clippy::disallowed_methods, clippy::disallowed_types, dead_code)]
use super::*;
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch, SegmentId,
    ShardKey, ShardMeta, ShardStore, StripeManifest,
};
use model::{Error, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use volume::{Limits, Store, device::Group};

pub(crate) fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

pub(crate) fn rep_id(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}

pub(crate) fn grp_id(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub(crate) fn seg_id(n: u8) -> SegmentId {
    SegmentId(id16(n))
}

pub(crate) fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub(crate) fn create_store(
    dir: &Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Result<Arc<Store>> {
    let path = dir.join(name);
    let group = Group::create_image(&path, bytes)?;
    Ok(Arc::new(Store::new(group, limits)?))
}

pub(crate) fn make_target_ex(
    idx: u8,
    node: &str,
    rack: Option<&str>,
    devices: &[&str],
    media_class: MediaClass,
    tier_role: TierRole,
) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep_id(idx),
        pool: format!("{idx:032x}"),
        node: node.to_owned(),
        zone: None,
        rack: rack.map(str::to_owned),
        backing_devices: devices.iter().map(|d| (*d).to_owned()).collect(),
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class,
        tier_role,
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

pub(crate) fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
    make_target_ex(
        idx,
        &format!("node-{idx:02}"),
        Some(rack),
        &[&format!("nvme-{idx:02}")],
        MediaClass::default(),
        TierRole::default(),
    )
}

pub(crate) fn sim_offline(msg: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        msg,
    ))
}

pub(crate) struct FaultyQuorumPeer {
    pub(crate) replica: ReplicaId,
    inner: Mutex<Option<Arc<dyn QuorumReplica>>>,
    offline: AtomicBool,
    delay_ms: AtomicU64,
    force_stale_term: AtomicU64,
}

impl FaultyQuorumPeer {
    pub(crate) fn new(inner: Arc<dyn QuorumReplica>) -> Arc<Self> {
        Arc::new(Self {
            replica: inner.replica_id(),
            inner: Mutex::new(Some(inner)),
            offline: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
            force_stale_term: AtomicU64::new(0),
        })
    }

    fn inner_arc(&self) -> Result<Arc<dyn QuorumReplica>> {
        self.inner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| sim_offline("simulated peer crashed/detached"))
    }

    fn check_online(&self) -> Result<Option<AuthorityTerm>> {
        if self.offline.load(Ordering::Acquire) {
            return Err(sim_offline("simulated peer offline"));
        }
        let stale = self.force_stale_term.load(Ordering::Acquire);
        Ok((stale > 0).then_some(AuthorityTerm(stale)))
    }
}

impl QuorumReplica for FaultyQuorumPeer {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let delay = self.delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        if let Some(current_term) = self.check_online()? {
            return Ok(ReplicateReply::StaleTerm { current_term });
        }
        self.inner_arc()?.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        if let Some(current_term) = self.check_online()? {
            return Ok(ReadFenceReply::StaleTerm { current_term });
        }
        self.inner_arc()?.read_fence(request)
    }

    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        if let Some(current_term) = self.check_online()? {
            return Ok(VoteReply {
                term: current_term,
                granted: false,
            });
        }
        self.inner_arc()?.request_vote(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(sim_offline("simulated peer offline"));
        }
        self.inner_arc()?.fetch_log(request)
    }
}

pub(crate) struct InstrumentedShardStore {
    pub(crate) inner: Arc<LocalShardStore>,
    offline: AtomicBool,
    get_calls: AtomicUsize,
    head_calls: AtomicUsize,
    put_calls: AtomicUsize,
}

impl InstrumentedShardStore {
    pub(crate) fn new(inner: Arc<LocalShardStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            offline: AtomicBool::new(false),
            get_calls: AtomicUsize::new(0),
            head_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
        })
    }

    pub(crate) fn set_offline(&self, v: bool) {
        self.offline.store(v, Ordering::Release);
    }

    pub(crate) fn reset_counts(&self) {
        self.get_calls.store(0, Ordering::Release);
        self.head_calls.store(0, Ordering::Release);
        self.put_calls.store(0, Ordering::Release);
    }

    pub(crate) fn get_calls(&self) -> usize {
        self.get_calls.load(Ordering::Acquire)
    }

    pub(crate) fn put_calls(&self) -> usize {
        self.put_calls.load(Ordering::Acquire)
    }

    fn check(&self) -> Result<()> {
        if self.offline.load(Ordering::Acquire) {
            Err(sim_offline("simulated shard node offline"))
        } else {
            Ok(())
        }
    }
}

impl ShardStore for InstrumentedShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        self.put_calls.fetch_add(1, Ordering::AcqRel);
        self.check()?;
        self.inner.put_shard(meta, input)
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        self.check()?;
        self.inner.get_shard(key, output)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        off: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        self.check()?;
        self.inner.get_shard_range(key, off, len, out)
    }

    fn head_shard(&self, key: ShardKey, verify: bool) -> Result<ShardMeta> {
        self.head_calls.fetch_add(1, Ordering::AcqRel);
        self.check()?;
        self.inner.head_shard(key, verify)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.check()?;
        self.inner.delete_shard(key)
    }
}

pub(crate) fn flip_bit_on_disk(path: &Path, payload_offset: u64) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)?;
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    file.write_all(&byte)?;
    file.sync_data()?;
    Ok(())
}

pub(crate) struct ShardCluster {
    pub(crate) targets: Vec<ReplicaTarget>,
    pub(crate) raw_stores: BTreeMap<ReplicaId, Arc<LocalShardStore>>,
    pub(crate) inst_stores: BTreeMap<ReplicaId, Arc<InstrumentedShardStore>>,
    pub(crate) stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
}

impl ShardCluster {
    pub(crate) fn open(dir: &Path, store: &Arc<Store>, count: u8, racks: u8) -> Result<Self> {
        let mut targets = Vec::new();
        let mut raw_stores = BTreeMap::new();
        let mut inst_stores = BTreeMap::new();
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for idx in 1..=count {
            let rack = if racks == 0 {
                format!("rack-{idx}")
            } else {
                format!("rack-{}", (idx - 1) % racks)
            };
            targets.push(make_target(idx, &rack));
            let local = Arc::new(LocalShardStore::open(
                rep_id(idx),
                dir.join(format!("shards-{idx:02}")),
                store.clone(),
            )?);
            let inst = InstrumentedShardStore::new(local.clone());
            raw_stores.insert(rep_id(idx), local);
            inst_stores.insert(rep_id(idx), inst.clone());
            stores.insert(rep_id(idx), inst);
        }
        Ok(Self {
            targets,
            raw_stores,
            inst_stores,
            stores,
        })
    }

    pub(crate) fn reset_counts(&self) {
        self.inst_stores.values().for_each(|s| s.reset_counts());
    }

    pub(crate) fn snapshot(&self) -> ClusterSnapshot {
        ClusterSnapshot {
            targets: self.targets.clone(),
            stores: self.stores.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal(
        &self,
        sealer: &SegmentSealer,
        group: ReplicaGroupId,
        seg: SegmentId,
        scheme: ErasureScheme,
        payload: &[u8],
        manifests: &dyn ManifestStore,
        exclude: &BTreeSet<ReplicaId>,
    ) -> Result<StripeManifest> {
        sealer.seal_bytes(
            payload,
            SealRequest {
                group,
                segment: seg,
                scheme,
                targets: &self.targets,
                exclude_replicas: exclude,
                stores: &self.stores,
                manifests,
            }
            .with_cluster_map(None),
        )
    }
}

pub(crate) fn dummy_batch(
    group: ReplicaGroupId,
    term: u64,
    order: u64,
    prev_term: u64,
    payload: bytes::Bytes,
) -> ReplicatedBatch {
    ReplicatedBatch {
        group,
        term: AuthorityTerm(term),
        leader: rep_id(1),
        prev_order: order - 1,
        prev_term: AuthorityTerm(prev_term),
        entry_term: AuthorityTerm(term),
        leader_commit: order,
        entries: vec![contracts::replication::ReplicatedEntry {
            order,
            epoch: 1,
            origin_incarnation: [1; 16],
            origin_sequence: order,
            mutation: b"BLK1dummy".to_vec(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    }
}

pub(crate) struct ManualClock(pub(crate) AtomicU64);

impl ManualClock {
    pub(crate) fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }

    pub(crate) fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }

    pub(crate) fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs * 1000);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// In-memory model of the approval journal behind [`ApprovalApplyPort`]: held entries with
/// their creation terms, a projected (committed) order, and truncation of the unprojected suffix.
#[derive(Default)]
pub(crate) struct MemoryJournal {
    entries: parking_lot::Mutex<Vec<volume::journal::approval::LogEntry>>,
    projected: AtomicU64,
}

impl MemoryJournal {
    /// `(order, term)` of every held entry.
    pub(crate) fn history(&self) -> Vec<(u64, u64)> {
        self.entries
            .lock()
            .iter()
            .map(|entry| (entry.order, entry.term))
            .collect()
    }

    /// Payload bytes of every held entry, in order.
    pub(crate) fn payloads(&self) -> Vec<Vec<u8>> {
        self.entries
            .lock()
            .iter()
            .map(|entry| entry.payload.clone().unwrap_or_default())
            .collect()
    }

    /// Model a restart: nothing above the (absent) checkpoint is known projected anymore.
    pub(crate) fn crash(&self) {
        self.projected.store(0, Ordering::Release);
    }
}

impl ApprovalApplyPort for MemoryJournal {
    fn last_order(&self) -> u64 {
        self.entries.lock().last().map_or(0, |entry| entry.order)
    }

    fn last_term(&self) -> u64 {
        self.entries.lock().last().map_or(0, |entry| entry.term)
    }

    fn projected_order(&self) -> u64 {
        self.projected.load(Ordering::Acquire)
    }

    fn append_replicated_batch(
        &self,
        records: &[volume::journal::approval::ReplicatedRecord<'_>],
    ) -> Result<usize> {
        let mut log = self.entries.lock();
        for record in records {
            let (next, last_term) = log
                .last()
                .map_or((1, 0), |entry| (entry.order + 1, entry.term));
            if record.order != next || record.term < last_term {
                return Err(Error::Conflict("non-contiguous replicated record".into()));
            }
            log.push(volume::journal::approval::LogEntry {
                order: record.order,
                epoch: record.epoch,
                term: record.term,
                origin_incarnation: record.origin_incarnation,
                origin_sequence: record.origin_sequence,
                mutation: record.mutation.to_vec(),
                payload_hash: model::ChunkId::from_bytes(record.payload).0,
                payload: Some(record.payload.to_vec()),
            });
        }
        Ok(records.len())
    }

    fn append_barrier(&self, term: u64) -> Result<u64> {
        if term < self.last_term() {
            return Err(Error::Conflict("barrier term precedes log term".into()));
        }
        let order = self.last_order() + 1;
        self.entries
            .lock()
            .push(volume::journal::approval::LogEntry {
                order,
                epoch: 0,
                term,
                origin_incarnation: [0xba; 16],
                origin_sequence: order,
                mutation: model::binary::Magic::VolumeApprovalBarrier
                    .as_bytes()
                    .to_vec(),
                payload_hash: model::ChunkId::from_bytes(&[]).0,
                payload: Some(Vec::new()),
            });
        Ok(order)
    }

    fn project_through(&self, order: u64) -> Result<u64> {
        let target = order.min(self.last_order());
        Ok(self
            .projected
            .fetch_max(target, Ordering::AcqRel)
            .max(target))
    }

    fn truncate_after(&self, order: u64) -> Result<()> {
        if order < self.projected_order() {
            return Err(Error::Conflict(
                "cannot truncate committed approval records".into(),
            ));
        }
        self.entries.lock().retain(|entry| entry.order <= order);
        Ok(())
    }

    fn read_log(
        &self,
        after_order: u64,
        max_entries: usize,
        _max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<Vec<volume::journal::approval::LogEntry>> {
        Ok(self
            .entries
            .lock()
            .iter()
            .filter(|entry| entry.order > after_order)
            .take(max_entries)
            .map(|entry| {
                let mut entry = entry.clone();
                if !with_payload {
                    entry.payload = None;
                }
                entry
            })
            .collect())
    }

    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        if order == 0 {
            return Ok(Some(0));
        }
        Ok(self
            .entries
            .lock()
            .iter()
            .find(|entry| entry.order == order)
            .map(|entry| entry.term))
    }

    fn checkpoint_batch_limit(&self) -> usize {
        64
    }

    fn checkpoint(&self, _maximum: usize) -> Result<usize> {
        Ok(0)
    }

    fn notify_checkpoint_if_needed(&self) {}
}

/// A replicated log over a fresh [`MemoryJournal`] and an archive in `dir`.
pub(crate) fn memory_log(
    dir: &Path,
    store: Arc<Store>,
    group: ReplicaGroupId,
    replica: ReplicaId,
) -> Result<(Arc<MemoryJournal>, Arc<ReplicatedLog>)> {
    let journal = Arc::new(MemoryJournal::default());
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let archive = Arc::new(CatchupLog::open(
        dir.to_path_buf(),
        store,
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    Ok((journal, ReplicatedLog::new(group, replica, &port, archive)?))
}
