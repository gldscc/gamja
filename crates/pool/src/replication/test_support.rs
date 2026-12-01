#![allow(dead_code, clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::approval::Runtime;
use crate::test_support::{create_image, grp_id, make_target, open_shared_runtime, rep_id};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch, SegmentId,
    ShardKey, ShardMeta, ShardStore, StripeManifest,
};
use model::{Error, Result};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use volume::Limits;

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
    pub(crate) fn detach(&self) {
        self.set_offline(true);
        *self.inner.lock().unwrap() = None;
    }
    fn inner_arc(&self) -> Result<Arc<dyn QuorumReplica>> {
        self.inner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| sim_offline("simulated peer crashed/detached"))
    }
    pub(crate) fn set_offline(&self, v: bool) {
        self.offline.store(v, Ordering::Release);
    }
    pub(crate) fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::Release);
    }
    pub(crate) fn set_force_stale_term(&self, term: u64) {
        self.force_stale_term.store(term, Ordering::Release);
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

pub(crate) struct FailingManifestStore;

impl ManifestStore for FailingManifestStore {
    fn get_manifest(&self, _: SegmentId) -> Result<Option<StripeManifest>> {
        Err(sim_offline("simulated manifest outage"))
    }
    fn list_manifests(&self, _: Option<SegmentId>, _: usize) -> Result<Vec<StripeManifest>> {
        Err(sim_offline("simulated manifest outage"))
    }
    fn commit_manifest(&self, _: &StripeManifest, _: Option<u64>) -> Result<()> {
        Err(sim_offline("simulated manifest outage"))
    }
    fn delete_manifest(&self, _: SegmentId, _: Option<u64>) -> Result<bool> {
        Err(sim_offline("simulated manifest outage"))
    }
    fn count_manifests(&self) -> Result<u64> {
        Err(sim_offline("simulated manifest outage"))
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

pub(crate) struct ReplicaNode {
    pub(crate) img: PathBuf,
    pub(crate) rt: Arc<Runtime>,
    pub(crate) state: Arc<ReplState>,
    pub(crate) log: Arc<CatchupLog>,
    pub(crate) applier: Arc<ReplicaApplier>,
    pub(crate) peer: Arc<FaultyQuorumPeer>,
}

impl ReplicaNode {
    pub(crate) fn open(
        dir: &Path,
        tag: &str,
        group: ReplicaGroupId,
        idx: u8,
        create: bool,
    ) -> Result<Self> {
        let img = if create {
            create_image(dir, &format!("{tag}.img"), 128 << 20, Limits::default())?
        } else {
            dir.join(format!("{tag}.img"))
        };
        let rt = open_shared_runtime(&img)?;
        let state = Arc::new(ReplState::new(rt.pool().raw_store()));
        let log = Arc::new(CatchupLog::open(
            dir.join(format!("clog-{tag}")),
            rt.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        let applier = Arc::new(ReplicaApplier::new(
            group,
            rep_id(idx),
            rt.clone(),
            state.clone(),
            log.clone(),
        )?);
        let peer = FaultyQuorumPeer::new(applier.clone());
        Ok(Self {
            img,
            rt,
            state,
            log,
            applier,
            peer,
        })
    }
}

pub(crate) fn start_quorum(
    group: ReplicaGroupId,
    primary_idx: u8,
    term: u64,
    primary: &ReplicaNode,
    followers: &[&ReplicaNode],
    init_order: u64,
    init_term: AuthorityTerm,
) -> Result<Arc<QuorumCoordinator>> {
    let peers = followers
        .iter()
        .map(|f| QuorumPeer {
            replica: f.peer.replica,
            node: format!("n-{}", f.peer.replica.0[15]),
            client: f.peer.clone(),
        })
        .collect();
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(primary_idx), AuthorityTerm(term)),
        peers,
        primary.state.clone(),
        primary.log.clone(),
        init_order,
        init_term,
    )?;
    primary.applier.attach_coordinator(&coord);
    primary.rt.attach_quorum(coord.clone())?;
    Ok(coord)
}

pub(crate) struct ShardCluster {
    pub(crate) targets: Vec<ReplicaTarget>,
    pub(crate) raw_stores: BTreeMap<ReplicaId, Arc<LocalShardStore>>,
    pub(crate) inst_stores: BTreeMap<ReplicaId, Arc<InstrumentedShardStore>>,
    pub(crate) stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
}

impl ShardCluster {
    pub(crate) fn open(
        dir: &Path,
        store: &Arc<volume::Store>,
        count: u8,
        racks: u8,
    ) -> Result<Self> {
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
            },
        )
    }

    pub(crate) fn snapshot(&self) -> ClusterSnapshot {
        ClusterSnapshot {
            targets: self.targets.clone(),
            stores: self.stores.clone(),
        }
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

pub(crate) fn test_group(n: u8) -> ReplicaGroupId {
    grp_id(n)
}
