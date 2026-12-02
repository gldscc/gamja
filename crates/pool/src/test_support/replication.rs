#![allow(clippy::disallowed_methods, clippy::disallowed_types, dead_code)]
use crate::test_support::{make_target, rep_id};
use ::replication::*;
use contracts::replication::{
    ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardKey, ShardMeta, ShardStore,
    StripeManifest,
};
use model::{Error, Result};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(crate) fn sim_offline(msg: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        msg,
    ))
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
}
