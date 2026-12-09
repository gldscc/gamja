// Test-only harness loaded exclusively under `#[cfg(test)] mod orphan_gc_tests`.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    ApprovalApplyPort, BlockTransport, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES,
    PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, QuorumCoordinator, QuorumPeer, ReplState,
    ReplicaApplier,
    test_support::{make_target, rep_id, sim_offline},
};
use bytes::Bytes;
use contracts::{
    controller::{VoteReply, VoteRequest},
    replication::{
        FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch, ReplicatedEntry,
    },
    slab::SlabId,
};
use model::{ChunkId, Error, Result};
use placement::replication::ReplicaTarget;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{
    Limits, Store,
    block_container::{MIN_CONTAINER_CAPACITY, RingWal},
    device::Group,
    journal::{
        Record, Shard,
        approval::{
            ApprovalJournal, Decision, Executor, LogRead, LogReadCursor, Payload, ReplicatedRecord,
        },
    },
};

pub(super) fn open_cluster_transport(
    dir: &Path,
    nodes: u8,
) -> Result<(Arc<BlockTransport>, Vec<Arc<RingWal>>)> {
    let local = Arc::new(BlockTransport::new());
    let mut rings = Vec::with_capacity(usize::from(nodes));
    for i in 1..=nodes {
        let ring = local.open_or_format_disk(
            rep_id(i),
            dir.join(format!("disk-{i}.img")),
            MIN_CONTAINER_CAPACITY,
            format!("disk-{i}"),
        )?;
        rings.push(ring);
    }
    Ok((local, rings))
}

pub(super) fn cluster_targets(nodes: u8) -> Vec<ReplicaTarget> {
    (1..=nodes)
        .map(|i| make_target(i, &format!("rack-{i}")))
        .collect()
}

pub(super) fn has_shard(
    tx: &BlockTransport,
    replica: ReplicaId,
    slab_id: SlabId,
    shard_index: u8,
) -> bool {
    tx.list_local_shards().is_ok_and(|shards| {
        shards
            .iter()
            .any(|s| s.replica == replica && s.slab_id == slab_id && s.shard_index == shard_index)
    })
}

pub(super) fn count_raw_pending_delete_kv_keys(store: &Store) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
    let mut count = 0usize;
    while let Some(row) = export.next_row()? {
        if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
            break;
        }
        count += 1;
    }
    Ok(count)
}

const PENDING_DELETE_REPL_TAG: &[u8] = b"OPDQ";

#[derive(Serialize, Deserialize)]
pub(super) enum PendingDeleteReplOp {
    Enqueue(Vec<(PendingShardDelete, u64)>),
    Remove {
        slab_id: SlabId,
        shard_index: u8,
        target_replica: ReplicaId,
    },
}

fn apply_pending_delete_op(
    state: &ReplState,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<()> {
    if decision.mutation != PENDING_DELETE_REPL_TAG {
        return Ok(());
    }
    let mut raw = vec![0u8; record.payload_bytes() as usize];
    payload.read(&mut raw)?;
    let op: PendingDeleteReplOp = serde_json::from_slice(&raw)
        .map_err(|e| Error::Corruption(format!("decode pending delete repl op: {e}").into()))?;
    match op {
        PendingDeleteReplOp::Enqueue(entries) => {
            state.enqueue_shard_deletes(&entries)?;
        }
        PendingDeleteReplOp::Remove {
            slab_id,
            shard_index,
            target_replica,
        } => {
            state.remove_pending_shard_delete(slab_id, shard_index, target_replica)?;
        }
    }
    Ok(())
}

struct PendingDeleteJournalPort {
    exec: Executor<(), (), 16>,
    pub(super) state: Arc<ReplState>,
}

impl PendingDeleteJournalPort {
    fn open(store: &Arc<Store>, state: Arc<ReplState>, create: bool) -> Result<Arc<Self>> {
        let container = store.block_container();
        let shards = if create {
            [
                Shard::create_embedded(container, store.clone(), 0)?,
                Shard::create_embedded(container, store.clone(), 1)?,
            ]
        } else {
            [
                Shard::open_embedded(container, store.clone(), 0, true)?,
                Shard::open_embedded(container, store.clone(), 1, true)?,
            ]
        };
        let state_for_recover = Arc::clone(&state);
        let journal = ApprovalJournal::recover(shards, move |payload, record, decision| {
            apply_pending_delete_op(&state_for_recover, payload, record, decision)
        })?;
        Ok(Arc::new(Self {
            exec: Executor::new(journal)?,
            state,
        }))
    }
}

impl ApprovalApplyPort for PendingDeleteJournalPort {
    fn last_order(&self) -> u64 {
        self.exec.last_order()
    }
    fn last_term(&self) -> u64 {
        self.exec.last_term()
    }
    fn projected_order(&self) -> u64 {
        self.exec.projected_order()
    }
    fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.exec.append_replicated(records)
    }
    fn append_barrier(&self, term: u64) -> Result<u64> {
        self.exec.append_barrier(term)
    }
    fn project_through(&self, order: u64) -> Result<u64> {
        self.exec
            .project_through(order, |payload, record, decision| {
                apply_pending_delete_op(&self.state, payload, record, decision)
            })
    }
    fn truncate_after(&self, order: u64) -> Result<()> {
        self.exec.truncate_after(order)
    }
    fn read_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.exec.read_log(
            after_order,
            cursor,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }
    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        self.exec.term_at(order)
    }
    fn checkpoint_batch_limit(&self) -> usize {
        32
    }
    fn checkpoint(&self, maximum: usize) -> Result<usize> {
        Ok(self
            .exec
            .checkpoint(maximum, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count())
    }
    fn notify_checkpoint_if_needed(&self) {}
}

struct PartitionedPeer(ReplicaId);

impl QuorumReplica for PartitionedPeer {
    fn replica_id(&self) -> ReplicaId {
        self.0
    }
    fn replicate_batch(&self, _: &ReplicatedBatch) -> Result<ReplicateReply> {
        Err(sim_offline("partitioned"))
    }
    fn read_fence(&self, _: ReadFenceRequest) -> Result<ReadFenceReply> {
        Err(sim_offline("partitioned"))
    }
    fn request_vote(&self, _: VoteRequest) -> Result<VoteReply> {
        Err(sim_offline("partitioned"))
    }
    fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
        Err(sim_offline("partitioned"))
    }
}

pub(super) struct ReplicatedNode {
    pub(super) id: ReplicaId,
    group: ReplicaGroupId,
    image: PathBuf,
    clog: PathBuf,
    pub(super) store: Arc<Store>,
    pub(super) state: Arc<ReplState>,
    journal: Arc<PendingDeleteJournalPort>,
    pub(super) applier: Arc<ReplicaApplier>,
}

impl ReplicatedNode {
    fn open_store(image: &Path, create: bool) -> Result<Arc<Store>> {
        let limits = Limits::default();
        let store = if create {
            Store::new(Group::create_image(image, 64 << 20)?, limits)?
        } else {
            Store::open(&[image.to_path_buf()], limits)?
        };
        let backings = store
            .stable_backing_ids()?
            .ok_or_else(|| Error::Corruption("image store missing stable backing id".into()))?;
        store.approve_backings(&backings)?;
        Ok(Arc::new(store))
    }

    pub(super) fn create(dir: &Path, group: ReplicaGroupId, n: u8) -> Result<Self> {
        let image = dir.join(format!("repl-{n}.img"));
        let store = Self::open_store(&image, true)?;
        Self::open_inner(
            group,
            rep_id(n),
            image,
            dir.join(format!("clog-{n}")),
            store,
            true,
        )
    }

    pub(super) fn restart(self) -> Result<Self> {
        let Self {
            id,
            group,
            image,
            clog,
            store,
            state,
            journal,
            applier,
        } = self;
        drop((applier, journal, state, store));
        let store = Self::open_store(&image, false)?;
        Self::open_inner(group, id, image, clog, store, false)
    }

    fn open_inner(
        group: ReplicaGroupId,
        id: ReplicaId,
        image: PathBuf,
        clog: PathBuf,
        store: Arc<Store>,
        create: bool,
    ) -> Result<Self> {
        let state = Arc::new(ReplState::new(Arc::clone(&store)));
        let journal = PendingDeleteJournalPort::open(&store, Arc::clone(&state), create)?;
        let catchup = Arc::new(CatchupLog::open(
            clog.clone(),
            Arc::clone(&store),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        let applier = Arc::new(ReplicaApplier::new(
            group,
            id,
            journal.clone(),
            Arc::clone(&state),
            catchup,
        )?);
        Ok(Self {
            id,
            group,
            image,
            clog,
            store,
            state,
            journal,
            applier,
        })
    }

    pub(super) fn peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: format!("node-{}", self.id.0[15]),
            client: self.applier.clone(),
        }
    }

    pub(super) fn partitioned_peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: format!("partitioned-{}", self.id.0[15]),
            client: Arc::new(PartitionedPeer(self.id)),
        }
    }

    pub(super) fn replicate_op(
        &self,
        coord: &QuorumCoordinator,
        term: u64,
        op: &PendingDeleteReplOp,
    ) -> Result<()> {
        let order = self.journal.last_order() + 1;
        let payload = Bytes::from(
            serde_json::to_vec(op)
                .map_err(|e| Error::Corruption(format!("encode op: {e}").into()))?,
        );
        let entry = ReplicatedEntry {
            shard_id: 0,
            order,
            epoch: 1,
            origin_incarnation: self.id.0,
            origin_sequence: order,
            mutation: PENDING_DELETE_REPL_TAG.to_vec(),
            payload_hash: ChunkId::from_bytes(&payload),
            payload,
        };
        self.journal.append_replicated_batch(&[ReplicatedRecord {
            order,
            epoch: entry.epoch,
            term,
            origin_incarnation: entry.origin_incarnation,
            origin_sequence: entry.origin_sequence,
            mutation: &entry.mutation,
            payload: &entry.payload,
        }])?;
        coord.replicate_entries(vec![entry])
    }

    pub(super) fn sync_from(&self, leader: &Self, coord: &QuorumCoordinator) -> Result<()> {
        let target = coord.committed_order();
        if self.applier.last_log().order < target {
            self.applier.catch_up_from(leader.applier.as_ref())?;
        }
        self.applier
            .replicated_log()
            .commit_through(target)
            .map(drop)
    }
}
