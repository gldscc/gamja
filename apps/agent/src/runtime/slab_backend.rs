//! Multi-disk local shard backend unifying file-backed [`LocalTransport`] and raw-block [`BlockTransport`].
#![forbid(unsafe_code)]

use arc_swap::ArcSwap;
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{Error, ErrorKind, Result, cache::ShardedCache};
use replication::slab::{
    BlockTransport, LocalSlabShard, LocalTransport, SegmentHeader, ShardAppendItem, ShardTransport,
    SlabDescribePayload,
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabAppendItem};
use volume::block_container::BlockSlabRegion;

const PEER_DEGRADED_COOLDOWN_MS: u64 = 5_000;

/// Local shard backend delegating across `BlockTransport` and optional legacy `LocalTransport`.
pub struct LocalSlabBackend {
    file: Option<Arc<LocalTransport>>,
    file_replicas: ArcSwap<HashSet<ReplicaId>>,
    block: Arc<BlockTransport>,
}

impl LocalSlabBackend {
    pub fn from_file(local_replica: ReplicaId, file: Arc<LocalTransport>) -> Self {
        let mut set = HashSet::new();
        set.insert(local_replica);
        Self {
            file: Some(file),
            file_replicas: ArcSwap::from_pointee(set),
            block: Arc::new(BlockTransport::new()),
        }
    }

    pub fn from_block(block: Arc<BlockTransport>) -> Self {
        Self {
            file: None,
            file_replicas: ArcSwap::from_pointee(HashSet::new()),
            block,
        }
    }

    pub fn mixed(
        local_replica: ReplicaId,
        file: Arc<LocalTransport>,
        block: Arc<BlockTransport>,
    ) -> Self {
        let mut set = HashSet::new();
        set.insert(local_replica);
        Self {
            file: Some(file),
            file_replicas: ArcSwap::from_pointee(set),
            block,
        }
    }

    pub fn file_transport(&self) -> Option<&Arc<LocalTransport>> {
        self.file.as_ref()
    }

    pub fn block_transport(&self) -> &Arc<BlockTransport> {
        &self.block
    }

    pub fn owns_replica(&self, replica: ReplicaId) -> bool {
        self.block.owns_replica(replica) || self.file_replicas.load().contains(&replica)
    }

    pub fn register_block_disk(
        &self,
        replica: ReplicaId,
        slab_region: Arc<BlockSlabRegion>,
        disk_id: impl Into<String>,
    ) {
        self.block.register_disk(replica, slab_region, disk_id);
    }

    pub fn fence_block_disk(&self, replica: ReplicaId, reason: &str) -> bool {
        self.block.fence_disk(replica, reason)
    }

    pub fn is_disk_fenced(&self, replica: ReplicaId) -> bool {
        self.block.is_disk_fenced(replica)
    }

    fn route_file(&self) -> Result<&LocalTransport> {
        self.file.as_deref().ok_or(Error::NotFound)
    }
}

impl ShardTransport for LocalSlabBackend {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if self.block.owns_replica(replica) {
            self.block.append_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                stripe_header,
                data,
            )
        } else {
            self.route_file()?.append_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                stripe_header,
                data,
            )
        }
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.iter().all(|i| self.block.owns_replica(i.replica)) {
            return self.block.append_batch(items);
        }
        if items.iter().all(|i| !self.block.owns_replica(i.replica)) {
            return self.route_file()?.append_batch(items);
        }
        let mut block_items = Vec::new();
        let mut block_idx = Vec::new();
        let mut file_items = Vec::new();
        let mut file_idx = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            if self.block.owns_replica(item.replica) {
                block_idx.push(idx);
                block_items.push(*item);
            } else {
                file_idx.push(idx);
                file_items.push(*item);
            }
        }
        let mut out = vec![0u64; items.len()];
        if !block_items.is_empty() {
            for (idx, off) in block_idx
                .into_iter()
                .zip(self.block.append_batch(&block_items)?)
            {
                out[idx] = off;
            }
        }
        if !file_items.is_empty() {
            for (idx, off) in file_idx
                .into_iter()
                .zip(self.route_file()?.append_batch(&file_items)?)
            {
                out[idx] = off;
            }
        }
        Ok(out)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        if self.block.owns_replica(replica) {
            self.block
                .read_range(replica, slab_id, shard_index, offset, len)
        } else {
            self.route_file()?
                .read_range(replica, slab_id, shard_index, offset, len)
        }
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if self.block.owns_replica(replica) {
            self.block
                .repair_range(replica, slab_id, shard_index, offset, data)
        } else {
            self.route_file()?
                .repair_range(replica, slab_id, shard_index, offset, data)
        }
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        if self.block.owns_replica(replica) {
            self.block.delete_shard(replica, slab_id, shard_index)
        } else {
            self.route_file()?
                .delete_shard(replica, slab_id, shard_index)
        }
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        if self.block.owns_replica(replica) {
            self.block.describe_slab(replica, slab_id)
        } else {
            self.route_file()?.describe_slab(replica, slab_id)
        }
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        if self.block.owns_replica(replica) {
            self.block.is_healthy(replica)
        } else {
            self.file.as_ref().is_some_and(|f| f.is_healthy(replica))
        }
    }

    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        let mut out = self.block.list_local_shards()?;
        if let Some(file) = &self.file {
            out.extend(file.list_local_shards()?);
        }
        out.sort_unstable_by_key(|s| (s.replica, s.slab_id, s.shard_index));
        Ok(out)
    }

    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        if self.block.owns_replica(replica) {
            self.block
                .read_local_segment_header(replica, slab_id, shard_index)
        } else {
            self.route_file()?
                .read_local_segment_header(replica, slab_id, shard_index)
        }
    }
}

/// `1-hop` direct peer [`ShardTransport`] routed through `transport::DirectPeerPool::slab_client`,
/// short-circuiting any locally-owned replica (`local.owns_replica`) through `0-hop` local I/O.
pub struct PeerTransport {
    local: Arc<LocalSlabBackend>,
    peers: Arc<ArcSwap<HashMap<ReplicaId, SocketAddr>>>,
    pool: Arc<DirectPeerPool>,
    rpc_timeout: Duration,
    degraded_until_ms: ShardedCache<ReplicaId, u64>,
}

impl PeerTransport {
    pub fn new(
        local_replica: ReplicaId,
        local: Arc<LocalTransport>,
        peers: HashMap<ReplicaId, SocketAddr>,
        pool: Arc<DirectPeerPool>,
        rpc_timeout: Duration,
    ) -> Self {
        Self::from_backend(
            Arc::new(LocalSlabBackend::from_file(local_replica, local)),
            peers,
            pool,
            rpc_timeout,
        )
    }

    pub fn from_backend(
        local: Arc<LocalSlabBackend>,
        peers: HashMap<ReplicaId, SocketAddr>,
        pool: Arc<DirectPeerPool>,
        rpc_timeout: Duration,
    ) -> Self {
        Self {
            local,
            peers: Arc::new(ArcSwap::from_pointee(peers)),
            pool,
            rpc_timeout,
            degraded_until_ms: ShardedCache::new(256),
        }
    }

    pub fn update_peers(&self, peers: HashMap<ReplicaId, SocketAddr>) {
        let prev = self.peers.load();
        if **prev == peers {
            return;
        }
        for (rep, old_addr) in prev.iter() {
            if peers.get(rep) != Some(old_addr) {
                self.degraded_until_ms.remove(rep);
            }
        }
        for (rep, new_addr) in &peers {
            if prev.get(rep) != Some(new_addr) {
                self.degraded_until_ms.remove(rep);
            }
        }
        self.peers.store(Arc::new(peers));
    }

    pub fn mark_replicas_healthy(&self, healthy: &[ReplicaId]) {
        for rep in healthy {
            self.degraded_until_ms.remove(rep);
        }
    }

    pub fn reload_mtls(&self, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        self.pool.reload_mtls(ca_pem, cert_pem, key_pem)
    }

    fn peer_addr(&self, replica: ReplicaId) -> Result<SocketAddr> {
        self.peers.load().get(&replica).copied().ok_or_else(|| {
            Error::OutcomeUnknown(
                format!(
                    "no slab transport endpoint registered for replica {}",
                    replica.to_hex()
                )
                .into(),
            )
        })
    }

    fn note_peer_result<T>(&self, replica: ReplicaId, res: Result<T>) -> Result<T> {
        if let Err(ref err) = res
            && matches!(
                err.kind(),
                ErrorKind::Io | ErrorKind::OutcomeUnknown | ErrorKind::ResourceExhausted
            )
        {
            self.degraded_until_ms.insert(
                replica,
                model::time::now_ms().saturating_add(PEER_DEGRADED_COOLDOWN_MS),
            );
        }
        res
    }
}

impl ShardTransport for PeerTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if self.local.owns_replica(replica) {
            return self.local.append_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                stripe_header,
                data,
            );
        }
        let addr = self.peer_addr(replica)?;
        let res = self
            .pool
            .slab_client(addr, self.rpc_timeout)?
            .append_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                stripe_header,
                data,
            );
        self.note_peer_result(replica, res)
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.iter().all(|i| self.local.owns_replica(i.replica)) {
            return self.local.append_batch(items);
        }
        let first_rep = items[0].replica;
        if items.iter().all(|i| i.replica == first_rep) {
            let addr = self.peer_addr(first_rep)?;
            let wire: Vec<SlabAppendItem<'_>> = items
                .iter()
                .map(|i| SlabAppendItem {
                    replica: i.replica,
                    slab_id: i.slab_id,
                    shard_index: i.shard_index,
                    segment_header: i.segment_header,
                    stripe_header: i.stripe_header,
                    data: i.data,
                })
                .collect();
            let res = self
                .pool
                .slab_client(addr, self.rpc_timeout)?
                .append_batch(&wire);
            return self.note_peer_result(first_rep, res);
        }
        let mut out = Vec::with_capacity(items.len());
        for i in items {
            out.push(self.append_stripe(
                i.replica,
                i.slab_id,
                i.shard_index,
                i.segment_header,
                i.stripe_header,
                i.data,
            )?);
        }
        Ok(out)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        if self.local.owns_replica(replica) {
            return self
                .local
                .read_range(replica, slab_id, shard_index, offset, len);
        }
        let addr = self.peer_addr(replica)?;
        let res = self.pool.slab_client(addr, self.rpc_timeout)?.read_range(
            replica,
            slab_id,
            shard_index,
            offset,
            len,
        );
        self.note_peer_result(replica, res)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if self.local.owns_replica(replica) {
            return self
                .local
                .repair_range(replica, slab_id, shard_index, offset, data);
        }
        let addr = self.peer_addr(replica)?;
        let res = self.pool.slab_client(addr, self.rpc_timeout)?.repair_range(
            replica,
            slab_id,
            shard_index,
            offset,
            data,
        );
        self.note_peer_result(replica, res)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        if self.local.owns_replica(replica) {
            return self.local.delete_shard(replica, slab_id, shard_index);
        }
        let addr = self.peer_addr(replica)?;
        self.pool
            .slab_client(addr, self.rpc_timeout)?
            .delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        if self.local.owns_replica(replica) {
            return self.local.describe_slab(replica, slab_id);
        }
        let addr = self.peer_addr(replica)?;
        let res = self
            .pool
            .slab_client(addr, self.rpc_timeout)?
            .describe_slab(replica, slab_id);
        let raw = self.note_peer_result(replica, res)?;
        if raw.is_empty() {
            Ok(None)
        } else {
            Ok(Some(SlabDescribePayload::decode(&raw)?))
        }
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        if self.local.owns_replica(replica) {
            return self.local.is_healthy(replica);
        }
        match self.degraded_until_ms.get(&replica) {
            Some(until_ms) if model::time::now_ms() < until_ms => false,
            Some(_) => {
                self.degraded_until_ms.remove(&replica);
                true
            }
            None => true,
        }
    }
}
