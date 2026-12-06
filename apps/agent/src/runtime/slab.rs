//! Live `gamja-agent` `SlabFabric` wiring: `LocalSlabRpcHandler` (`/v1/slab/*` server),
//! `DirectPeerSlabTransport` (`1-hop` keep-alive `DirectPeerPool` client + `0-hop` local fast path),
//! and shared `Arc<SlabFabric>` initialization for `Pool` and `TableEngine`.

use crate::config::{AgentConfig, derive_replica_id, encode_hex};
use arc_swap::ArcSwap;
use contracts::replication::ReplicaId;
use contracts::slab::SlabId;
use model::{Error, Result, cache::ShardedCache};
use placement::{TierRole, default_primary_affinity, replication::ReplicaTarget};
use replication::slab::{LocalSlabTransport, SlabFabric, SlabFabricConfig, SlabShardTransport};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabRpcExtension, SlabShardRpcHandler};
use volume::Store;

const DEFAULT_SLAB_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_DEGRADED_COOLDOWN_MS: u64 = 5_000;

/// Server-side `/v1/slab/*` handler backed by [`LocalSlabTransport`].
pub struct LocalSlabRpcHandler {
    local: Arc<LocalSlabTransport>,
}

impl LocalSlabRpcHandler {
    pub fn new(local: Arc<LocalSlabTransport>) -> Self {
        Self { local }
    }
}

impl SlabShardRpcHandler for LocalSlabRpcHandler {
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        self.local
            .append_shard_stripe(replica, slab_id, shard_index, segment_header, data)
    }

    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.local
            .read_shard_range(replica, slab_id, shard_index, offset, len)
    }

    fn delete_slab_shard(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<()> {
        self.local.delete_slab_shard(replica, slab_id, shard_index)
    }
}

/// `1-hop` direct peer [`SlabShardTransport`] routed through `transport::DirectPeerPool::slab_client`,
/// short-circuiting `replica == local_replica` through `0-hop` local NVMe `pread`/`write_all_at`
/// and temporarily marking timed-out/unreachable peers degraded (`SF-30`).
pub struct DirectPeerSlabTransport {
    local_replica: ReplicaId,
    local: Arc<LocalSlabTransport>,
    peers: Arc<ArcSwap<HashMap<ReplicaId, SocketAddr>>>,
    pool: Arc<DirectPeerPool>,
    rpc_timeout: Duration,
    degraded_until_ms: ShardedCache<ReplicaId, u64>,
}

impl DirectPeerSlabTransport {
    pub fn new(
        local_replica: ReplicaId,
        local: Arc<LocalSlabTransport>,
        peers: HashMap<ReplicaId, SocketAddr>,
        pool: Arc<DirectPeerPool>,
        rpc_timeout: Duration,
    ) -> Self {
        Self {
            local_replica,
            local,
            peers: Arc::new(ArcSwap::from_pointee(peers)),
            pool,
            rpc_timeout,
            degraded_until_ms: ShardedCache::new(256),
        }
    }

    pub fn update_peers(&self, peers: HashMap<ReplicaId, SocketAddr>) {
        self.peers.store(Arc::new(peers));
        self.degraded_until_ms.clear();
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
            && matches!(err, Error::OutcomeUnknown(_) | Error::Io(_))
        {
            self.degraded_until_ms.insert(
                replica,
                model::time::now_ms().saturating_add(PEER_DEGRADED_COOLDOWN_MS),
            );
        }
        res
    }
}

impl SlabShardTransport for DirectPeerSlabTransport {
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if replica == self.local_replica {
            return self.local.append_shard_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                data,
            );
        }
        let addr = self.peer_addr(replica)?;
        let res = self
            .pool
            .slab_client(addr, self.rpc_timeout)?
            .append_shard_stripe(replica, slab_id, shard_index, segment_header, data);
        self.note_peer_result(replica, res)
    }

    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        if replica == self.local_replica {
            return self
                .local
                .read_shard_range(replica, slab_id, shard_index, offset, len);
        }
        let addr = self.peer_addr(replica)?;
        let res = self
            .pool
            .slab_client(addr, self.rpc_timeout)?
            .read_shard_range(replica, slab_id, shard_index, offset, len);
        self.note_peer_result(replica, res)
    }

    fn delete_slab_shard(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<()> {
        if replica == self.local_replica {
            return self.local.delete_slab_shard(replica, slab_id, shard_index);
        }
        let addr = self.peer_addr(replica)?;
        self.pool
            .slab_client(addr, self.rpc_timeout)?
            .delete_slab_shard(replica, slab_id, shard_index)
    }

    fn is_replica_healthy(&self, replica: ReplicaId) -> bool {
        if replica == self.local_replica {
            return true;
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

/// Combined live `SlabFabric` + RPC extension handles owned by `StoragePlane`.
pub(crate) struct AgentSlabPlane {
    pub(crate) fabric: Arc<SlabFabric>,
    pub(crate) transport: Arc<DirectPeerSlabTransport>,
    pub(crate) rpc_handler: Arc<LocalSlabRpcHandler>,
}

impl AgentSlabPlane {
    pub(crate) fn open(
        config: &AgentConfig,
        store: &Arc<Store>,
        pool_id: [u8; 16],
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
    ) -> Result<Self> {
        let local_replica = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.identity.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.identity.node_id));
        let slab_root = resolve_slab_root(store, config.datasets.approval_directory.as_deref())?;
        let local = Arc::new(LocalSlabTransport::open(&slab_root)?);
        let peer_pool = Arc::new(match tls {
            Some((ca, cert, key)) => DirectPeerPool::new_mtls(ca, cert, key)?,
            None => match bearer {
                Some(tok) => DirectPeerPool::new_plaintext_with_token(tok),
                None => DirectPeerPool::new_plaintext(),
            },
        });

        let store_stats = store.stats()?;
        let capacity_bytes = store_stats
            .devices
            .iter()
            .map(|d| d.capacity)
            .fold(0u64, u64::saturating_add);
        let pool_hex = encode_hex(&pool_id);
        let local_target = ReplicaTarget {
            replica: local_replica,
            pool: pool_hex,
            node: config.identity.node_id.clone(),
            zone: config.storage.zone.clone(),
            rack: (!config.identity.rack.is_empty()).then(|| config.identity.rack.clone()),
            backing_devices: Vec::new(),
            capacity_bytes,
            unavailable_bytes: 0,
            weight: 1,
            media_class: config.storage.media_class,
            tier_role: config.storage.tier_role.unwrap_or(TierRole::Hot),
            labels: config.storage.labels.clone(),
            primary_affinity: config
                .storage
                .primary_affinity
                .unwrap_or_else(default_primary_affinity),
            draining: false,
            unhealthy: false,
        };

        let mut peer_addrs = HashMap::new();
        let mut rpc_timeout = DEFAULT_SLAB_RPC_TIMEOUT;
        if let Some(repl) = &config.replication {
            rpc_timeout = repl.rpc_timeout();
            for peer in &repl.peers {
                peer_addrs.insert(peer.replica_id, peer.address);
            }
        }

        let transport = Arc::new(DirectPeerSlabTransport::new(
            local_replica,
            Arc::clone(&local),
            peer_addrs,
            peer_pool,
            rpc_timeout,
        ));
        // Raft replicas apply/checkpoint independent local Pools, so the agent's local SlabFabric
        // keeps `Single` local-node durability while `DirectPeerSlabTransport` + `SlabRpcExtension`
        // stay wired for 1-hop peer shard reads/RPCs.
        let mut fabric_cfg = SlabFabricConfig::new(vec![local_target]);
        fabric_cfg.primary_hint = Some(local_replica);
        fabric_cfg.fault_tolerance = 0;
        fabric_cfg.cache_budget_bytes = store.limits().cache_bytes;
        fabric_cfg.volume_store = Some(Arc::clone(store));
        fabric_cfg.meta_root = Some(slab_root);
        let fabric = Arc::new(SlabFabric::new(
            fabric_cfg,
            Arc::clone(&transport) as Arc<dyn SlabShardTransport>,
        )?);
        let rpc_handler = Arc::new(LocalSlabRpcHandler::new(local));
        Ok(Self {
            fabric,
            transport,
            rpc_handler,
        })
    }

    pub(crate) fn rpc_extension(&self) -> SlabRpcExtension {
        SlabRpcExtension::new(Arc::clone(&self.rpc_handler) as Arc<dyn SlabShardRpcHandler>)
    }
}

fn resolve_slab_root(store: &Store, approval_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(control) = store.stats()?.devices.into_iter().find(|d| d.id == 0)
        && control.image
    {
        let mut os = control.path.canonicalize()?.into_os_string();
        os.push(".slab");
        return Ok(PathBuf::from(os));
    }
    if let Some(dir) = approval_dir {
        return Ok(dir.join("slabs"));
    }
    Err(Error::InvalidArgument(
        "raw block device requires an explicit approval_directory for slab storage".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::SlabPort;
    use placement::MediaClass;
    use std::io::{Read, Seek, SeekFrom, Write};
    use tempfile::TempDir;
    use transport::{ExtensionRbacPolicy, MultiplexServices, ServerConfig, start_multiplex};

    fn test_target(id: u8, primary_affinity: u8) -> ReplicaTarget {
        ReplicaTarget {
            replica: ReplicaId([id; 16]),
            pool: format!("{id:032x}"),
            node: format!("node-{id}"),
            zone: None,
            rack: Some(format!("rack-{id}")),
            backing_devices: Vec::new(),
            capacity_bytes: 64 * 1024 * 1024 * 1024,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: Default::default(),
            primary_affinity,
            draining: false,
            unhealthy: false,
        }
    }

    #[test]
    fn direct_peer_pool_1hop_slab_read_blake3_verify_and_rs_fallback() -> Result<()> {
        let dir = TempDir::new()?;
        let tok = "slab-direct-1hop-test-token-32bytes";

        let l1 = Arc::new(LocalSlabTransport::open(dir.path().join("p1"))?);
        let l2 = Arc::new(LocalSlabTransport::open(dir.path().join("p2"))?);
        let l3 = Arc::new(LocalSlabTransport::open(dir.path().join("p3"))?);

        let srv1 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(LocalSlabRpcHandler::new(Arc::clone(&l1))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv2 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(LocalSlabRpcHandler::new(Arc::clone(&l2))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv3 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(LocalSlabRpcHandler::new(Arc::clone(&l3))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;

        // Construct a caller on a disjoint `local_replica` (99) so ALL 3 shards route over
        // `1-hop` DirectPeerPool RPC to peers 1, 2, and 3 (`RS(2,1)`).
        let caller_local = Arc::new(LocalSlabTransport::open(dir.path().join("caller"))?);
        let peers = HashMap::from([
            (ReplicaId([1; 16]), srv1.address()),
            (ReplicaId([2; 16]), srv2.address()),
            (ReplicaId([3; 16]), srv3.address()),
        ]);
        let transport = Arc::new(DirectPeerSlabTransport::new(
            ReplicaId([99; 16]),
            caller_local,
            peers,
            Arc::new(DirectPeerPool::new_plaintext_with_token(tok)),
            Duration::from_secs(5),
        ));

        let targets = vec![test_target(1, 100), test_target(2, 80), test_target(3, 60)];
        let mut cfg = SlabFabricConfig::new(targets);
        cfg.fault_tolerance = 1;
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, transport)?;

        // Write a 96 KiB incompressible-ish payload spanning both systematic shards (0 and 1).
        let payload: Vec<u8> = (0..(96 * 1024))
            .map(|i| ((i * 131 + 17) ^ (i >> 5)) as u8)
            .collect();
        let ptr = fabric.put_chunk(&payload)?;
        assert_eq!(fabric.get_extent(&ptr)?.as_ref(), payload.as_slice());
        assert!(fabric.stats().reads.direct_1hop_reads >= 1);
        let repairs_before = fabric.stats().reads.hedged_ec_repairs;

        // Corrupt the systematic shard file owning `ptr` directly on disk so its 1-hop reply fails
        // BLAKE3 integrity verification; `SlabReader` MUST fall back to RS(2,1) reconstruction.
        let loc = fabric.slab_location(ptr.slab_id).unwrap();
        let rec = fabric
            .directory()
            .lookup_stripe(ptr.slab_id, ptr.byte_offset)?;
        let rel_start = ptr.byte_offset - rec.header.logical_offset;
        let shard_idx = (rel_start / rec.header.shard_bytes) as usize;
        let disk_off = rec.shard_disk_offsets[shard_idx].unwrap()
            + u64::from(rel_start % rec.header.shard_bytes);
        let shard = &loc.shards[shard_idx];
        let rep = ReplicaId(shard.replica_id);
        let local_owner = match shard.replica_id[0] {
            1 => &l1,
            2 => &l2,
            3 => &l3,
            other => panic!("unexpected shard replica {other}"),
        };
        let shard_file = local_owner.shard_path(rep, ptr.slab_id, shard.shard_index);
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&shard_file)?;
        f.seek(SeekFrom::Start(disk_off))?;
        let mut b = [0u8; 1];
        f.read_exact(&mut b)?;
        b[0] ^= 0xff;
        f.seek(SeekFrom::Start(disk_off))?;
        f.write_all(&b)?;
        f.sync_all()?;

        assert_eq!(fabric.get_extent(&ptr)?.as_ref(), payload.as_slice());
        assert!(fabric.stats().reads.hedged_ec_repairs > repairs_before);
        Ok(())
    }
}
