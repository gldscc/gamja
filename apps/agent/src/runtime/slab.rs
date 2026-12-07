//! Live `gamja-agent` `SlabFabric` wiring: `SlabRpcService` (`/v1/slab/*` server),
//! `PeerTransport` (`1-hop` keep-alive `DirectPeerPool` client + `0-hop` local fast path),
//! and shared `Arc<SlabFabric>` initialization for `Pool` and `TableEngine`.

use super::slab_rpc::SlabRpcService;
use crate::config::{AgentConfig, derive_replica_id, encode_hex};
use arc_swap::ArcSwap;
use contracts::{agent::NodeState, controller::AgentRecord, replication::ReplicaId, slab::SlabId};
use model::{Error, ErrorKind, Result, cache::ShardedCache};
use parking_lot::Mutex;
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use replication::slab::{
    LocalTransport, ShardAppendItem, ShardTransport, SlabConfig, SlabDescribePayload, SlabFabric,
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabAppendItem, SlabRpcExtension, SlabRpcHandler};
use volume::Store;

const DEFAULT_SLAB_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_DEGRADED_COOLDOWN_MS: u64 = 5_000;

/// `1-hop` direct peer [`ShardTransport`] routed through `transport::DirectPeerPool::slab_client`,
/// short-circuiting `replica == local_replica` through `0-hop` local NVMe `pread`/`write_all_at`
/// and temporarily marking timed-out/unreachable peers degraded (`SF-30`).
pub struct PeerTransport {
    local_replica: ReplicaId,
    local: Arc<LocalTransport>,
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
        if replica == self.local_replica {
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
        if items.iter().all(|i| i.replica == self.local_replica) {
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
        if replica == self.local_replica {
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
        if replica == self.local_replica {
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
        if replica == self.local_replica {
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
        if replica == self.local_replica {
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

struct SyncedTopology {
    peers: HashMap<ReplicaId, SocketAddr>,
    targets: Vec<ReplicaTarget>,
    last_unavailable: HashSet<ReplicaId>,
    last_revision: u64,
}

/// Combined live `SlabFabric` + RPC extension handles owned by `StoragePlane`.
pub(crate) struct SlabPlane {
    pub(crate) fabric: Arc<SlabFabric>,
    pub(crate) local: Arc<LocalTransport>,
    pub(crate) transport: Arc<PeerTransport>,
    pub(crate) rpc_handler: Arc<SlabRpcService>,
    local_target: ReplicaTarget,
    last_synced: Mutex<SyncedTopology>,
}

impl SlabPlane {
    pub(crate) fn open(
        config: &AgentConfig,
        store: &Arc<Store>,
        pool_id: [u8; 16],
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
        placement_policy: Arc<arc_swap::ArcSwap<placement::PlacementPolicy>>,
    ) -> Result<Self> {
        let local_replica = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.identity.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.identity.node_id));
        let slab_root = resolve_slab_root(store, config.datasets.approval_directory.as_deref())?;
        let local = Arc::new(LocalTransport::open(&slab_root)?);
        let peer_pool = Arc::new(match (tls, bearer) {
            (Some((ca, cert, key)), Some(tok)) => {
                DirectPeerPool::new_mtls_with_token(ca, cert, key, tok)?
            }
            (Some((ca, cert, key)), None) => DirectPeerPool::new_mtls(ca, cert, key)?,
            (None, Some(tok)) => DirectPeerPool::new_plaintext_with_token(tok),
            (None, None) => DirectPeerPool::new_plaintext(),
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
        let mut targets = vec![local_target.clone()];
        let mut rpc_timeout = DEFAULT_SLAB_RPC_TIMEOUT;
        if let Some(repl) = &config.replication {
            rpc_timeout = repl.rpc_timeout();
            for peer in &repl.peers {
                peer_addrs.insert(peer.replica_id, peer.address);
                if peer.replica_id != local_replica {
                    targets.push(ReplicaTarget {
                        replica: peer.replica_id,
                        pool: peer.pool_id_hex(),
                        node: peer.node.clone(),
                        zone: local_target.zone.clone(),
                        rack: peer.rack.clone(),
                        backing_devices: peer.backing_devices.clone(),
                        capacity_bytes: peer.capacity_bytes,
                        unavailable_bytes: peer.unavailable_bytes,
                        weight: peer.weight,
                        media_class: local_target.media_class,
                        tier_role: TierRole::Hot,
                        labels: Default::default(),
                        primary_affinity: default_primary_affinity(),
                        draining: peer.draining,
                        unhealthy: peer.unhealthy,
                    });
                }
            }
        }
        targets.sort_by_key(|t| t.replica);

        let transport = Arc::new(PeerTransport::new(
            local_replica,
            Arc::clone(&local),
            peer_addrs.clone(),
            peer_pool,
            rpc_timeout,
        ));
        let mut fabric_cfg = SlabConfig::new(targets.clone());
        fabric_cfg.primary_hint = Some(local_replica);
        fabric_cfg.fault_tolerance = usize::from(targets.len() >= 2);
        fabric_cfg.cache_budget_bytes = store.limits().cache_bytes;
        fabric_cfg.volume_store = Some(Arc::clone(store));
        fabric_cfg.meta_root = Some(slab_root);
        fabric_cfg.placement_policy = placement_policy;
        let fabric = Arc::new(SlabFabric::new(
            fabric_cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);
        let rpc_handler = Arc::new(SlabRpcService::new(Arc::clone(&local)));
        Ok(Self {
            fabric,
            local,
            transport,
            rpc_handler,
            local_target,
            last_synced: Mutex::new(SyncedTopology {
                peers: peer_addrs,
                targets,
                last_unavailable: HashSet::new(),
                last_revision: 0,
            }),
        })
    }

    pub(crate) fn local_transport(&self) -> &Arc<LocalTransport> {
        &self.local
    }

    pub(crate) fn sync_from_agents(
        &self,
        agents: &[AgentRecord],
        unavailable: Option<&[ReplicaId]>,
        revision: u64,
    ) {
        if agents.is_empty() {
            return;
        }
        let (unavailable_set, prev_revision) = {
            let mut last = self.last_synced.lock();
            if revision > 0 && revision < last.last_revision {
                return;
            }
            let prev_rev = last.last_revision;
            last.last_revision = last.last_revision.max(revision);
            if let Some(unavail) = unavailable {
                last.last_unavailable = unavail.iter().copied().collect();
            } else if revision > prev_rev {
                for agent in agents {
                    if !matches!(agent.node_state, NodeState::Fenced | NodeState::Maintenance) {
                        last.last_unavailable.remove(&agent.replica_id);
                    }
                }
            }
            (last.last_unavailable.clone(), prev_rev)
        };
        if unavailable.is_some() || revision > prev_revision {
            let recovered: Vec<ReplicaId> = agents
                .iter()
                .filter(|a| {
                    a.replica_id != self.local_target.replica
                        && !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance)
                        && !unavailable_set.contains(&a.replica_id)
                })
                .map(|a| a.replica_id)
                .collect();
            self.transport.mark_replicas_healthy(&recovered);
        }

        let mut peers = HashMap::new();
        let mut targets = Vec::with_capacity(agents.len());
        let mut saw_local = false;
        let local_cap = self.local_target.capacity_bytes;
        for agent in agents {
            let is_local = agent.replica_id == self.local_target.replica;
            let draining = agent.node_state == NodeState::Draining;
            let unhealthy = matches!(agent.node_state, NodeState::Fenced | NodeState::Maintenance)
                || unavailable_set.contains(&agent.replica_id);
            if !is_local && let Ok(addr) = agent.rpc_addr.parse::<SocketAddr>() {
                peers.insert(agent.replica_id, addr);
            }
            if is_local {
                saw_local = true;
                let mut local = self.local_target.clone();
                local.draining = draining;
                local.unhealthy = unhealthy;
                targets.push(local);
            } else {
                targets.push(agent_record_to_target(
                    agent, draining, unhealthy, local_cap,
                ));
            }
        }
        if !saw_local {
            targets.push(self.local_target.clone());
        }
        targets.sort_by_key(|t| t.replica);

        let expected_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        {
            let last = self.last_synced.lock();
            if last.peers == peers
                && last.targets == targets
                && self.fabric.unhealthy_replicas_snapshot() == expected_unhealthy
            {
                return;
            }
        }
        self.transport.update_peers(peers.clone());
        if self.fabric.update_targets(targets.clone(), None).is_ok() {
            let mut last = self.last_synced.lock();
            last.peers = peers;
            last.targets = targets;
        }
    }

    pub(crate) fn rpc_extension(&self) -> SlabRpcExtension {
        SlabRpcExtension::new(Arc::clone(&self.rpc_handler) as Arc<dyn SlabRpcHandler>)
    }
}

fn agent_record_to_target(
    agent: &AgentRecord,
    draining: bool,
    unhealthy: bool,
    local_capacity_bytes: u64,
) -> ReplicaTarget {
    let media_class = agent
        .media_class
        .as_deref()
        .map(|s| {
            if s.eq_ignore_ascii_case("hdd") {
                MediaClass::Hdd
            } else if s.eq_ignore_ascii_case("ssd") {
                MediaClass::Ssd
            } else {
                MediaClass::Nvme
            }
        })
        .unwrap_or(MediaClass::Nvme);
    let tier_role = agent
        .tier_role
        .as_deref()
        .map(|s| {
            if s.eq_ignore_ascii_case("cold") {
                TierRole::Cold
            } else if s.eq_ignore_ascii_case("hybrid") {
                TierRole::Hybrid
            } else {
                TierRole::Hot
            }
        })
        .unwrap_or(TierRole::Hot);
    let (raw_capacity, unavailable_bytes) = agent.last_status.as_ref().map_or((0, 0), |st| {
        (st.disk.capacity_bytes, st.disk.committed_bytes)
    });
    let capacity_bytes = if raw_capacity == 0 {
        local_capacity_bytes.max(1)
    } else {
        raw_capacity
    };
    ReplicaTarget {
        replica: agent.replica_id,
        pool: agent.pool_id.clone(),
        node: agent.node_id.clone(),
        zone: agent.zone.clone(),
        rack: (!agent.rack.is_empty()).then(|| agent.rack.clone()),
        backing_devices: Vec::new(),
        capacity_bytes,
        unavailable_bytes,
        weight: 1,
        media_class,
        tier_role,
        labels: agent.labels.clone(),
        primary_affinity: agent
            .primary_affinity
            .unwrap_or_else(default_primary_affinity),
        draining,
        unhealthy,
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

        let l1 = Arc::new(LocalTransport::open(dir.path().join("p1"))?);
        let l2 = Arc::new(LocalTransport::open(dir.path().join("p2"))?);
        let l3 = Arc::new(LocalTransport::open(dir.path().join("p3"))?);

        let srv1 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(Arc::clone(&l1))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv2 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(Arc::clone(&l2))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv3 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(Arc::clone(&l3))))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;

        // Construct a caller on a disjoint `local_replica` (99) so ALL 3 shards route over
        // `1-hop` DirectPeerPool RPC to peers 1, 2, and 3 (`RS(2,1)`).
        let caller_local = Arc::new(LocalTransport::open(dir.path().join("caller"))?);
        let peers = HashMap::from([
            (ReplicaId([1; 16]), srv1.address()),
            (ReplicaId([2; 16]), srv2.address()),
            (ReplicaId([3; 16]), srv3.address()),
        ]);
        let transport = Arc::new(PeerTransport::new(
            ReplicaId([99; 16]),
            caller_local,
            peers,
            Arc::new(DirectPeerPool::new_plaintext_with_token(tok)),
            Duration::from_secs(5),
        ));

        let targets = vec![test_target(1, 100), test_target(2, 80), test_target(3, 60)];
        let mut cfg = SlabConfig::new(targets);
        cfg.fault_tolerance = 1;
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, transport)?;

        // Write a 96 KiB incompressible-ish payload spanning both systematic shards (0 and 1).
        let payload: Vec<u8> = (0..(96 * 1024))
            .map(|i| ((i * 131 + 17) ^ (i >> 5)) as u8)
            .collect();
        let ptr = fabric.put(&payload)?;
        assert_eq!(fabric.get(&ptr)?.as_ref(), payload.as_slice());
        assert!(fabric.stats().reads.direct_1hop_reads >= 1);
        let repairs_before = fabric.stats().reads.hedged_ec_repairs;

        // Corrupt the systematic shard file owning `ptr` directly on disk so its 1-hop reply fails
        // BLAKE3 integrity verification; `Reader` MUST fall back to RS(2,1) reconstruction.
        let loc = fabric.locate(ptr.slab_id).unwrap();
        let rec = fabric
            .directory()
            .lookup_stripe(ptr.slab_id, ptr.byte_offset)?;
        let rel_start = ptr.byte_offset - rec.header.logical_offset;
        let shard_idx = (rel_start / rec.header.shard_bytes) as usize;
        let disk_off = rec.shard_disk_offsets[shard_idx].unwrap()
            + u64::from(rel_start % rec.header.shard_bytes);
        let shard = &loc.shards[shard_idx];
        let rep = ReplicaId(shard.replica);
        let local_owner = match shard.replica[0] {
            1 => &l1,
            2 => &l2,
            3 => &l3,
            other => panic!("unexpected shard replica {other}"),
        };
        let shard_file = local_owner.shard_path(rep, ptr.slab_id, shard.index);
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

        assert_eq!(fabric.get(&ptr)?.as_ref(), payload.as_slice());
        assert!(fabric.stats().reads.hedged_ec_repairs > repairs_before);
        Ok(())
    }

    #[test]
    fn sync_from_agents_none_preserves_unavailable_and_zero_capacity_falls_back() -> Result<()> {
        let dir = TempDir::new()?;
        let local_id = ReplicaId([2; 16]);
        let dead_id = ReplicaId([1; 16]);
        let peer3_id = ReplicaId([3; 16]);

        let local_transport = Arc::new(LocalTransport::open(dir.path().join("slabs"))?);
        let mut local_target = test_target(2, 100);
        local_target.capacity_bytes = 64 << 20;
        let peer_addrs = HashMap::from([
            (dead_id, "127.0.0.1:27001".parse::<SocketAddr>().unwrap()),
            (peer3_id, "127.0.0.1:27003".parse::<SocketAddr>().unwrap()),
        ]);
        let transport = Arc::new(PeerTransport::new(
            local_id,
            Arc::clone(&local_transport),
            peer_addrs.clone(),
            Arc::new(DirectPeerPool::new_plaintext()),
            Duration::from_secs(5),
        ));
        let mut cfg = SlabConfig::new(vec![local_target.clone()]);
        cfg.primary_hint = Some(local_id);
        cfg.fault_tolerance = 0;
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);
        let plane = SlabPlane {
            fabric,
            local: Arc::clone(&local_transport),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(local_transport)),
            local_target,
            last_synced: Mutex::new(SyncedTopology {
                peers: peer_addrs,
                targets: vec![test_target(2, 100)],
                last_unavailable: HashSet::new(),
                last_revision: 0,
            }),
        };

        let mk_agent = |id: u8, role: contracts::replication::ReplicaRole, port: u16| AgentRecord {
            replica_id: ReplicaId([id; 16]),
            pool_id: format!("{id:032x}"),
            node_id: format!("agent-{id}"),
            rack: format!("rack-{id}"),
            rpc_addr: format!("127.0.0.1:{port}"),
            metrics_addr: None,
            role,
            node_state: NodeState::Active,
            last_heartbeat_ms: 0,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: Some(100),
        };

        let agents = vec![
            mk_agent(1, contracts::replication::ReplicaRole::Follower, 27001),
            mk_agent(2, contracts::replication::ReplicaRole::Primary, 27002),
            mk_agent(3, contracts::replication::ReplicaRole::Follower, 27003),
        ];

        // 1. ClusterMapEpoch (rev=10) marks `dead_id` unavailable -> 1->3->2 degrades to RS(1,1).
        plane.sync_from_agents(&agents, Some(&[dead_id]), 10);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );
        {
            let synced = plane.last_synced.lock();
            let dead = synced
                .targets
                .iter()
                .find(|t| t.replica == dead_id)
                .unwrap();
            assert!(dead.unhealthy);
            assert!(dead.capacity_bytes >= 64 << 20);
        }

        // 2. Stale lower-revision DiscoverReply (`unavailable = None`, rev=9 < 10) MUST be ignored
        //    and preserve `dead_id.unhealthy = true`.
        plane.sync_from_agents(&agents, None, 9);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );
        {
            let synced = plane.last_synced.lock();
            let dead = synced
                .targets
                .iter()
                .find(|t| t.replica == dead_id)
                .unwrap();
            assert!(dead.unhealthy);
        }

        // 3. Same-revision or 0-revision `unavailable = None` preserves `last_unavailable`.
        plane.sync_from_agents(&agents, None, 10);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );

        // 4. Newer-revision DiscoverReply (`unavailable = None`, rev=11 > 10) reporting
        //    `NodeState::Active` clears `last_unavailable` and restores RS(2,1).
        plane.sync_from_agents(&agents, None, 11);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_2_1
        );

        // 5. Explicit recovery epoch (`Some(&[])`) after another outage restores RS(2,1).
        plane.sync_from_agents(&agents, Some(&[dead_id]), 12);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );
        plane.sync_from_agents(&agents, Some(&[]), 13);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_2_1
        );
        Ok(())
    }

    #[test]
    fn sync_from_agents_ignores_transient_transport_cooldown_and_recovers_fabric_degradation()
    -> Result<()> {
        let dir = TempDir::new()?;
        let tok = "slab-sync-cooldown-test-token-32";
        let local_id = ReplicaId([1; 16]);
        let peer2_id = ReplicaId([2; 16]);
        let peer3_id = ReplicaId([3; 16]);

        let l1 = Arc::new(LocalTransport::open(dir.path().join("p1"))?);
        let l2 = Arc::new(LocalTransport::open(dir.path().join("p2"))?);
        let l3 = Arc::new(LocalTransport::open(dir.path().join("p3"))?);

        let start_srv = |local: Arc<LocalTransport>| {
            start_multiplex(
                ServerConfig::loopback(0, tok),
                MultiplexServices::builder()
                    .with_extension(
                        &SlabRpcExtension::new(Arc::new(SlabRpcService::new(local)))
                            .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                    )
                    .unwrap()
                    .build(),
            )
            .unwrap()
        };
        let srv2 = start_srv(Arc::clone(&l2));
        let srv3 = start_srv(Arc::clone(&l3));
        let closed_addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?
        };

        let mut local_target = test_target(1, 100);
        local_target.capacity_bytes = 64 << 20;
        let peer_addrs = HashMap::from([(peer2_id, srv2.address()), (peer3_id, srv3.address())]);
        let transport = Arc::new(PeerTransport::new(
            local_id,
            Arc::clone(&l1),
            peer_addrs.clone(),
            Arc::new(DirectPeerPool::new_plaintext_with_token(tok)),
            Duration::from_secs(1),
        ));
        let targets = vec![local_target.clone(), test_target(2, 50), test_target(3, 50)];
        let mut cfg = SlabConfig::new(targets.clone());
        cfg.primary_hint = Some(local_id);
        cfg.fault_tolerance = 1;
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);
        let plane = SlabPlane {
            fabric,
            local: Arc::clone(&l1),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(l1)),
            local_target,
            last_synced: Mutex::new(SyncedTopology {
                peers: peer_addrs,
                targets,
                last_unavailable: HashSet::new(),
                last_revision: 0,
            }),
        };

        let mk_agent =
            |id: u8, role: contracts::replication::ReplicaRole, addr: SocketAddr| AgentRecord {
                replica_id: ReplicaId([id; 16]),
                pool_id: format!("{id:032x}"),
                node_id: format!("node-{id}"),
                rack: format!("rack-{id}"),
                rpc_addr: addr.to_string(),
                metrics_addr: None,
                role,
                node_state: NodeState::Active,
                last_heartbeat_ms: 0,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: Some(if id == 1 { 100 } else { 50 }),
            };
        let agents = vec![
            mk_agent(
                1,
                contracts::replication::ReplicaRole::Primary,
                "127.0.0.1:27001".parse().unwrap(),
            ),
            mk_agent(
                2,
                contracts::replication::ReplicaRole::Follower,
                srv2.address(),
            ),
            mk_agent(
                3,
                contracts::replication::ReplicaRole::Follower,
                srv3.address(),
            ),
        ];
        plane.sync_from_agents(&agents, Some(&[]), 1);
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_2_1
        );

        // Trigger a peer write failure on `peer3_id` by temporarily routing it to a closed port:
        // `PeerTransport` puts `peer3_id` on a 5s cooldown AND `SlabFabric::degrade_write_failure`
        // internally marks `peer3_id` unhealthy (`RS_1_1`).
        plane.transport.update_peers(HashMap::from([
            (peer2_id, srv2.address()),
            (peer3_id, closed_addr),
        ]));
        let ptr = plane.fabric.put(&vec![0xAB; 16 * 1024])?;
        assert!(!plane.transport.is_healthy(peer3_id));
        assert!(
            plane
                .fabric
                .unhealthy_replicas_snapshot()
                .contains(&peer3_id)
        );
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );
        assert_eq!(plane.fabric.get(&ptr)?.as_ref(), &[0xAB; 16 * 1024]);

        // Subsequent `sync_from_agents(&agents, None, 1)` MUST NOT bake the 5s transport cooldown into
        // `target.unhealthy`, and MUST detect `fabric.unhealthy_replicas_snapshot() != expected_unhealthy`
        // even when `last_synced.peers == peers && last_synced.targets == targets`, restoring RS(2,1).
        plane.sync_from_agents(&agents, None, 1);
        assert!(plane.fabric.unhealthy_replicas_snapshot().is_empty());
        assert_eq!(
            plane.fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_2_1
        );
        {
            let synced = plane.last_synced.lock();
            assert!(synced.targets.iter().all(|t| !t.unhealthy));
        }

        // Verify writes succeed again against all 3 nodes.
        let ptr2 = plane.fabric.put(&vec![0xCD; 16 * 1024])?;
        assert_eq!(plane.fabric.get(&ptr2)?.as_ref(), &[0xCD; 16 * 1024]);
        Ok(())
    }
}
