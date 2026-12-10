//! Live `gamja-agent` `SlabFabric` wiring: `SlabRpcService` (`/v1/slab/*` server),
//! `PeerTransport` (`1-hop` keep-alive `DirectPeerPool` client + `0-hop` local fast path),
//! and shared `Arc<SlabFabric>` initialization for `Pool` and `TableEngine`.

pub use super::slab_backend::PeerTransport;
use super::{slab_backend::LocalSlabBackend, slab_rpc::SlabRpcService};
use crate::config::{AgentConfig, derive_replica_id, encode_hex};
use arc_swap::ArcSwapOption;
use contracts::{controller::AgentRecord, replication::ReplicaId};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::{
    MediaClass, TierRole, default_primary_affinity,
    replication::{
        AgentTargetOptions, ReplicaTarget, UNKNOWN_AGENT_CAPACITY_BYTES,
        assign_unique_target_pools, canonical_agent_pool_id, classify_node_state,
        replica_target_from_agent,
    },
};
use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabRpcExtension, SlabRpcHandler};
use volume::{Store, block_container::RingLane};

const DEFAULT_SLAB_RPC_TIMEOUT: Duration = Duration::from_secs(5);

struct SyncedTopology {
    peers: HashMap<ReplicaId, SocketAddr>,
    inventory: TargetInventory,
    // Last accepted allocation, used for no-op detection, not as allocator input.
    targets: Vec<ReplicaTarget>,
    last_unavailable: HashSet<ReplicaId>,
    last_revision: u64,
}

#[derive(Default)]
struct TargetInventory {
    canonical: Vec<ReplicaTarget>,
    quarantined: Vec<ReplicaTarget>,
}

impl SyncedTopology {
    fn new(peers: HashMap<ReplicaId, SocketAddr>, targets: Vec<ReplicaTarget>) -> Self {
        Self {
            peers,
            inventory: TargetInventory {
                canonical: targets.clone(),
                quarantined: Vec::new(),
            },
            targets,
            last_unavailable: HashSet::new(),
            last_revision: 0,
        }
    }
}

/// Combined live `SlabFabric` + RPC extension handles owned by `StoragePlane`.
pub(crate) struct SlabPlane {
    pub(crate) fabric: Arc<SlabFabric>,
    pub(crate) local: Arc<LocalSlabBackend>,
    pub(crate) transport: Arc<PeerTransport>,
    pub(crate) rpc_handler: Arc<SlabRpcService>,
    primary_slab_region: std::sync::Weak<volume::block_container::BlockSlabRegion>,
    local_target: ReplicaTarget,
    extra_local_targets: Mutex<HashMap<ReplicaId, ReplicaTarget>>,
    router_hook: Arc<ArcSwapOption<std::sync::Weak<pool::MicroStoreRouter>>>,
    last_synced: Mutex<SyncedTopology>,
}

impl SlabPlane {
    pub(crate) fn open(
        config: &AgentConfig,
        shard0_store: &Arc<Store>,
        pool_id: [u8; 16],
        peer_pool: Arc<DirectPeerPool>,
        placement_policy: Arc<arc_swap::ArcSwap<placement::PlacementPolicy>>,
    ) -> Result<Self> {
        let local_replica = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.identity.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.identity.node_id));
        let router_hook: Arc<ArcSwapOption<std::sync::Weak<pool::MicroStoreRouter>>> =
            Arc::new(ArcSwapOption::empty());
        let hook_ref = Arc::clone(&router_hook);
        let on_fenced = Arc::new(move |rep: ReplicaId, reason: &str| {
            if let Some(router) = hook_ref.load().as_ref().and_then(|w| w.upgrade()) {
                router.fence_replica(rep, reason);
            }
            model::log::warn(
                "gamja-agent",
                "local slab disk fenced due to I/O or corruption fault",
                &[
                    model::log::Field::str("replica_id", &rep.to_hex()),
                    model::log::Field::str("reason", reason),
                ],
            );
        });
        let block_transport = Arc::new(BlockTransport::with_on_disk_fenced(on_fenced));
        let container = shard0_store.block_container();
        let primary_slab_region = Arc::clone(container.slab_region());
        block_transport.register_disk(
            local_replica,
            Arc::clone(&primary_slab_region),
            container.disk_id(),
        );
        let meta_ring = Some(Arc::clone(container.ring_wal(RingLane::MetaWal)));
        let local = Arc::new(LocalSlabBackend::from_block(block_transport));

        let store_stats = shard0_store.stats()?;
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
            tier_role: config.storage.tier_role.unwrap_or_default(),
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
                        tier_role: TierRole::default(),
                        labels: Default::default(),
                        primary_affinity: default_primary_affinity(),
                        draining: peer.draining,
                        unhealthy: peer.unhealthy,
                    });
                }
            }
        }
        targets.sort_by_key(|t| t.replica);

        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&local),
            peer_addrs.clone(),
            peer_pool,
            rpc_timeout,
        ));
        let mut fabric_cfg = SlabConfig::new(targets.clone());
        fabric_cfg.primary_hint = Some(local_replica);
        fabric_cfg.fault_tolerance = usize::from(targets.len() >= 2);
        fabric_cfg.cache_budget_bytes = shard0_store.limits().cache_bytes;
        fabric_cfg.volume_store = Some(Arc::clone(shard0_store));
        fabric_cfg.meta_ring = meta_ring;
        fabric_cfg.placement_policy = placement_policy;
        let fabric = Arc::new(SlabFabric::new(
            fabric_cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);
        let rpc_handler = Arc::new(SlabRpcService::new(
            Arc::clone(&local) as Arc<dyn ShardTransport>
        ));
        Ok(Self {
            fabric,
            local,
            transport,
            rpc_handler,
            primary_slab_region: Arc::downgrade(&primary_slab_region),
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook,
            last_synced: Mutex::new(SyncedTopology::new(peer_addrs, targets)),
        })
    }

    pub(crate) fn local_backend(&self) -> &Arc<LocalSlabBackend> {
        &self.local
    }

    pub(crate) fn peer_pool(&self) -> Arc<DirectPeerPool> {
        self.transport.peer_pool()
    }

    pub(crate) fn attach_microstore_router(&self, router: &Arc<pool::MicroStoreRouter>) {
        self.router_hook
            .store(Some(Arc::new(Arc::downgrade(router))));
    }

    pub(crate) fn local_replica(&self) -> ReplicaId {
        self.local_target.replica
    }

    /// Deterministically register all mounted `MicroStoreShard` Region 4 slab regions and
    /// `ReplicaTarget`s in sorted `(shard_id, replica_id)` order with a single target refresh.
    pub(crate) fn register_microstore_shards(&self, router: &pool::MicroStoreRouter) {
        let mut shards: Vec<Arc<pool::MicroStoreShard>> = router.shards().iter().cloned().collect();
        shards.sort_by_key(|s| (s.shard_id, s.replica_id));
        let mut added_extra = false;
        for shard in &shards {
            if self.register_local_disk_inner(shard) {
                added_extra = true;
            }
        }
        if added_extra {
            self.refresh_local_targets();
        }
    }

    pub(crate) fn register_local_disk(&self, shard: &pool::MicroStoreShard) {
        if self.register_local_disk_inner(shard) {
            self.refresh_local_targets();
        }
    }

    fn register_local_disk_inner(&self, shard: &pool::MicroStoreShard) -> bool {
        if self
            .primary_slab_region
            .upgrade()
            .is_some_and(|primary| Arc::ptr_eq(&shard.slab_region, &primary))
        {
            return false;
        }
        self.local.register_block_disk(
            shard.replica_id,
            Arc::clone(&shard.slab_region),
            &shard.disk_id,
        );
        if shard.replica_id != self.local_target.replica {
            let cap = shard.block_container().superblock().capacity;
            let mut target = self.local_target.clone();
            target.replica = shard.replica_id;
            target.pool = encode_hex(&shard.store_id());
            target.media_class = shard.media_class;
            target.capacity_bytes = cap.max(1);
            target.unhealthy = shard.is_fenced() || self.local.is_disk_fenced(shard.replica_id);
            self.extra_local_targets
                .lock()
                .insert(shard.replica_id, target);
            return true;
        }
        false
    }

    pub(crate) fn fence_local_disk(&self, replica: ReplicaId, reason: &str) -> bool {
        let changed = self.local.fence_block_disk(replica, reason);
        if changed {
            self.refresh_local_targets();
        }
        changed
    }

    fn refresh_local_targets(&self) {
        let mut last = self.last_synced.lock();
        if self.fabric.is_placement_blocked() {
            // Only a complete, representable controller inventory may recover placement.
            return;
        }
        let targets = match self.allocate_targets(&last.inventory) {
            Ok(targets) => targets,
            Err(err) => {
                self.block_topology(&err);
                return;
            }
        };
        match self.fabric.update_targets(targets.clone(), None) {
            Ok(()) => last.targets = targets,
            Err(err) => self.block_topology(&err),
        }
    }

    fn allocate_targets(&self, inventory: &TargetInventory) -> Result<Vec<ReplicaTarget>> {
        let mut targets = inventory.canonical.clone();
        let mut quarantined = inventory.quarantined.clone();
        self.merge_local_targets(&mut targets, &mut quarantined);
        // Always allocate from unmodified claims: canonical and bootstrap
        // targets have priority over quarantine, including on local mounts.
        targets.extend(quarantined);
        assign_unique_target_pools(&mut targets)?;
        targets.sort_by_key(|t| t.replica);
        Ok(targets)
    }

    fn merge_local_targets(
        &self,
        targets: &mut Vec<ReplicaTarget>,
        quarantined: &mut [ReplicaTarget],
    ) {
        for t in targets.iter_mut().chain(quarantined.iter_mut()) {
            if t.replica == self.local_target.replica && self.local.is_disk_fenced(t.replica) {
                t.unhealthy = true;
            }
        }
        let extra = self.extra_local_targets.lock();
        let registered_count = targets.len();
        for (rep, extra_tgt) in extra.iter() {
            let local_fenced = extra_tgt.unhealthy || self.local.is_disk_fenced(*rep);
            if let Some(target) = targets
                .iter_mut()
                .chain(quarantined.iter_mut())
                .find(|t| t.replica == *rep)
            {
                // Preserve canonical attributes and availability from `AgentRecord`;
                // only OR local disk fencing into `unhealthy`.
                if local_fenced {
                    target.unhealthy = true;
                }
            } else {
                // Bootstrap-only / unregistered local replica not present in `agents`.
                let mut updated = extra_tgt.clone();
                if local_fenced {
                    updated.unhealthy = true;
                }
                targets.push(updated);
            }
        }
        targets[registered_count..].sort_by_key(|t| t.replica);
    }

    fn block_topology(&self, err: &Error) {
        model::log::warn(
            "gamja-agent",
            "blocking slab placement: agent inventory cannot be represented safely",
            &[model::log::Field::str("error", &err.to_string())],
        );
        self.fabric.block_placement();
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
        let mut last = self.last_synced.lock();
        if revision > 0 && revision < last.last_revision {
            return;
        }
        let prev_revision = last.last_revision;
        last.last_revision = last.last_revision.max(revision);
        if let Some(unavail) = unavailable {
            last.last_unavailable = unavail.iter().copied().collect();
        } else if revision > prev_revision {
            for agent in agents {
                if !classify_node_state(agent.node_state).unhealthy {
                    last.last_unavailable.remove(&agent.replica_id);
                }
            }
        }
        let unavailable_set = &last.last_unavailable;
        if unavailable.is_some() || revision > prev_revision {
            let recovered: Vec<ReplicaId> = agents
                .iter()
                .filter(|a| {
                    a.replica_id != self.local_target.replica
                        && !classify_node_state(a.node_state).unhealthy
                        && !unavailable_set.contains(&a.replica_id)
                })
                .map(|a| a.replica_id)
                .collect();
            self.transport.mark_replicas_healthy(&recovered);
        }

        let mut peers = HashMap::new();
        let mut inventory = TargetInventory::default();
        inventory.canonical.reserve(agents.len());
        let mut saw_local = false;
        for agent in agents {
            let is_local = agent.replica_id == self.local_target.replica;
            if is_local {
                saw_local = true;
            }
            let force_unhealthy = unavailable_set.contains(&agent.replica_id);
            if !is_local && let Ok(addr) = agent.rpc_addr.parse::<SocketAddr>() {
                peers.insert(agent.replica_id, addr);
            }
            match replica_target_from_agent(agent, AgentTargetOptions { force_unhealthy }) {
                Ok(target) => inventory.canonical.push(target),
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "quarantining agent record with invalid placement metadata as unhealthy",
                        &[
                            model::log::Field::str("replica_id", &agent.replica_id.to_hex()),
                            model::log::Field::str("node_id", &agent.node_id),
                            model::log::Field::str("error", &err.to_string()),
                        ],
                    );
                    match quarantined_topology_target(agent) {
                        Ok(target) => inventory.quarantined.push(target),
                        Err(err) => {
                            self.block_topology(&err);
                            return;
                        }
                    }
                }
            }
        }
        if !saw_local {
            inventory.canonical.push(self.local_target.clone());
        }
        let targets = match self.allocate_targets(&inventory) {
            Ok(targets) => targets,
            Err(err) => {
                self.block_topology(&err);
                return;
            }
        };

        let expected_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        if !self.fabric.is_placement_blocked()
            && last.peers == peers
            && last.targets == targets
            && self.fabric.unhealthy_replicas_snapshot() == expected_unhealthy
        {
            last.inventory = inventory;
            return;
        }
        self.transport.update_peers(peers.clone());
        match self.fabric.update_targets(targets.clone(), None) {
            Ok(()) => {
                last.inventory = inventory;
                last.peers = peers;
                last.targets = targets;
            }
            Err(err) => self.block_topology(&err),
        }
    }

    pub(crate) fn rpc_extension(&self) -> SlabRpcExtension {
        SlabRpcExtension::new(Arc::clone(&self.rpc_handler) as Arc<dyn SlabRpcHandler>)
    }
}

/// Build an unhealthy topology placeholder for an `AgentRecord` whose placement
/// metadata failed canonical validation. Keeping the node in the topology as
/// `unhealthy = true` excludes it from placement without shrinking the cluster
/// target count or disabling multi-node fault-tolerance (`SF-35`) guards.
fn quarantined_topology_target(agent: &AgentRecord) -> Result<ReplicaTarget> {
    let node = if !agent.node_id.is_empty() {
        agent.node_id.clone()
    } else {
        agent.replica_id.to_hex()
    };
    let mut target = ReplicaTarget {
        replica: agent.replica_id,
        pool: canonical_agent_pool_id(agent),
        node,
        zone: None,
        rack: None,
        backing_devices: Vec::new(),
        capacity_bytes: UNKNOWN_AGENT_CAPACITY_BYTES,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: Default::default(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: true,
    };
    if target.validate().is_err() {
        target.node = agent.replica_id.to_hex();
    }
    target.validate()?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{agent::NodeState, slab::SlabPort};
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;
    use transport::{ExtensionRbacPolicy, MultiplexServices, ServerConfig, start_multiplex_tls};
    use volume::block_container::MIN_CONTAINER_CAPACITY;

    fn test_mtls() -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let now = now_secs();
        let (_, ca) = CaAuthority::generate("slab-unit-ca", now)?;
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Agent,
            node_id: "slab-agent",
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        Ok((
            ca.cert_pem().as_bytes().to_vec(),
            leaf.cert_pem.into_bytes(),
            kp.key_pem.as_bytes().to_vec(),
        ))
    }

    fn embedded_local_backend(
        dir: &TempDir,
        name: &str,
        replica: ReplicaId,
    ) -> Result<Arc<LocalSlabBackend>> {
        let block = Arc::new(BlockTransport::new());
        block.open_or_format_disk(
            replica,
            dir.path().join(format!("{name}.img")),
            MIN_CONTAINER_CAPACITY,
            name,
        )?;
        Ok(Arc::new(LocalSlabBackend::from_block(block)))
    }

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
        let (ca, cert, key) = test_mtls()?;

        let l1 = embedded_local_backend(&dir, "p1", ReplicaId([1; 16]))?;
        let l2 = embedded_local_backend(&dir, "p2", ReplicaId([2; 16]))?;
        let l3 = embedded_local_backend(&dir, "p3", ReplicaId([3; 16]))?;

        let start_srv = |local: Arc<LocalSlabBackend>| -> Result<_> {
            start_multiplex_tls(
                ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                MultiplexServices::builder()
                    .with_extension(
                        &SlabRpcExtension::new(Arc::new(SlabRpcService::new(
                            local as Arc<dyn ShardTransport>,
                        )))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                    )?
                    .build(),
                &cert,
                &key,
                &ca,
            )
        };
        let srv1 = start_srv(Arc::clone(&l1))?;
        let srv2 = start_srv(Arc::clone(&l2))?;
        let srv3 = start_srv(Arc::clone(&l3))?;

        // Construct a caller on a disjoint `local_replica` (99) so ALL 3 shards route over
        // `1-hop` mTLS DirectPeerPool RPC to peers 1, 2, and 3 (`RS(2,1)`).
        let caller_local = embedded_local_backend(&dir, "caller", ReplicaId([99; 16]))?;
        let peers = HashMap::from([
            (ReplicaId([1; 16]), srv1.address()),
            (ReplicaId([2; 16]), srv2.address()),
            (ReplicaId([3; 16]), srv3.address()),
        ]);
        let transport = Arc::new(PeerTransport::from_backend(
            caller_local,
            peers,
            Arc::new(DirectPeerPool::new_mtls(&ca, &cert, &key)?),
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

        // Corrupt the systematic shard directly in its embedded BlockSlabRegion so its 1-hop reply
        // fails BLAKE3 integrity verification; `Reader` MUST fall back to RS(2,1) reconstruction.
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
        let mut b = local_owner.read_range(rep, ptr.slab_id, shard.index, disk_off, 1)?;
        b[0] ^= 0xff;
        local_owner.repair_range(rep, ptr.slab_id, shard.index, disk_off, &b)?;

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

        let local = embedded_local_backend(&dir, "local", local_id)?;
        let mut local_target = test_target(2, 100);
        local_target.capacity_bytes = 64 << 20;
        let peer_addrs = HashMap::from([
            (dead_id, "127.0.0.1:27001".parse::<SocketAddr>().unwrap()),
            (peer3_id, "127.0.0.1:27003".parse::<SocketAddr>().unwrap()),
        ]);
        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&local),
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
            local: Arc::clone(&local),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(local as Arc<dyn ShardTransport>)),
            primary_slab_region: std::sync::Weak::new(),
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
            last_synced: Mutex::new(SyncedTopology::new(peer_addrs, vec![test_target(2, 100)])),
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

        // 2. Stale lower-revision topology sync (`unavailable = None`, rev=9 < 10) MUST be ignored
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

        // 4. Newer-revision topology sync (`unavailable = None`, rev=11 > 10) reporting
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
        let (ca, cert, key) = test_mtls()?;
        let local_id = ReplicaId([1; 16]);
        let peer2_id = ReplicaId([2; 16]);
        let peer3_id = ReplicaId([3; 16]);

        let l1 = embedded_local_backend(&dir, "p1", local_id)?;
        let l2 = embedded_local_backend(&dir, "p2", peer2_id)?;
        let l3 = embedded_local_backend(&dir, "p3", peer3_id)?;

        let start_srv = |local: Arc<LocalSlabBackend>| {
            start_multiplex_tls(
                ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                MultiplexServices::builder()
                    .with_extension(
                        &SlabRpcExtension::new(Arc::new(SlabRpcService::new(
                            local as Arc<dyn ShardTransport>,
                        )))
                        .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                    )
                    .unwrap()
                    .build(),
                &cert,
                &key,
                &ca,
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
        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&l1),
            peer_addrs.clone(),
            Arc::new(DirectPeerPool::new_mtls(&ca, &cert, &key)?),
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
            rpc_handler: Arc::new(SlabRpcService::new(l1 as Arc<dyn ShardTransport>)),
            primary_slab_region: std::sync::Weak::new(),
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
            last_synced: Mutex::new(SyncedTopology::new(peer_addrs, targets)),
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

    #[test]
    fn sync_from_agents_matches_canonical_placement_translator_across_states_and_metadata()
    -> Result<()> {
        use placement::replication::UNKNOWN_AGENT_CAPACITY_BYTES;
        use std::collections::BTreeMap;

        let dir = TempDir::new()?;
        let local_id = ReplicaId([1; 16]);
        let local = embedded_local_backend(&dir, "local", local_id)?;
        let mut local_target = test_target(1, 100);
        local_target.capacity_bytes = 64 << 20;

        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&local),
            HashMap::new(),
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
            local: Arc::clone(&local),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(local as Arc<dyn ShardTransport>)),
            primary_slab_region: std::sync::Weak::new(),
            local_target: local_target.clone(),
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
            last_synced: Mutex::new(SyncedTopology::new(HashMap::new(), vec![local_target])),
        };

        let mk_agent = |id: u8,
                        node_state: NodeState,
                        media_class: Option<&str>,
                        tier_role: Option<&str>| AgentRecord {
            replica_id: ReplicaId([id; 16]),
            pool_id: format!("{id:032x}"),
            node_id: format!("node-{id}"),
            rack: if id == 2 {
                String::new()
            } else {
                format!("rack-{id}")
            },
            rpc_addr: format!("127.0.0.1:{}", 27000 + u16::from(id)),
            metrics_addr: None,
            role: contracts::replication::ReplicaRole::Follower,
            node_state,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: (id != 2).then(|| "az-1".into()),
            media_class: media_class.map(str::to_owned),
            tier_role: tier_role.map(str::to_owned),
            labels: BTreeMap::from([("tier".into(), "gold".into())]),
            primary_affinity: (id != 2).then_some(75),
        };

        let local_rec = mk_agent(1, NodeState::Cordoned, Some("nvme"), Some("hot"));
        let missing_rec = mk_agent(2, NodeState::Cordoned, None, None);
        let degraded_rec = mk_agent(3, NodeState::Degraded, Some("HDD"), Some("Cold"));
        let active_rec = mk_agent(4, NodeState::Active, Some("NVMe"), Some("HoT"));
        let invalid_rec = mk_agent(5, NodeState::Active, Some("tape"), Some("hot"));
        let extra_local_id = ReplicaId([6; 16]);
        let extra_local_rec = mk_agent(6, NodeState::Draining, Some("hdd"), Some("cold"));
        let bootstrap_extra_id = ReplicaId([7; 16]);

        // Seed two extra local targets: one registered in `agents` (must use canonical record,
        // not the local clone) and one bootstrap-only (not in `agents`, must be preserved).
        {
            let mut extra = plane.extra_local_targets.lock();
            extra.insert(extra_local_id, test_target(6, 100));
            extra.insert(bootstrap_extra_id, test_target(7, 100));
        }

        plane.sync_from_agents(
            &[
                local_rec.clone(),
                missing_rec.clone(),
                degraded_rec.clone(),
                active_rec.clone(),
                invalid_rec.clone(),
                extra_local_rec.clone(),
            ],
            Some(&[active_rec.replica_id]),
            1,
        );

        let synced = plane.last_synced.lock();
        assert_eq!(
            synced.targets.len(),
            7,
            "all 6 agent records (including quarantined invalid peer) plus 1 bootstrap extra target"
        );

        let by_id = |id: ReplicaId| {
            synced
                .targets
                .iter()
                .find(|t| t.replica == id)
                .expect("target present")
                .clone()
        };

        // Registered local target matches canonical translator across ALL attributes
        // (zone, rack, labels, affinity, capacity, media, tier, availability).
        let t_local = by_id(local_id);
        assert_eq!(
            t_local,
            replica_target_from_agent(&local_rec, AgentTargetOptions::default())?
        );
        assert_eq!(t_local.zone.as_deref(), Some("az-1"));
        assert_eq!(t_local.primary_affinity, 75);
        assert_eq!(t_local.capacity_bytes, UNKNOWN_AGENT_CAPACITY_BYTES);
        assert!(t_local.draining);
        assert!(!t_local.unhealthy);

        // Registered extra local target matches canonical translator (not overwritten by local clone).
        let t_extra_local = by_id(extra_local_id);
        assert_eq!(
            t_extra_local,
            replica_target_from_agent(&extra_local_rec, AgentTargetOptions::default())?
        );
        assert!(t_extra_local.draining);
        assert!(!t_extra_local.unhealthy);

        // Bootstrap-only extra local target (absent from `agents`) is retained.
        let t_bootstrap_extra = by_id(bootstrap_extra_id);
        assert_eq!(t_bootstrap_extra, test_target(7, 100));

        // Remote peer with missing metadata & missing status matches canonical translator
        // (Ssd/Hybrid/UNKNOWN_AGENT_CAPACITY_BYTES, NOT Nvme/Hot or local 64 MiB fallback).
        let t_missing = by_id(missing_rec.replica_id);
        assert_eq!(
            t_missing,
            replica_target_from_agent(&missing_rec, AgentTargetOptions::default())?
        );
        assert_eq!(t_missing.media_class, MediaClass::Ssd);
        assert_eq!(t_missing.tier_role, TierRole::Hybrid);
        assert_eq!(t_missing.capacity_bytes, UNKNOWN_AGENT_CAPACITY_BYTES);
        assert!(t_missing.draining);
        assert!(!t_missing.unhealthy);

        // Remote peer in Degraded state matches canonical translator (`unhealthy=true`).
        let t_degraded = by_id(degraded_rec.replica_id);
        assert_eq!(
            t_degraded,
            replica_target_from_agent(&degraded_rec, AgentTargetOptions::default())?
        );
        assert!(!t_degraded.draining);
        assert!(t_degraded.unhealthy);

        // Remote peer forced unhealthy via ClusterMapEpoch unavailable list matches canonical options.
        let t_active = by_id(active_rec.replica_id);
        assert_eq!(
            t_active,
            replica_target_from_agent(
                &active_rec,
                AgentTargetOptions {
                    force_unhealthy: true,
                },
            )?
        );
        assert!(!t_active.draining);
        assert!(t_active.unhealthy);

        // Invalid-metadata peer is quarantined as unhealthy rather than dropped from topology.
        let t_invalid = by_id(invalid_rec.replica_id);
        assert!(t_invalid.unhealthy);
        assert!(!t_invalid.draining);
        assert_eq!(t_invalid.node, invalid_rec.node_id);
        drop(synced);

        // Local view of a missing-metadata record and an invalid-metadata record must match
        // remote canonical semantics (cannot be overridden by startup `local_target` clone).
        let local_missing = mk_agent(1, NodeState::Active, None, None);
        plane.sync_from_agents(std::slice::from_ref(&local_missing), None, 2);
        {
            let synced = plane.last_synced.lock();
            let t_local_missing = synced
                .targets
                .iter()
                .find(|t| t.replica == local_id)
                .expect("local target present");
            assert_eq!(
                *t_local_missing,
                replica_target_from_agent(&local_missing, AgentTargetOptions::default())?
            );
        }

        let local_invalid = mk_agent(1, NodeState::Active, Some("tape"), Some("hot"));
        plane.sync_from_agents(&[local_invalid], None, 3);
        {
            let synced = plane.last_synced.lock();
            let t_local_invalid = synced
                .targets
                .iter()
                .find(|t| t.replica == local_id)
                .expect("quarantined local target present");
            assert!(
                t_local_invalid.unhealthy,
                "invalid local metadata must be quarantined unhealthy, not replaced by local clone"
            );
        }
        Ok(())
    }

    #[test]
    fn sync_from_agents_invalid_peer_metadata_preserves_fault_tolerance_and_blocks_single_writes()
    -> Result<()> {
        let dir = TempDir::new()?;
        let local_id = ReplicaId([1; 16]);
        let peer_id = ReplicaId([2; 16]);
        let local = embedded_local_backend(&dir, "local", local_id)?;
        let local_target = test_target(1, 100);

        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&local),
            HashMap::new(),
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
            fabric: Arc::clone(&fabric),
            local: Arc::clone(&local),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(local as Arc<dyn ShardTransport>)),
            primary_slab_region: std::sync::Weak::new(),
            local_target: local_target.clone(),
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
            last_synced: Mutex::new(SyncedTopology::new(HashMap::new(), vec![local_target])),
        };

        let valid_local = AgentRecord {
            replica_id: local_id,
            pool_id: format!("{:032x}", 1u8),
            node_id: "node-1".into(),
            rack: "rack-1".into(),
            rpc_addr: "127.0.0.1:27001".into(),
            metrics_addr: None,
            role: contracts::replication::ReplicaRole::Primary,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: Some("az-1".into()),
            media_class: Some("nvme".into()),
            tier_role: Some("hot".into()),
            labels: Default::default(),
            primary_affinity: Some(100),
        };
        let invalid_peer = AgentRecord {
            replica_id: peer_id,
            pool_id: valid_local.pool_id.clone(),
            node_id: "node-2".into(),
            rack: "rack-2".into(),
            rpc_addr: "127.0.0.1:27002".into(),
            metrics_addr: None,
            role: contracts::replication::ReplicaRole::Follower,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: Some("az-2".into()),
            media_class: Some("tape".into()),
            tier_role: Some("hot".into()),
            labels: Default::default(),
            primary_affinity: Some(100),
        };

        let assert_no_placement = || {
            assert!(matches!(
                fabric.current_profile(),
                Err(Error::ResourceExhausted(_))
            ));
            let write_err = fabric
                .put(b"sf35-must-not-downgrade-to-single")
                .expect_err("invalid peer metadata must not enable Single slab writes");
            assert!(
                matches!(write_err, Error::ResourceExhausted(_)),
                "expected ResourceExhausted fail-closed error, got {write_err:?}"
            );
        };

        // A second valid target owns the quarantined replica's fallback pool.
        let occupying_peer = AgentRecord {
            replica_id: ReplicaId([3; 16]),
            pool_id: invalid_peer.replica_id.to_hex(),
            node_id: "node-3".into(),
            rpc_addr: "127.0.0.1:27003".into(),
            ..valid_local.clone()
        };
        let healthy_inventory = [valid_local.clone(), occupying_peer.clone()];
        let exhausted = [
            invalid_peer.clone(),
            valid_local.clone(),
            occupying_peer.clone(),
        ];

        // Starting from Single, an unrepresentable three-node inventory must
        // block placement instead of retaining writable bootstrap topology.
        assert_eq!(
            fabric.current_profile()?,
            replication::slab::ErasureProfile::Single
        );
        plane.sync_from_agents(&exhausted, None, 1);
        assert!(fabric.is_placement_blocked());
        assert_no_placement();

        // Sharing a pool with invalid metadata must preserve the live target's
        // canonical pool in both record orders. The quarantine uses its fallback
        // pool and keeps the actual two-node topology subject to SF-35.
        let canonical_local =
            replica_target_from_agent(&valid_local, AgentTargetOptions::default())?;
        for agents in [
            [invalid_peer.clone(), valid_local.clone()],
            [valid_local.clone(), invalid_peer.clone()],
        ] {
            plane.sync_from_agents(&agents, None, 2);
            {
                let synced = plane.last_synced.lock();
                assert!(!fabric.is_placement_blocked());
                assert_eq!(
                    synced.targets.len(),
                    2,
                    "two-node topology must be preserved"
                );
                assert_eq!(synced.targets[0], canonical_local);
                let peer_tgt = &synced.targets[1];
                assert_eq!(peer_tgt.replica, peer_id);
                assert_eq!(peer_tgt.pool, peer_id.to_hex());
                assert!(peer_tgt.unhealthy);
            }
            assert!(fabric.unhealthy_replicas_snapshot().contains(&peer_id));
            assert_no_placement();
        }

        // Exhausted fallback must also block an already healthy two-node
        // fabric, regardless of where the invalid record occurs in inventory.
        for agents in [
            exhausted,
            [
                valid_local.clone(),
                occupying_peer.clone(),
                invalid_peer.clone(),
            ],
        ] {
            plane.sync_from_agents(&healthy_inventory, None, 3);
            assert_eq!(
                fabric.current_profile()?,
                replication::slab::ErasureProfile::RS_1_1
            );
            let before = fabric.topology_snapshot()?;
            plane.sync_from_agents(&agents, None, 3);
            assert!(fabric.is_placement_blocked());
            let after = fabric.topology_snapshot()?;
            assert_eq!(before.targets().len(), after.targets().len());
            for (old, blocked) in before.targets().iter().zip(after.targets()) {
                assert_eq!(old.replica, blocked.replica);
                assert_eq!(old.pool, blocked.pool);
                assert!(blocked.unhealthy);
            }
            assert_no_placement();
            plane.refresh_local_targets();
            assert_no_placement();
        }
        plane.sync_from_agents(&healthy_inventory, None, 4);
        assert!(!fabric.is_placement_blocked());
        assert_eq!(
            fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );

        // A newly mounted local target claims the quarantine's current pool.
        // Its own fallback is occupied by another valid controller record;
        // the only representable allocation moves quarantine to its fallback.
        let mut added_local = test_target(4, 100);
        added_local.node = plane.local_target.node.clone();
        added_local.rack = plane.local_target.rack.clone();
        let mut quarantined = invalid_peer;
        quarantined.pool_id = added_local.pool.clone();
        let mut fallback_owner = occupying_peer;
        fallback_owner.pool_id = added_local.replica.to_hex();
        let inventory = [valid_local, quarantined.clone(), fallback_owner.clone()];
        plane.sync_from_agents(&inventory, None, 5);
        assert!(!fabric.is_placement_blocked());
        assert_eq!(
            fabric
                .topology_snapshot()?
                .targets()
                .iter()
                .find(|t| t.replica == quarantined.replica_id)
                .unwrap()
                .pool,
            added_local.pool
        );
        // Simulate local disk registration immediately before its target refresh.
        plane
            .extra_local_targets
            .lock()
            .insert(added_local.replica, added_local.clone());
        plane.refresh_local_targets();
        assert!(!fabric.is_placement_blocked());
        let refreshed = fabric.topology_snapshot()?;
        let targets = refreshed.targets();
        assert_eq!(targets.len(), 4);
        assert_eq!(
            targets.iter().find(|t| t.replica == added_local.replica),
            Some(&added_local)
        );
        let quarantine = targets
            .iter()
            .find(|t| t.replica == quarantined.replica_id)
            .unwrap();
        assert_eq!(quarantine.pool, quarantined.replica_id.to_hex());
        assert!(quarantine.unhealthy);
        assert_eq!(
            targets
                .iter()
                .find(|t| t.replica == fallback_owner.replica_id)
                .unwrap()
                .pool,
            fallback_owner.pool_id
        );
        assert_eq!(
            fabric.current_profile()?,
            replication::slab::ErasureProfile::RS_1_1
        );
        // Full sync and local refresh must allocate the exact same topology.
        plane.sync_from_agents(&inventory, None, 6);
        assert_eq!(fabric.topology_snapshot()?.targets(), targets);
        Ok(())
    }
}
