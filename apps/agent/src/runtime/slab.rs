//! Live `gamja-agent` `SlabFabric` wiring: `SlabRpcService` (`/v1/slab/*` server),
//! `PeerTransport` (`1-hop` keep-alive `DirectPeerPool` client + `0-hop` local fast path),
//! and shared `Arc<SlabFabric>` initialization for `Pool` and `TableEngine`.

pub use super::slab_backend::PeerTransport;
use super::{slab_backend::LocalSlabBackend, slab_rpc::SlabRpcService};
use crate::config::{AgentConfig, derive_replica_id, encode_hex};
use arc_swap::ArcSwapOption;
use contracts::{agent::NodeState, controller::AgentRecord, replication::ReplicaId};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use replication::slab::{BlockTransport, LocalTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabRpcExtension, SlabRpcHandler};
use volume::{Store, block_container::RingLane};

const DEFAULT_SLAB_RPC_TIMEOUT: Duration = Duration::from_secs(5);

struct SyncedTopology {
    peers: HashMap<ReplicaId, SocketAddr>,
    targets: Vec<ReplicaTarget>,
    last_unavailable: HashSet<ReplicaId>,
    last_revision: u64,
}

/// Combined live `SlabFabric` + RPC extension handles owned by `StoragePlane`.
pub(crate) struct SlabPlane {
    pub(crate) fabric: Arc<SlabFabric>,
    pub(crate) local: Arc<LocalSlabBackend>,
    pub(crate) transport: Arc<PeerTransport>,
    pub(crate) rpc_handler: Arc<SlabRpcService>,
    local_target: ReplicaTarget,
    extra_local_targets: Mutex<HashMap<ReplicaId, ReplicaTarget>>,
    router_hook: Arc<ArcSwapOption<std::sync::Weak<pool::MicroStoreRouter>>>,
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
        let (local, meta_root, meta_ring) = match (
            config.datasets.approval_directory.as_deref(),
            store.block_container(),
        ) {
            (None, Some(container)) => {
                block_transport.register_disk(
                    local_replica,
                    Arc::clone(container.slab_region()),
                    container.disk_id(),
                );
                let ring = Arc::clone(container.ring_wal(RingLane::MetaWal));
                (
                    Arc::new(LocalSlabBackend::from_block(block_transport)),
                    None,
                    Some(ring),
                )
            }
            (approval_dir, _) => {
                let slab_root = resolve_slab_root(store, approval_dir)?;
                let file = Arc::new(LocalTransport::open(&slab_root)?);
                (
                    Arc::new(LocalSlabBackend::mixed(
                        local_replica,
                        file,
                        block_transport,
                    )),
                    Some(slab_root),
                    None,
                )
            }
        };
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

        let transport = Arc::new(PeerTransport::from_backend(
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
        fabric_cfg.meta_root = meta_root;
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
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook,
            last_synced: Mutex::new(SyncedTopology {
                peers: peer_addrs,
                targets,
                last_unavailable: HashSet::new(),
                last_revision: 0,
            }),
        })
    }

    pub(crate) fn local_backend(&self) -> &Arc<LocalSlabBackend> {
        &self.local
    }

    pub(crate) fn local_transport(&self) -> Option<&Arc<LocalTransport>> {
        self.local.file_transport()
    }

    pub(crate) fn attach_microstore_router(&self, router: &Arc<pool::MicroStoreRouter>) {
        self.router_hook
            .store(Some(Arc::new(Arc::downgrade(router))));
    }

    pub(crate) fn register_local_disk(&self, shard: &pool::MicroStoreShard) {
        if let Some(slab_region) = &shard.slab_region {
            self.local.register_block_disk(
                shard.replica_id,
                Arc::clone(slab_region),
                &shard.disk_id,
            );
        }
        if shard.replica_id != self.local_target.replica {
            let cap = shard
                .store
                .block_container()
                .map_or(self.local_target.capacity_bytes, |c| {
                    c.superblock().capacity
                });
            let mut target = self.local_target.clone();
            target.replica = shard.replica_id;
            target.pool = encode_hex(&shard.store.id());
            target.media_class = shard.media_class;
            target.capacity_bytes = cap.max(1);
            target.unhealthy = shard.is_fenced() || self.local.is_disk_fenced(shard.replica_id);
            self.extra_local_targets
                .lock()
                .insert(shard.replica_id, target);
            self.refresh_local_targets();
        }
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
        let mut targets = last.targets.clone();
        self.merge_local_targets(&mut targets);
        targets.sort_by_key(|t| t.replica);
        if self.fabric.update_targets(targets.clone(), None).is_ok() {
            last.targets = targets;
        }
    }

    fn merge_local_targets(&self, targets: &mut Vec<ReplicaTarget>) {
        for t in targets.iter_mut() {
            if t.replica == self.local_target.replica && self.local.is_disk_fenced(t.replica) {
                t.unhealthy = true;
            }
        }
        let extra = self.extra_local_targets.lock();
        for (rep, extra_tgt) in extra.iter() {
            let mut updated = extra_tgt.clone();
            if self.local.is_disk_fenced(*rep) {
                updated.unhealthy = true;
            }
            if let Some(pos) = targets.iter().position(|t| t.replica == *rep) {
                targets[pos] = updated;
            } else {
                targets.push(updated);
            }
        }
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
        self.merge_local_targets(&mut targets);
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
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(
                        Arc::clone(&l1) as Arc<dyn ShardTransport>
                    )))
                    .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv2 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(
                        Arc::clone(&l2) as Arc<dyn ShardTransport>
                    )))
                    .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                )?
                .build(),
        )?;
        let srv3 = start_multiplex(
            ServerConfig::loopback(0, tok),
            MultiplexServices::builder()
                .with_extension(
                    &SlabRpcExtension::new(Arc::new(SlabRpcService::new(
                        Arc::clone(&l3) as Arc<dyn ShardTransport>
                    )))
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
            local: Arc::new(LocalSlabBackend::from_file(
                local_id,
                Arc::clone(&local_transport),
            )),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(local_transport)),
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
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
            local: Arc::new(LocalSlabBackend::from_file(local_id, Arc::clone(&l1))),
            transport,
            rpc_handler: Arc::new(SlabRpcService::new(l1)),
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook: Arc::new(ArcSwapOption::empty()),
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
