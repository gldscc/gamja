use super::{
    ActiveRoleState, ClusterControlState, ClusterMeta, ClusterOpLocks, PeerEndpoint, PeerTls,
    RepairEngines, ReplicationCluster, ReplicationEngines, ReplicationOpenParams,
    RoleCoordinatorState,
};
use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationRole},
    lifecycle::promote::probe_higher_peer_term,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::replication::{AuthorityTerm, AutoSealStats};
use model::Result;
use parking_lot::Mutex;
use pool::MicroStoreRouter;
use replication::{
    CatchupLog, Clock, OrphanShardGc, OrphanShardGcConfig, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplMeta, ReplState, ReplicaApplier, SelfHealer, SlabFabric, SystemClock,
};
use std::sync::{Arc, atomic::AtomicU32};
use zeroize::Zeroizing;

struct RepairComponents {
    clock: Arc<dyn Clock>,
    healer: Arc<SelfHealer>,
    orphan_gc: Arc<OrphanShardGc>,
}

fn connect_peers(
    config: &ReplicationConfig,
    tls: Option<(&[u8], &[u8], &[u8])>,
    bearer: Option<&str>,
) -> Result<Vec<PeerEndpoint>> {
    let mut peers = Vec::with_capacity(config.peers.len());
    for peer_cfg in &config.peers {
        let client = Arc::new(peer_cfg.connect(config.rpc_timeout(), tls, bearer)?);
        peers.push(PeerEndpoint {
            config: peer_cfg.clone(),
            client,
        });
    }
    Ok(peers)
}

/// Determine live initial role safely:
/// - Follower boots in Follower mode (rejecting direct client writes).
/// - Primary whose durable `ReplMeta` OR live peers report a strictly higher term
///   is fenced immediately and steps down permanently to Follower before serving.
fn resolve_initial_role(
    config: &ReplicationConfig,
    existing_meta: Option<ReplMeta>,
    peers: &[PeerEndpoint],
    microstore_router: &MicroStoreRouter,
    state: &ReplState,
) -> Result<ReplicationRole> {
    let mut live_role = config.role;
    if live_role == ReplicationRole::Primary {
        let configured_term = AuthorityTerm(config.term);
        if let Some(meta) = existing_meta
            && (meta.current_term > configured_term
                || (meta.current_term == configured_term
                    && meta.voted_for != Some(config.replica_id)))
        {
            model::log::warn(
                "gamja-agent",
                "durable term or vote conflicts with configured primary term; booting as Follower",
                &[
                    model::log::Field::display("durable_term", &meta.current_term),
                    model::log::Field::display("configured_term", &configured_term),
                ],
            );
            live_role = ReplicationRole::Follower;
        } else if let Some(higher_term) = probe_higher_peer_term(config, peers) {
            model::log::warn(
                "gamja-agent",
                "startup ReadFence observed higher peer term; stepping down to Follower",
                &[
                    model::log::Field::display("peer_term", &higher_term),
                    model::log::Field::display("configured_term", &configured_term),
                ],
            );
            state.ensure_meta(config.group_id, config.replica_id, higher_term)?;
            live_role = ReplicationRole::Follower;
        }
    }

    if live_role == ReplicationRole::Follower {
        state.ensure_meta(
            config.group_id,
            config.replica_id,
            AuthorityTerm(config.term),
        )?;
        microstore_router.set_all_follower_mode();
    }
    Ok(live_role)
}

fn init_primary_coordinator(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    microstore_router: &MicroStoreRouter,
    state: &Arc<ReplState>,
    applier: &Arc<ReplicaApplier>,
) -> Result<Arc<QuorumCoordinator>> {
    let quorum_peers: Vec<QuorumPeer> = peers
        .iter()
        .filter(|peer| peer.config.quorum)
        .map(|peer| QuorumPeer {
            replica: peer.config.replica_id,
            node: peer.config.node.clone(),
            client: peer.client.clone(),
        })
        .collect();
    let term = AuthorityTerm(config.term);
    applier.promote_to_term(term, 0)?;
    let mut quorum_cfg = QuorumConfig::new(config.group_id, config.replica_id, term);
    quorum_cfg.rpc_timeout = config.rpc_timeout();
    let coord = QuorumCoordinator::new(
        quorum_cfg,
        quorum_peers,
        state.clone(),
        applier.replicated_log().clone(),
    )?;
    applier.attach_coordinator(&coord);
    microstore_router.attach_quorum_all(&coord)?;
    Ok(coord)
}

fn build_repair_components(
    slab_fabric: &Arc<SlabFabric>,
    config: &ReplicationConfig,
    ec: &EcSettings,
    state: &Arc<ReplState>,
    rebalance_throttle_mbps: Arc<AtomicU32>,
) -> Result<RepairComponents> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let orphan_gc = Arc::new(OrphanShardGc::new(
        state.clone(),
        OrphanShardGcConfig {
            grace_window_ms: ec.orphan_grace_ms(),
            ..OrphanShardGcConfig::default()
        },
    )?);
    let healer = Arc::new(
        SelfHealer::new(
            Arc::clone(slab_fabric),
            Arc::clone(&orphan_gc),
            config.reconcile.clone(),
            Arc::clone(&clock),
        )?
        .with_orphan_delete_grace_ms(ec.orphan_grace_ms())?
        .with_rebalance_throttle(rebalance_throttle_mbps),
    );
    Ok(RepairComponents {
        clock,
        healer,
        orphan_gc,
    })
}

fn install_step_down_hook(cluster: &Arc<ReplicationCluster>) {
    // Permanently demote to Follower whenever an incoming higher-term ReadFence or
    // ReplicateBatch arrives from a newly promoted Primary.
    let weak = Arc::downgrade(cluster);
    cluster
        .engines
        .applier
        .set_step_down_hook(Arc::new(move |higher| {
            if let Some(c) = weak.upgrade() {
                c.demote_to_follower_on_higher_term(higher);
            }
        }));
}

impl ReplicationCluster {
    pub fn open(params: ReplicationOpenParams<'_>) -> Result<Arc<Self>> {
        let ReplicationOpenParams {
            node_id,
            config,
            ec,
            microstore_router,
            tls,
            bearer,
            heartbeat_wake,
            rebalance_throttle_mbps,
            slab_fabric,
            local_shards,
        } = params;
        microstore_router.project_secondary_tails()?;
        microstore_router.install_shard_replication_router();
        let primary_shard = microstore_router.primary_shard();
        let runtime = primary_shard.owner.runtime().clone();
        let store = primary_shard.store.clone();

        let state = Arc::new(ReplState::new(store.clone()));
        let catchup = Arc::new(CatchupLog::open(
            config.catchup_directory.clone(),
            store,
            config.max_catchup_bytes,
        )?);

        let existing_meta = state.load_meta()?;
        let peers = connect_peers(config, tls, bearer)?;
        let live_role =
            resolve_initial_role(config, existing_meta, &peers, &microstore_router, &state)?;

        let applier = Arc::new(ReplicaApplier::new(
            config.group_id,
            config.replica_id,
            runtime.clone(),
            state.clone(),
            catchup.clone(),
        )?);

        let coordinator = if live_role == ReplicationRole::Primary {
            Some(init_primary_coordinator(
                config,
                &peers,
                &microstore_router,
                &state,
                &applier,
            )?)
        } else {
            None
        };

        let repair =
            build_repair_components(&slab_fabric, config, ec, &state, rebalance_throttle_mbps)?;
        let peer_tls = tls.map(|(ca, cert, key)| PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        });

        let cluster = Arc::new(Self {
            meta: ClusterMeta {
                config: config.clone(),
                ec: *ec,
                node_id: node_id.to_owned(),
            },
            engines: ReplicationEngines {
                microstore_router,
                runtime,
                clock: repair.clock,
                slab_fabric,
                local_shards,
                applier,
            },
            repair: RepairEngines {
                healer: repair.healer,
                orphan_gc: repair.orphan_gc,
                auto_seal_stats: Mutex::new(AutoSealStats::default()),
            },
            role: RoleCoordinatorState {
                role_state: ArcSwap::from_pointee(ActiveRoleState {
                    role: live_role,
                    coordinator,
                    peers,
                }),
                role_state_lock: Mutex::new(()),
                retired_coordinators: Mutex::new(Vec::new()),
            },
            control: ClusterControlState {
                tls: ArcSwapOption::new(peer_tls.map(Arc::new)),
                bearer: bearer.map(|b| Zeroizing::new(b.to_owned())),
                heartbeat_wake,
                maintenance: ArcSwapOption::empty(),
            },
            locks: ClusterOpLocks {
                promote_lock: Mutex::new(()),
                reconcile_lock: Mutex::new(()),
                auto_seal_lock: Mutex::new(()),
                orphan_gc_lock: Mutex::new(()),
            },
        });

        install_step_down_hook(&cluster);
        Ok(cluster)
    }
}
