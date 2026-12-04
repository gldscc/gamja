use super::{
    ActiveRoleState, ClusterControlState, ClusterMeta, ClusterOpLocks, PeerEndpoint, PeerTls,
    RepairEngines, ReplicationCluster, ReplicationEngines, ReplicationOpenParams,
    RoleCoordinatorState,
};
use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationRole, encode_hex},
    lifecycle::promote::probe_higher_peer_term,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::replication::AuthorityTerm;
use model::Result;
use parking_lot::Mutex;
use pool::approval::Runtime;
use replication::{
    AutoSealer, AutoSealerConfig, CatchupLog, Clock, LocalShardStore, OrphanShardGc,
    OrphanShardGcConfig, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplMeta, ReplState,
    ReplicaApplier, SegmentSealer, SelfHealer, SystemClock,
};
use std::sync::{Arc, atomic::AtomicU32};
use volume::Store;
use zeroize::Zeroizing;

struct RepairComponents {
    clock: Arc<dyn Clock>,
    healer: Arc<SelfHealer>,
    sealer: Arc<SegmentSealer>,
    auto_sealer: Arc<AutoSealer>,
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
    runtime: &Runtime,
    state: &ReplState,
) -> Result<ReplicationRole> {
    let mut live_role = config.role;
    if live_role == ReplicationRole::Primary {
        let configured_term = AuthorityTerm(config.term);
        if let Some(meta) = existing_meta
            && meta.current_term > configured_term
        {
            model::log::warn(
                "gamja-agent",
                "durable term exceeds configured primary term; booting as Follower",
                &[
                    model::log::Field::display("durable_term", &meta.current_term),
                    model::log::Field::display("configured_term", &configured_term),
                ],
            );
            live_role = ReplicationRole::Follower;
        } else if let Some(higher_term) =
            probe_higher_peer_term(config, peers, runtime.last_order())
        {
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
        runtime.set_follower_mode();
    }
    Ok(live_role)
}

fn init_primary_coordinator(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    runtime: &Arc<Runtime>,
    state: &Arc<ReplState>,
    catchup: &Arc<CatchupLog>,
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
    let mut quorum_cfg = QuorumConfig::new(
        config.group_id,
        config.replica_id,
        AuthorityTerm(config.term),
    );
    quorum_cfg.rpc_timeout = config.rpc_timeout();
    let coord = QuorumCoordinator::new(
        quorum_cfg,
        quorum_peers,
        state.clone(),
        catchup.clone(),
        runtime.last_order(),
        AuthorityTerm(runtime.last_term()),
    )?;
    applier.attach_coordinator(&coord);
    runtime.attach_quorum(coord.clone())?;
    Ok(coord)
}

fn build_repair_components(
    store: Arc<Store>,
    config: &ReplicationConfig,
    ec: &EcSettings,
    state: &Arc<ReplState>,
    rebalance_throttle_mbps: Arc<AtomicU32>,
    placement_policy: Arc<ArcSwap<placement::PlacementPolicy>>,
) -> Result<RepairComponents> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let healer = Arc::new(
        SelfHealer::new(store.clone(), config.reconcile.clone(), clock.clone())?
            .with_orphan_delete_grace_ms(ec.orphan_grace_ms())?
            .with_rebalance_throttle(rebalance_throttle_mbps)
            .with_placement_policy(Arc::clone(&placement_policy)),
    );
    let sealer = Arc::new(
        SegmentSealer::new(store.clone(), config.shard_directory.clone())?
            .with_placement_policy(Arc::clone(&placement_policy)),
    );
    let mut auto_seal_cfg =
        AutoSealerConfig::new(config.group_id, config.replica_id, config.erasure);
    auto_seal_cfg.max_bytes_per_sec = ec.auto_seal_max_bytes_per_sec();
    let auto_sealer = Arc::new(
        AutoSealer::new(
            store,
            sealer.clone(),
            config.shard_directory.clone(),
            auto_seal_cfg,
            clock.clone(),
        )?
        .with_placement_policy(placement_policy),
    );
    let orphan_gc = Arc::new(OrphanShardGc::new(
        state.clone(),
        OrphanShardGcConfig {
            grace_window_ms: ec.orphan_grace_ms(),
            ..OrphanShardGcConfig::default()
        },
    )?);
    Ok(RepairComponents {
        clock,
        healer,
        sealer,
        auto_sealer,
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
            rack,
            config,
            ec,
            owner,
            tls,
            bearer,
            heartbeat_wake,
            rebalance_throttle_mbps,
            placement_policy,
        } = params;
        let runtime = owner.runtime().clone();
        let store = owner.raw_store();
        let pool_id_hex = encode_hex(&owner.id());

        let state = Arc::new(ReplState::new(store.clone()));
        let local_shards = Arc::new(LocalShardStore::open(
            config.replica_id,
            config.shard_directory.clone(),
            store.clone(),
        )?);
        let catchup = Arc::new(CatchupLog::open(
            config.catchup_directory.clone(),
            store.clone(),
            config.max_catchup_bytes,
        )?);

        let existing_meta = state.load_meta()?;
        let peers = connect_peers(config, tls, bearer)?;
        let live_role = resolve_initial_role(config, existing_meta, &peers, &runtime, &state)?;

        let applier = Arc::new(ReplicaApplier::new(
            config.group_id,
            config.replica_id,
            runtime.clone(),
            state.clone(),
            catchup.clone(),
        )?);

        let coordinator = if live_role == ReplicationRole::Primary {
            Some(init_primary_coordinator(
                config, &peers, &runtime, &state, &catchup, &applier,
            )?)
        } else {
            None
        };

        let repair = build_repair_components(
            store,
            config,
            ec,
            &state,
            rebalance_throttle_mbps,
            placement_policy,
        )?;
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
                rack: (!rack.is_empty()).then(|| rack.to_owned()),
                pool_id_hex,
            },
            engines: ReplicationEngines {
                runtime,
                state,
                catchup,
                clock: repair.clock,
                local_shards,
                applier,
            },
            repair: RepairEngines {
                healer: repair.healer,
                sealer: repair.sealer,
                auto_sealer: repair.auto_sealer,
                orphan_gc: repair.orphan_gc,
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
