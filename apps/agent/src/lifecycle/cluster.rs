use super::promote::probe_higher_peer_term;
use crate::{
    agent::ActiveMaintenanceTracker,
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole, encode_hex},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::MaintenanceKind,
    replication::{
        AuthorityTerm, AutoSealStats, OrphanShardGcStats, PeerStatus, QuorumReplica,
        ReplicationStatus, ShardStore,
    },
};
use model::{Error, MutexExt, Result};
use pool::{
    approval::{Owner, Runtime},
    replication::{
        AutoSealer, AutoSealerConfig, CatchupLog, Clock, LocalShardStore, OrphanShardGc,
        OrphanShardGcConfig, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
        ReplicaApplier, SegmentSealer, SelfHealer, SystemClock,
    },
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{ReplicationClient, ShutdownSignal};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct PeerEndpoint {
    pub(super) config: ReplicationPeer,
    pub(super) client: Arc<ReplicationClient>,
}

#[derive(Clone)]
pub(super) struct PeerTls {
    pub(super) ca: Vec<u8>,
    pub(super) cert: Vec<u8>,
    pub(super) key: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct ActiveRoleState {
    pub(super) role: ReplicationRole,
    pub(super) coordinator: Option<Arc<QuorumCoordinator>>,
    pub(super) peers: Vec<PeerEndpoint>,
}

pub struct ReplicationCluster {
    pub(super) config: ReplicationConfig,
    pub(super) ec: EcSettings,
    pub(super) node_id: String,
    pub(super) rack: Option<String>,
    pub(super) pool_id_hex: String,
    pub(super) runtime: Arc<Runtime>,
    pub(super) state: Arc<ReplState>,
    pub(super) catchup: Arc<CatchupLog>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) local_shards: Arc<LocalShardStore>,
    pub(super) healer: Arc<SelfHealer>,
    pub(super) sealer: Arc<SegmentSealer>,
    pub(super) auto_sealer: Arc<AutoSealer>,
    pub(super) orphan_gc: Arc<OrphanShardGc>,
    pub(super) applier: Arc<ReplicaApplier>,
    pub(super) role_state: ArcSwap<ActiveRoleState>,
    pub(super) role_state_lock: Mutex<()>,
    pub(super) retired_coordinators: Mutex<Vec<Arc<QuorumCoordinator>>>,
    pub(super) tls: ArcSwapOption<PeerTls>,
    pub(super) bearer: Option<Zeroizing<String>>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) maintenance: ArcSwapOption<ActiveMaintenanceTracker>,
    pub(super) promote_lock: Mutex<()>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) auto_seal_lock: Mutex<()>,
    pub(super) orphan_gc_lock: Mutex<()>,
}

pub struct ReplicationOpenParams<'a> {
    pub node_id: &'a str,
    pub rack: &'a str,
    pub config: &'a ReplicationConfig,
    pub ec: &'a EcSettings,
    pub owner: &'a Owner,
    pub tls: Option<(&'a [u8], &'a [u8], &'a [u8])>,
    pub bearer: Option<&'a str>,
    pub heartbeat_wake: ShutdownSignal,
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

        let mut peers = Vec::with_capacity(config.peers.len());
        for peer_cfg in &config.peers {
            let client = Arc::new(peer_cfg.connect(config.rpc_timeout(), tls, bearer)?);
            peers.push(PeerEndpoint {
                config: peer_cfg.clone(),
                client,
            });
        }

        // Determine live initial role safely:
        // - Follower boots in Follower mode (rejecting direct client writes).
        // - Primary whose durable ReplMeta OR live peers report a strictly higher term
        //   is fenced immediately and steps down permanently to Follower before serving.
        let mut live_role = config.role;
        if live_role == ReplicationRole::Primary {
            let configured_term = AuthorityTerm(config.term);
            if let Some(meta) = existing_meta
                && meta.current_term > configured_term
            {
                eprintln!(
                    "gamja-agent: durable term {} exceeds configured primary term {}; booting as Follower",
                    meta.current_term, configured_term
                );
                live_role = ReplicationRole::Follower;
            } else if let Some(higher_term) =
                probe_higher_peer_term(config, &peers, runtime.last_order())
            {
                eprintln!(
                    "gamja-agent: startup ReadFence observed higher peer term {higher_term} (configured {}); stepping down to Follower",
                    configured_term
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

        let applier = Arc::new(ReplicaApplier::new(
            config.group_id,
            config.replica_id,
            runtime.clone(),
            state.clone(),
            catchup.clone(),
        )?);

        let coordinator = if live_role == ReplicationRole::Primary {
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
            Some(coord)
        } else {
            None
        };

        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let healer = Arc::new(
            SelfHealer::new(store.clone(), config.reconcile.clone(), clock.clone())?
                .with_orphan_delete_grace_ms(ec.orphan_grace_ms())?,
        );
        let sealer = Arc::new(SegmentSealer::new(
            store.clone(),
            config.shard_directory.clone(),
        )?);
        let mut auto_seal_cfg =
            AutoSealerConfig::new(config.group_id, config.replica_id, config.erasure);
        auto_seal_cfg.max_bytes_per_sec = ec.auto_seal_max_bytes_per_sec();
        let auto_sealer = Arc::new(AutoSealer::new(
            store,
            sealer.clone(),
            config.shard_directory.clone(),
            auto_seal_cfg,
            clock.clone(),
        )?);
        let orphan_gc = Arc::new(OrphanShardGc::new(
            state.clone(),
            OrphanShardGcConfig {
                grace_window_ms: ec.orphan_grace_ms(),
                ..OrphanShardGcConfig::default()
            },
        )?);

        let peer_tls = tls.map(|(ca, cert, key)| PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        });

        let cluster = Arc::new(Self {
            config: config.clone(),
            ec: *ec,
            node_id: node_id.to_owned(),
            rack: (!rack.is_empty()).then(|| rack.to_owned()),
            pool_id_hex,
            runtime,
            state,
            catchup,
            clock,
            local_shards,
            healer,
            sealer,
            auto_sealer,
            orphan_gc,
            applier,
            role_state: ArcSwap::from_pointee(ActiveRoleState {
                role: live_role,
                coordinator,
                peers,
            }),
            role_state_lock: Mutex::new(()),
            retired_coordinators: Mutex::new(Vec::new()),
            tls: ArcSwapOption::new(peer_tls.map(Arc::new)),
            bearer: bearer.map(|b| Zeroizing::new(b.to_owned())),
            heartbeat_wake,
            maintenance: ArcSwapOption::empty(),
            promote_lock: Mutex::new(()),
            reconcile_lock: Mutex::new(()),
            auto_seal_lock: Mutex::new(()),
            orphan_gc_lock: Mutex::new(()),
        });

        // Permanently demote to Follower whenever an incoming higher-term ReadFence or
        // ReplicateBatch arrives from a newly promoted Primary.
        let weak = Arc::downgrade(&cluster);
        cluster.applier.set_step_down_hook(Arc::new(move |higher| {
            if let Some(c) = weak.upgrade() {
                c.demote_to_follower_on_higher_term(higher);
            }
        }));

        Ok(cluster)
    }

    pub fn update_tls(&self, ca: &[u8], cert: &[u8], key: &[u8]) {
        self.tls.store(Some(Arc::new(PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        })));
    }

    pub fn set_maintenance_tracker(&self, tracker: Arc<ActiveMaintenanceTracker>) {
        self.maintenance.store(Some(tracker));
    }

    pub(super) fn enter_maintenance(
        &self,
        kind: MaintenanceKind,
    ) -> Option<crate::agent::MaintenanceGuard> {
        self.maintenance.load().as_ref().map(|m| m.enter(kind))
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub(super) fn wake_heartbeat(&self) {
        self.heartbeat_wake.wake();
    }

    pub(super) fn retire_coordinator(&self, coord: Arc<QuorumCoordinator>) {
        coord.close_queues();
        if let Ok(mut retired) = self.retired_coordinators.lock() {
            retired.push(coord);
        }
    }

    pub(super) fn demote_to_follower_on_higher_term(&self, higher_term: AuthorityTerm) {
        {
            let current = self.role_state.load();
            let should_demote = current.role == ReplicationRole::Primary
                && current
                    .coordinator
                    .as_ref()
                    .is_some_and(|c| higher_term > c.term());
            if !should_demote {
                return;
            }
        }
        let detached = {
            let _write = self.role_state_lock.lock_or_recover();
            let current = self.role_state.load();
            let should_demote = current.role == ReplicationRole::Primary
                && current
                    .coordinator
                    .as_ref()
                    .is_some_and(|c| higher_term > c.term());
            if !should_demote {
                return;
            }
            let mut next = (**current).clone();
            next.role = ReplicationRole::Follower;
            let taken = next.coordinator.take();
            self.role_state.store(Arc::new(next));
            taken
        };
        let rt_old = self.runtime.demote_to_follower();
        if let Some(coord) = detached {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        if let Some(coord) = rt_old {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        self.wake_heartbeat();
    }

    pub(super) fn reconcile_deposed(&self) {
        let deposed_term = {
            let guard = self.role_state.load();
            guard
                .coordinator
                .as_ref()
                .filter(|c| c.is_deposed_by_higher_term())
                .map(|c| c.current_term())
        };
        if let Some(higher_term) = deposed_term {
            self.demote_to_follower_on_higher_term(higher_term);
        }
    }

    pub fn quorum_service(&self) -> Arc<dyn QuorumReplica> {
        self.applier.clone()
    }

    pub fn shard_service(&self) -> Arc<dyn ShardStore> {
        self.local_shards.clone()
    }

    pub fn role(&self) -> ReplicationRole {
        self.reconcile_deposed();
        self.role_state.load().role
    }

    pub fn sweep_interval(&self) -> Option<Duration> {
        (self.config.reconcile.sweep_interval_ms > 0)
            .then(|| Duration::from_millis(self.config.reconcile.sweep_interval_ms))
    }

    pub fn auto_seal_interval(&self) -> Option<Duration> {
        (self.ec.auto_seal_enabled && self.ec.auto_seal_interval_secs > 0)
            .then(|| Duration::from_secs(self.ec.auto_seal_interval_secs))
    }

    pub fn orphan_scrub_interval(&self) -> Option<Duration> {
        (self.ec.orphan_scrub_interval_secs > 0)
            .then(|| Duration::from_secs(self.ec.orphan_scrub_interval_secs))
    }

    pub fn request_auto_seal_stop(&self) {
        self.auto_sealer.request_stop();
    }

    pub fn auto_seal_stats(&self) -> AutoSealStats {
        self.auto_sealer.stats()
    }

    pub fn orphan_gc_stats(&self) -> OrphanShardGcStats {
        self.orphan_gc.stats_snapshot()
    }

    pub fn local_shards(&self) -> &Arc<LocalShardStore> {
        &self.local_shards
    }

    pub fn startup_follower_catchup(&self) -> Result<()> {
        if self.role() != ReplicationRole::Follower {
            return Ok(());
        }
        let peers = self.role_state.load().peers.clone();
        let initial_order = self.applier.applied_order();
        let mut pruned_conflict: Option<Error> = None;
        for peer in peers.iter().filter(|peer| peer.config.quorum) {
            match self.applier.catch_up_from(peer.client.as_ref()) {
                Ok(report) => {
                    if report.applied_entries > 0 {
                        eprintln!(
                            "gamja-agent: follower caught up from {}: entries={} order={} term={}",
                            peer.config.node,
                            report.applied_entries,
                            report.durable_order,
                            report.term
                        );
                    }
                }
                Err(Error::Conflict(message))
                    if message.contains("lags behind leader earliest retained order") =>
                {
                    if pruned_conflict.is_none() {
                        pruned_conflict = Some(Error::Conflict(message));
                    }
                }
                Err(_) => {}
            }
        }
        if let Some(conflict) = pruned_conflict
            && self.applier.applied_order() == initial_order
        {
            return Err(conflict);
        }
        Ok(())
    }

    pub fn status(&self) -> Result<ReplicationStatus> {
        self.reconcile_deposed();
        let (local_shards, local_shard_bytes) = self.local_shards.stats()?;
        let stripe_manifests = self.runtime.count_stripe_manifests()?;
        let last_reconcile = self.healer.last_report();
        let applied_order = self.applier.applied_order();
        let (role, coordinator, peers_snapshot) = {
            let guard = self.role_state.load();
            (guard.role, guard.coordinator.clone(), guard.peers.clone())
        };
        let (term, committed_order, fenced, peers) = if let Some(coord) = &coordinator {
            let mut statuses = coord.peer_statuses();
            for peer in &peers_snapshot {
                if !peer.config.quorum {
                    statuses.push(PeerStatus {
                        replica: peer.config.replica_id,
                        node: peer.config.node.clone(),
                        reachable: !peer.config.unhealthy,
                        durable_order: 0,
                    });
                }
            }
            (
                coord.current_term(),
                coord.committed_order(),
                coord.is_stepped_down() || self.runtime.require_healthy().is_err(),
                statuses,
            )
        } else {
            let term = self.applier.current_term()?;
            let committed_order = self.applier.committed_order();
            let fenced = self.runtime.require_healthy().is_err();
            let peers = peers_snapshot
                .iter()
                .map(|peer| PeerStatus {
                    replica: peer.config.replica_id,
                    node: peer.config.node.clone(),
                    reachable: !peer.config.unhealthy,
                    durable_order: 0,
                })
                .collect();
            (term, committed_order, fenced, peers)
        };
        Ok(ReplicationStatus {
            role: role.to_contract(),
            group: self.config.group_id,
            replica: self.config.replica_id,
            term,
            committed_order,
            applied_order,
            fenced,
            peers,
            local_shards,
            local_shard_bytes,
            stripe_manifests,
            last_reconcile,
            auto_seal: self.auto_sealer.stats(),
            orphan_gc: self.orphan_gc.stats_snapshot(),
        })
    }

    pub fn shutdown_coordinator(&self) {
        let active = {
            let _write = self.role_state_lock.lock_or_recover();
            let current = self.role_state.load();
            if current.coordinator.is_some() {
                let mut next = (**current).clone();
                let taken = next.coordinator.take();
                self.role_state.store(Arc::new(next));
                taken
            } else {
                None
            }
        };
        if let Some(coord) = active {
            coord.shutdown();
        }
        let retired = {
            let mut guard = self.retired_coordinators.lock_or_recover();
            std::mem::take(&mut *guard)
        };
        for coord in retired {
            coord.shutdown();
        }
    }

    pub(super) fn require_active_primary(&self) -> Result<Arc<QuorumCoordinator>> {
        self.reconcile_deposed();
        let coord = {
            let guard = self.role_state.load();
            if guard.role != ReplicationRole::Primary {
                return Err(Error::Conflict(
                    "operation requires an active primary replication role".into(),
                ));
            }
            guard.coordinator.clone().ok_or_else(|| {
                Error::Conflict("operation requires an active primary replication role".into())
            })?
        };
        if coord.is_stepped_down() {
            return Err(Error::Conflict(
                "primary replica has stepped down due to a higher authority term".into(),
            ));
        }
        self.runtime.require_healthy()?;
        Ok(coord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_arcswap_runtime_swap_and_concurrent_enter() {
        let slot: ArcSwapOption<ActiveMaintenanceTracker> = ArcSwapOption::empty();
        assert!(slot.load().is_none());

        let t1 = ActiveMaintenanceTracker::new();
        let t2 = ActiveMaintenanceTracker::new();
        slot.store(Some(t1.clone()));

        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        let guard = slot
                            .load()
                            .as_ref()
                            .map(|m| m.enter(MaintenanceKind::Scrub));
                        drop(guard);
                    }
                });
            }
            slot.store(Some(t2.clone()));
        });

        let g2 = slot
            .load()
            .as_ref()
            .map(|m| m.enter(MaintenanceKind::Scrub));
        assert!(g2.is_some());
        assert!(t2.is_active(MaintenanceKind::Scrub));
        drop(g2);
        assert!(!t2.is_active(MaintenanceKind::Scrub));

        assert!(slot.swap(None).is_some());
        assert!(slot.load().is_none());
    }
}
