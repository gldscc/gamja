use super::{ActiveRoleState, PeerEndpoint, ReplicationCluster};
use crate::config::ReplicationRole;
use contracts::replication::{AuthorityTerm, PeerStatus, ReplicationStatus};
use model::{Error, Result};
use replication::QuorumCoordinator;
use std::sync::Arc;

fn should_demote_primary(state: &ActiveRoleState, higher_term: AuthorityTerm) -> bool {
    state.role == ReplicationRole::Primary
        && state
            .coordinator
            .as_ref()
            .is_some_and(|c| higher_term > c.term())
}

fn non_quorum_peer_status(peer: &PeerEndpoint) -> PeerStatus {
    PeerStatus {
        replica: peer.config.replica_id,
        node: peer.config.node.clone(),
        reachable: !peer.config.unhealthy,
        durable_order: 0,
    }
}

impl ReplicationCluster {
    pub(in crate::lifecycle) fn retire_coordinator(&self, coord: Arc<QuorumCoordinator>) {
        coord.close_queues();
        self.role.retired_coordinators.lock().push(coord);
    }

    pub(in crate::lifecycle) fn demote_to_follower_on_higher_term(
        &self,
        higher_term: AuthorityTerm,
    ) {
        if !should_demote_primary(&self.role.role_state.load(), higher_term) {
            return;
        }
        let detached = {
            let _write = self.role.role_state_lock.lock();
            let current = self.role.role_state.load();
            if !should_demote_primary(&current, higher_term) {
                return;
            }
            let mut next = (**current).clone();
            next.role = ReplicationRole::Follower;
            let taken = next.coordinator.take();
            self.role.role_state.store(Arc::new(next));
            taken
        };
        let rt_old = self.engines.runtime.demote_to_follower();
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

    pub(in crate::lifecycle) fn reconcile_deposed(&self) {
        let deposed_term = {
            let guard = self.role.role_state.load();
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

    pub fn startup_follower_catchup(&self) -> Result<()> {
        if self.role() != ReplicationRole::Follower {
            return Ok(());
        }
        let peers = self.role.role_state.load().peers.clone();
        let initial_order = self.engines.applier.applied_order();
        let mut pruned_conflict: Option<Error> = None;
        for peer in peers.iter().filter(|peer| peer.config.quorum) {
            match self.engines.applier.catch_up_from(peer.client.as_ref()) {
                Ok(report) => {
                    if report.applied_entries > 0 {
                        model::log::info(
                            "gamja-agent",
                            "follower caught up",
                            &[
                                model::log::Field::str("peer", &peer.config.node),
                                model::log::Field::display("entries", &report.applied_entries),
                                model::log::Field::display("order", &report.durable_order),
                                model::log::Field::display("term", &report.term),
                            ],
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
            && self.engines.applier.applied_order() == initial_order
        {
            return Err(conflict);
        }
        Ok(())
    }

    fn build_role_status_fields(
        &self,
        coordinator: Option<&Arc<QuorumCoordinator>>,
        peers_snapshot: &[PeerEndpoint],
    ) -> Result<(AuthorityTerm, u64, bool, Vec<PeerStatus>)> {
        if let Some(coord) = coordinator {
            let mut statuses = coord.peer_statuses();
            for peer in peers_snapshot {
                if !peer.config.quorum {
                    statuses.push(non_quorum_peer_status(peer));
                }
            }
            return Ok((
                coord.current_term(),
                coord.committed_order(),
                coord.is_stepped_down() || self.engines.runtime.require_healthy().is_err(),
                statuses,
            ));
        }
        let term = self.engines.applier.current_term()?;
        let committed_order = self.engines.applier.committed_order();
        let fenced = self.engines.runtime.require_healthy().is_err();
        let peers = peers_snapshot.iter().map(non_quorum_peer_status).collect();
        Ok((term, committed_order, fenced, peers))
    }

    pub fn status(&self) -> Result<ReplicationStatus> {
        self.reconcile_deposed();
        let (local_shards, local_shard_bytes) = self.engines.local_shards.stats()?;
        let stripe_manifests = self.engines.runtime.count_stripe_manifests()?;
        let last_reconcile = self.repair.healer.last_report();
        let applied_order = self.engines.applier.applied_order();
        let (role, coordinator, peers_snapshot) = {
            let guard = self.role.role_state.load();
            (guard.role, guard.coordinator.clone(), guard.peers.clone())
        };
        let (term, committed_order, fenced, peers) =
            self.build_role_status_fields(coordinator.as_ref(), &peers_snapshot)?;
        Ok(ReplicationStatus {
            role: role.to_contract(),
            group: self.meta.config.group_id,
            replica: self.meta.config.replica_id,
            term,
            committed_order,
            applied_order,
            fenced,
            peers,
            local_shards,
            local_shard_bytes,
            stripe_manifests,
            last_reconcile,
            auto_seal: self.repair.auto_sealer.stats(),
            orphan_gc: self.repair.orphan_gc.stats_snapshot(),
        })
    }

    pub fn shutdown_coordinator(&self) {
        let active = {
            let _write = self.role.role_state_lock.lock();
            let current = self.role.role_state.load();
            if current.coordinator.is_some() {
                let mut next = (**current).clone();
                let taken = next.coordinator.take();
                self.role.role_state.store(Arc::new(next));
                taken
            } else {
                None
            }
        };
        if let Some(coord) = active {
            coord.shutdown();
        }
        let retired = {
            let mut guard = self.role.retired_coordinators.lock();
            std::mem::take(&mut *guard)
        };
        for coord in retired {
            coord.shutdown();
        }
    }

    pub(in crate::lifecycle) fn require_active_primary(&self) -> Result<Arc<QuorumCoordinator>> {
        self.reconcile_deposed();
        let coord = {
            let guard = self.role.role_state.load();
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
        self.engines.runtime.require_healthy()?;
        Ok(coord)
    }
}
