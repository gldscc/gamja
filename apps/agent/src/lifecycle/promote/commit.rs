//! Primary leadership commit, `QuorumCoordinator` attachment, local term fencing, and outcome assembly.

use super::types::GroupPromotionOutcome;
use crate::{
    config::ReplicationRole,
    lifecycle::cluster::{PeerEndpoint, ReplicationCluster},
};
use contracts::replication::{AuthorityTerm, ReplicaId};
use model::{Error, Result};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use std::{collections::BTreeSet, sync::Arc, time::Instant};

pub(super) struct OutcomeParams<'a> {
    pub(super) epoch: u64,
    pub(super) new_term: AuthorityTerm,
    pub(super) winner_replica: ReplicaId,
    pub(super) winner_node_id: String,
    pub(super) durable_order: u64,
    pub(super) quorum_confirmed: usize,
    pub(super) total_replicas: usize,
    pub(super) promoted_locally: bool,
    pub(super) fenced_replicas: &'a BTreeSet<ReplicaId>,
    pub(super) started: Instant,
}

impl ReplicationCluster {
    pub(super) fn commit_promoted_primary(
        &self,
        target_term: AuthorityTerm,
        quorum_peers: &[PeerEndpoint],
        max_observed_order: u64,
    ) -> Result<u64> {
        let durable_order = match self
            .engines
            .applier
            .promote_to_term(target_term, max_observed_order)
        {
            Ok(order) => order,
            Err(err) => {
                let actual_term = self.engines.applier.current_term()?;
                if actual_term != target_term {
                    if actual_term > target_term {
                        let _ = self.fence_local_at_term(actual_term);
                    }
                    return Err(err);
                }
                let order = self.engines.applier.applied_order();
                if order < max_observed_order {
                    return Err(Error::Conflict(format!(
                        "elected winner durable order {order} lags behind required {max_observed_order}"
                    ).into()));
                }
                let last_entry_term = AuthorityTerm(self.engines.runtime.last_term());
                if order > 0 && last_entry_term > AuthorityTerm::ZERO {
                    self.engines
                        .state
                        .record_committed(target_term, order, last_entry_term)?;
                } else {
                    self.engines.state.advance_term(target_term)?;
                }
                order
            }
        };

        // Attach new Primary `QuorumCoordinator` at `target_term` and execute final quorum
        // `ReadFence(target_term)` before exposing `ReplicationRole::Primary`.
        let coord_peers: Vec<QuorumPeer> = quorum_peers
            .iter()
            .map(|peer| QuorumPeer {
                replica: peer.config.replica_id,
                node: peer.config.node.clone(),
                client: peer.client.clone(),
            })
            .collect();
        let mut quorum_cfg = QuorumConfig::new(
            self.meta.config.group_id,
            self.meta.config.replica_id,
            target_term,
        );
        quorum_cfg.rpc_timeout = self.meta.config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            coord_peers,
            self.engines.state.clone(),
            self.engines.catchup.clone(),
            self.engines.runtime.last_order(),
            AuthorityTerm(self.engines.runtime.last_term()),
        )?;

        if let Err(err) = coord.read_fence(durable_order) {
            coord.shutdown();
            return Err(err);
        }

        self.engines.applier.attach_coordinator(&coord);
        let prev_rt_coord = self.engines.runtime.replace_quorum(coord.clone());
        let prev_role_coord = {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            let prev = next.coordinator.replace(coord);
            self.role.role_state.store(Arc::new(next));
            prev
        };
        if let Some(old) = prev_role_coord {
            self.retire_coordinator(old);
        }
        if let Some(old) = prev_rt_coord {
            self.retire_coordinator(old);
        }
        self.wake_heartbeat();

        Ok(durable_order)
    }

    pub(super) fn build_promotion_outcome(
        &self,
        params: OutcomeParams<'_>,
    ) -> GroupPromotionOutcome {
        GroupPromotionOutcome {
            epoch: params.epoch,
            group_id: self.meta.config.group_id,
            new_term: params.new_term,
            winner_replica: params.winner_replica,
            winner_node_id: params.winner_node_id,
            durable_order: params.durable_order,
            quorum_confirmed: params.quorum_confirmed,
            total_replicas: params.total_replicas,
            promoted_locally: params.promoted_locally,
            fenced_replicas: params.fenced_replicas.iter().copied().collect(),
            elapsed_ms: params.started.elapsed().as_millis() as u64,
        }
    }

    pub(super) fn fence_local_at_term(&self, term: AuthorityTerm) -> Result<()> {
        self.demote_to_follower_on_higher_term(term);
        self.engines.runtime.set_follower_mode();
        let _ = self.engines.state.advance_term(term)?;
        Ok(())
    }
}
