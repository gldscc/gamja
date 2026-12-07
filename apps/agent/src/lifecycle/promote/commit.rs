//! Composition glue between the agent's role state and `replication`'s leadership authority:
//! peer/config mapping, Primary role installation, local term fencing, and outcome assembly.

use super::types::GroupPromotionOutcome;
use crate::{
    config::ReplicationRole,
    lifecycle::cluster::{PeerEndpoint, ReplicationCluster},
};
use contracts::replication::{AuthorityTerm, ReplicaId};
use model::Result;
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

pub(super) fn quorum_peers(endpoints: &[PeerEndpoint]) -> Vec<QuorumPeer> {
    endpoints
        .iter()
        .map(|peer| QuorumPeer {
            replica: peer.config.replica_id,
            node: peer.config.node.clone(),
            client: peer.client.clone(),
        })
        .collect()
}

impl ReplicationCluster {
    pub(super) fn quorum_config(&self, term: AuthorityTerm) -> QuorumConfig {
        let mut config =
            QuorumConfig::new(self.meta.config.group_id, self.meta.config.replica_id, term);
        config.rpc_timeout = self.meta.config.rpc_timeout();
        config
    }

    /// Expose `ReplicationRole::Primary` behind the verified `coordinator` that
    /// `replication::ReplicaApplier::assume_leadership` already attached to the applier.
    /// `quorum_endpoints`, when given, replaces the role state's quorum peers.
    pub(super) fn install_primary(
        &self,
        coordinator: Arc<QuorumCoordinator>,
        quorum_endpoints: Option<Vec<PeerEndpoint>>,
    ) {
        let prev_rt_coord = self
            .engines
            .microstore_router
            .replace_quorum_all(&coordinator);
        let prev_role_coord = {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            if let Some(endpoints) = quorum_endpoints {
                let mut next_peers: Vec<PeerEndpoint> = next
                    .peers
                    .iter()
                    .filter(|p| !p.config.quorum)
                    .cloned()
                    .collect();
                next_peers.extend(endpoints);
                next.peers = next_peers;
            }
            let prev = next.coordinator.replace(coordinator);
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

    /// Demote any local Primary role and durably adopt `term` on the replica.
    pub(super) fn fence_local_at_term(&self, term: AuthorityTerm) -> Result<()> {
        self.demote_to_follower_on_higher_term(term);
        self.engines.microstore_router.set_all_follower_mode();
        self.engines.applier.observe_term(term)?;
        Ok(())
    }
}
