//! Tier 1 planned step-down, manual `promote_term`, and parallel RPO=0 quorum self-promotion
//! driven by incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`) over `GJRPC01` `P0`.
//!
//! The election protocol itself (probe, ranking, one-vote-per-term, catch-up, term commit) is
//! owned by `replication::run_election`; this module only maps cluster state into it and installs
//! the resulting role.

mod commit;
mod manual;
mod types;

pub(super) use manual::probe_higher_peer_term;
pub use types::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};

use super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::ReplicationRole;
use commit::{OutcomeParams, quorum_peers};
use contracts::{
    agent::NodeState,
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaId},
};
use model::{Error, Result};
use replication::ElectionOutcome;
use std::{collections::BTreeSet, time::Instant};

struct EpochPromotionContext {
    quorum_peers: Vec<PeerEndpoint>,
    unavailable: BTreeSet<ReplicaId>,
    ineligible: BTreeSet<ReplicaId>,
}

enum EpochPrep {
    Noop,
    Outcome(GroupPromotionOutcome),
    Proceed(EpochPromotionContext),
}

impl ReplicationCluster {
    /// Execute RPO=0 quorum self-promotion on this group when `epoch` (`min_term = E+1`) indicates
    /// this agent belongs to an affected replica group whose leader failed, by running
    /// `replication::run_election` at `target_term` and installing the resulting role: Primary
    /// when this replica won the term's vote quorum, fenced Follower otherwise.
    pub fn promote_from_cluster_epoch(
        &self,
        epoch: &ClusterMapEpoch,
    ) -> Result<Option<GroupPromotionOutcome>> {
        epoch.validate()?;
        if epoch.min_term == 0 {
            return Err(Error::InvalidArgument(
                "ClusterMapEpoch min_term must be >= 1 for promotion".into(),
            ));
        }
        let target_term = AuthorityTerm(epoch.min_term);
        let started = Instant::now();

        let _promote_guard = self.locks.promote_lock.lock();

        let ctx = match self.prepare_epoch_promotion(epoch, target_term, started)? {
            EpochPrep::Noop => return Ok(None),
            EpochPrep::Outcome(outcome) => return Ok(Some(outcome)),
            EpochPrep::Proceed(ctx) => ctx,
        };
        let total_replicas = 1 + ctx.quorum_peers.len();

        let primary_applier = &self.primary_lane().applier;
        let election = replication::run_election(
            primary_applier,
            self.quorum_config(target_term),
            quorum_peers(&ctx.quorum_peers),
            &ctx.ineligible,
        );
        let outcome = match election {
            Ok(outcome) => outcome,
            Err(error) => {
                self.fence_local_at_term(primary_applier.current_term()?)?;
                return Err(error);
            }
        };

        let params = match outcome {
            ElectionOutcome::Leader {
                coordinator,
                durable_order,
                votes_granted,
            } => {
                let all_coords = match self.assume_secondary_lanes_leadership(
                    target_term,
                    coordinator,
                    &ctx.quorum_peers,
                ) {
                    Ok(coords) => coords,
                    Err(error) => {
                        self.fence_local_at_term(target_term)?;
                        return Err(error);
                    }
                };
                if let Err(error) = self.install_primary_lanes(all_coords, None) {
                    self.fence_local_at_term(target_term)?;
                    return Err(error);
                }
                OutcomeParams {
                    epoch: epoch.epoch,
                    new_term: target_term,
                    winner_replica: self.meta.config.replica_id,
                    winner_node_id: self.meta.node_id.clone(),
                    durable_order,
                    quorum_confirmed: votes_granted,
                    total_replicas,
                    promoted_locally: true,
                    fenced_replicas: &ctx.unavailable,
                    started,
                }
            }
            ElectionOutcome::Follower {
                winner,
                winner_node,
                durable_order,
                quorum_confirmed,
            } => {
                self.fence_local_at_term(target_term)?;
                OutcomeParams {
                    epoch: epoch.epoch,
                    new_term: target_term,
                    winner_replica: winner,
                    winner_node_id: winner_node,
                    durable_order,
                    quorum_confirmed,
                    total_replicas,
                    promoted_locally: false,
                    fenced_replicas: &ctx.unavailable,
                    started,
                }
            }
        };
        Ok(Some(self.build_promotion_outcome(params)))
    }

    /// Return all group replica IDs not present in `fenced_replicas`.
    pub fn surviving_members(&self, fenced_replicas: &[ReplicaId]) -> Vec<ReplicaId> {
        let fenced: BTreeSet<ReplicaId> = fenced_replicas.iter().copied().collect();
        let mut members = Vec::new();
        if !fenced.contains(&self.meta.config.replica_id) {
            members.push(self.meta.config.replica_id);
        }
        let guard = self.role.role_state.load();
        for peer in &guard.peers {
            let id = peer.config.replica_id;
            if !fenced.contains(&id) && !members.contains(&id) {
                members.push(id);
            }
        }
        members.sort();
        members
    }

    fn prepare_epoch_promotion(
        &self,
        epoch: &ClusterMapEpoch,
        target_term: AuthorityTerm,
        started: Instant,
    ) -> Result<EpochPrep> {
        let (current_role, existing_peers) = {
            let guard = self.role.role_state.load();
            (guard.role, guard.peers.clone())
        };
        let quorum_peers: Vec<PeerEndpoint> = existing_peers
            .into_iter()
            .filter(|p| p.config.quorum)
            .collect();

        let mut unavailable: BTreeSet<ReplicaId> =
            epoch.unavailable_replicas.iter().copied().collect();
        let mut ineligible: BTreeSet<ReplicaId> = BTreeSet::new();
        for agent in &epoch.agents {
            match agent.node_state {
                NodeState::Fenced => {
                    unavailable.insert(agent.replica_id);
                    ineligible.insert(agent.replica_id);
                }
                NodeState::Draining | NodeState::Maintenance | NodeState::Cordoned => {
                    ineligible.insert(agent.replica_id);
                }
                NodeState::Active | NodeState::Degraded => {}
            }
        }

        // If this replica itself is fenced/unavailable in the new epoch, step down and fence
        // stale-term writes immediately!
        if unavailable.contains(&self.meta.config.replica_id) {
            self.fence_local_at_term(target_term)?;
            return Ok(EpochPrep::Noop);
        }

        // Check whether any quorum peer in this group failed/fenced in `epoch`.
        if !quorum_peers
            .iter()
            .any(|p| unavailable.contains(&p.config.replica_id))
        {
            return Ok(EpochPrep::Noop);
        }

        // Idempotent shortcut if this node already committed Primary at `>= target_term`.
        let durable_term = self.primary_lane().applier.current_term()?;
        if current_role == ReplicationRole::Primary && durable_term >= target_term {
            let total_replicas = 1 + quorum_peers.len();
            return Ok(EpochPrep::Outcome(self.build_promotion_outcome(
                OutcomeParams {
                    epoch: epoch.epoch,
                    new_term: durable_term,
                    winner_replica: self.meta.config.replica_id,
                    winner_node_id: self.meta.node_id.clone(),
                    durable_order: self.primary_lane().applier.applied_order(),
                    quorum_confirmed: total_replicas,
                    total_replicas,
                    promoted_locally: true,
                    fenced_replicas: &unavailable,
                    started,
                },
            )));
        }

        // Immediately fence any stale-term Primary role on this node once `min_term = E+1` takes
        // effect, BEFORE probing peers, so zero stale-term writes can commit concurrently.
        if current_role == ReplicationRole::Primary {
            self.demote_to_follower_on_higher_term(target_term);
        }

        Ok(EpochPrep::Proceed(EpochPromotionContext {
            quorum_peers,
            unavailable,
            ineligible,
        }))
    }
}
