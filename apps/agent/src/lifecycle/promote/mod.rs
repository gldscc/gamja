//! Tier 1 planned step-down, manual `promote_term`, and parallel RPO=0 quorum self-promotion
//! driven by incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`) over `GJRPC01` `P0`.

mod commit;
mod manual;
mod quorum;
mod types;

pub(super) use manual::probe_higher_peer_term;
pub use types::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};

use super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::ReplicationRole;
use commit::OutcomeParams;
use contracts::{
    agent::NodeState,
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaId},
};
use model::{Error, Result};
use quorum::CatchupStage;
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
    /// this agent belongs to an affected replica group whose leader failed:
    /// 1. Probe surviving peers in parallel via `ReadFence(term >= E+1)` (`GJRPC01` `P0`).
    /// 2. Verify quorum consensus and elect the highest `durable_order` eligible candidate (`RPO=0`).
    /// 3. Catch up missing log entries via `FetchLog` (`P0` lane); followers fence locally and exit.
    /// 4. Commit Primary leadership at `target_term` and attach a verified `QuorumCoordinator`.
    pub fn promote_from_cluster_epoch(
        &self,
        epoch: &ClusterMapEpoch,
    ) -> Result<Option<GroupPromotionOutcome>> {
        epoch.validate()?;
        if epoch.min_term == 0 {
            return Err(Error::InvalidArgument(
                "ClusterMapEpoch min_term must be >= 1 for promotion",
            ));
        }
        let target_term = AuthorityTerm(epoch.min_term);
        let started = Instant::now();

        let _promote_guard = self.promote_lock.lock().map_err(|_| {
            Error::OutcomeUnknown("promote_from_cluster_epoch lock poisoned".into())
        })?;

        let ctx = match self.prepare_epoch_promotion(epoch, target_term, started)? {
            EpochPrep::Noop => return Ok(None),
            EpochPrep::Outcome(outcome) => return Ok(Some(outcome)),
            EpochPrep::Proceed(ctx) => ctx,
        };

        let total_replicas = 1 + ctx.quorum_peers.len();
        let local_order = self.applier.applied_order();

        // Stage 1: Peer probe (`ReadFence(target_term)` across quorum peers).
        let confirmed_peers =
            self.probe_quorum_peers(target_term, local_order, &ctx.quorum_peers)?;

        // Stage 2: Quorum consensus & RPO=0 highest-order candidate election.
        let election = self.elect_quorum_winner(
            target_term,
            local_order,
            total_replicas,
            &confirmed_peers,
            &ctx.ineligible,
        )?;

        // Stage 3: Log catch-up via `FetchLog` (`P0`); non-winners fence locally and return.
        if let CatchupStage::FollowerFenced { durable_order } =
            self.catchup_promotion_logs(target_term, &election, &confirmed_peers)?
        {
            return Ok(Some(self.build_promotion_outcome(OutcomeParams {
                epoch: epoch.epoch,
                new_term: target_term,
                winner_replica: election.winner_replica,
                winner_node_id: election.winner_node_id,
                durable_order,
                quorum_confirmed: election.quorum_confirmed,
                total_replicas,
                promoted_locally: false,
                fenced_replicas: &ctx.unavailable,
                started,
            })));
        }

        // Stage 4: Elected winner commits `target_term` and attaches `QuorumCoordinator`.
        let durable_order = self.commit_promoted_primary(
            target_term,
            &ctx.quorum_peers,
            election.max_observed_order,
        )?;

        Ok(Some(self.build_promotion_outcome(OutcomeParams {
            epoch: epoch.epoch,
            new_term: target_term,
            winner_replica: self.config.replica_id,
            winner_node_id: self.node_id.clone(),
            durable_order,
            quorum_confirmed: election.quorum_confirmed,
            total_replicas,
            promoted_locally: true,
            fenced_replicas: &ctx.unavailable,
            started,
        })))
    }

    fn prepare_epoch_promotion(
        &self,
        epoch: &ClusterMapEpoch,
        target_term: AuthorityTerm,
        started: Instant,
    ) -> Result<EpochPrep> {
        let (current_role, existing_peers) = {
            let guard = self.role_state.load();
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
        if unavailable.contains(&self.config.replica_id) {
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
        let durable_term = self.applier.current_term()?;
        if current_role == ReplicationRole::Primary && durable_term >= target_term {
            let total_replicas = 1 + quorum_peers.len();
            return Ok(EpochPrep::Outcome(self.build_promotion_outcome(
                OutcomeParams {
                    epoch: epoch.epoch,
                    new_term: durable_term,
                    winner_replica: self.config.replica_id,
                    winner_node_id: self.node_id.clone(),
                    durable_order: self.applier.applied_order(),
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
