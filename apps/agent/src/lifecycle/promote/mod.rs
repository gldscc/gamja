//! Tier 1 planned step-down, manual `promote_term`, and parallel RPO=0 quorum self-promotion
//! driven by incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`) over `GJRPC01` `P0`.

mod manual;

pub(super) use manual::probe_higher_peer_term;

use super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::ReplicationRole;
use contracts::{
    agent::NodeState,
    controller::ClusterMapEpoch,
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        quorum_size,
    },
};
use model::{Error, MutexExt, Result};
use pool::replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    thread,
    time::Instant,
};

/// Outcome of one replica group's parallel RPO=0 quorum self-promotion under a [`ClusterMapEpoch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPromotionOutcome {
    pub epoch: u64,
    pub group_id: ReplicaGroupId,
    pub new_term: AuthorityTerm,
    pub winner_replica: ReplicaId,
    pub winner_node_id: String,
    pub durable_order: u64,
    pub quorum_confirmed: usize,
    pub total_replicas: usize,
    pub promoted_locally: bool,
    pub fenced_replicas: Vec<ReplicaId>,
    pub elapsed_ms: u64,
}

/// Aggregated batch report across all replica groups promoted concurrently for one epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPromotionReport {
    pub epoch: u64,
    pub outcomes: Vec<GroupPromotionOutcome>,
    pub failures: Vec<(ReplicaGroupId, String)>,
}

/// Non-blocking async collector preparing promotion audit reports off the `P0` election path.
#[derive(Default)]
pub struct AsyncPromotionReporter {
    queued: Arc<Mutex<Vec<BatchPromotionReport>>>,
}

impl AsyncPromotionReporter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Submit `report` asynchronously on a background thread so the `P0` election critical path
    /// never blocks on control-plane audit serialization/I/O.
    pub fn submit_async(&self, report: BatchPromotionReport) -> thread::JoinHandle<()> {
        let queued = self.queued.clone();
        thread::spawn(move || {
            if let Ok(mut guard) = queued.lock() {
                guard.push(report);
            }
        })
    }

    pub fn drain_reports(&self) -> Vec<BatchPromotionReport> {
        self.queued
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

/// Execute parallel RPO=0 quorum self-promotion concurrently across all affected `clusters`
/// for an incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`).
pub fn promote_groups_parallel(
    clusters: &[Arc<ReplicationCluster>],
    epoch: &ClusterMapEpoch,
) -> BatchPromotionReport {
    let mut report = BatchPromotionReport {
        epoch: epoch.epoch,
        outcomes: Vec::new(),
        failures: Vec::new(),
    };
    let results: Vec<(ReplicaGroupId, Result<Option<GroupPromotionOutcome>>)> =
        thread::scope(|scope| {
            let handles: Vec<_> = clusters
                .iter()
                .map(|cluster| {
                    let group = cluster.config.group_id;
                    (
                        group,
                        scope.spawn(move || (group, cluster.promote_from_cluster_epoch(epoch))),
                    )
                })
                .collect();
            handles
                .into_iter()
                .map(|(group, h)| match h.join() {
                    Ok(res) => res,
                    Err(_) => (
                        group,
                        Err(Error::OutcomeUnknown(
                            "parallel group promotion worker panicked".into(),
                        )),
                    ),
                })
                .collect()
        });
    for (group_id, res) in results {
        match res {
            Ok(Some(outcome)) => report.outcomes.push(outcome),
            Ok(None) => {}
            Err(err) => report.failures.push((group_id, err.to_string())),
        }
    }
    report
}

enum ProbeOutcome {
    Confirmed {
        peer: PeerEndpoint,
        durable_order: u64,
    },
    StaleTerm(AuthorityTerm),
    Unreachable,
}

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

struct QuorumElection {
    winner_replica: ReplicaId,
    winner_node_id: String,
    winner_peer: Option<PeerEndpoint>,
    max_observed_order: u64,
    quorum_confirmed: usize,
}

enum CatchupStage {
    FollowerFenced { durable_order: u64 },
    WinnerReady,
}

struct OutcomeParams<'a> {
    epoch: u64,
    new_term: AuthorityTerm,
    winner_replica: ReplicaId,
    winner_node_id: String,
    durable_order: u64,
    quorum_confirmed: usize,
    total_replicas: usize,
    promoted_locally: bool,
    fenced_replicas: &'a BTreeSet<ReplicaId>,
    started: Instant,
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

    fn probe_quorum_peers(
        &self,
        target_term: AuthorityTerm,
        local_order: u64,
        quorum_peers: &[PeerEndpoint],
    ) -> Result<Vec<(PeerEndpoint, u64)>> {
        let fence_req = ReadFenceRequest {
            group: self.config.group_id,
            term: target_term,
            leader: self.config.replica_id,
            read_order: local_order,
        };
        let probe_results: Vec<ProbeOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = quorum_peers
                .iter()
                .map(|peer| {
                    let peer_cloned = peer.clone();
                    scope.spawn(move || match peer_cloned.client.read_fence(fence_req) {
                        Ok(ReadFenceReply::Confirmed { durable_order, .. }) => {
                            ProbeOutcome::Confirmed {
                                peer: peer_cloned,
                                durable_order,
                            }
                        }
                        Ok(ReadFenceReply::StaleTerm { current_term }) => {
                            ProbeOutcome::StaleTerm(current_term)
                        }
                        Err(_) => ProbeOutcome::Unreachable,
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(ProbeOutcome::Unreachable))
                .collect()
        });

        let mut max_higher_term: Option<AuthorityTerm> = None;
        let mut confirmed_peers: Vec<(PeerEndpoint, u64)> = Vec::new();
        for res in probe_results {
            match res {
                ProbeOutcome::Confirmed {
                    peer,
                    durable_order,
                } => confirmed_peers.push((peer, durable_order)),
                ProbeOutcome::StaleTerm(term) if term > target_term => {
                    max_higher_term = Some(max_higher_term.map_or(term, |prev| prev.max(term)));
                }
                ProbeOutcome::StaleTerm(_) | ProbeOutcome::Unreachable => {}
            }
        }

        if let Some(higher) = max_higher_term {
            self.fence_local_at_term(higher)?;
            return Err(Error::Conflict(format!(
                "parallel promotion superseded by strictly higher term {higher}"
            )));
        }

        Ok(confirmed_peers)
    }

    fn elect_quorum_winner(
        &self,
        target_term: AuthorityTerm,
        local_order: u64,
        total_replicas: usize,
        confirmed_peers: &[(PeerEndpoint, u64)],
        ineligible: &BTreeSet<ReplicaId>,
    ) -> Result<QuorumElection> {
        let needed_quorum = quorum_size(total_replicas);
        let quorum_confirmed = 1 + confirmed_peers.len();
        if quorum_confirmed < needed_quorum {
            self.fence_local_at_term(target_term)?;
            return Err(Error::Conflict(format!(
                "parallel promotion failed closed without quorum ({quorum_confirmed} < {needed_quorum})"
            )));
        }

        let mut max_observed_order = local_order;
        for &(_, peer_order) in confirmed_peers {
            max_observed_order = max_observed_order.max(peer_order);
        }

        let mut best_candidate: Option<(u64, ReplicaId, String, Option<PeerEndpoint>)> =
            (!ineligible.contains(&self.config.replica_id)).then(|| {
                (
                    local_order,
                    self.config.replica_id,
                    self.node_id.clone(),
                    None,
                )
            });

        for (peer, peer_order) in confirmed_peers {
            if ineligible.contains(&peer.config.replica_id) {
                continue;
            }
            let cand = (
                *peer_order,
                peer.config.replica_id,
                peer.config.node.clone(),
                Some(peer.clone()),
            );
            let replace = match &best_candidate {
                None => true,
                Some(cur) => (cand.0, cand.1) > (cur.0, cur.1),
            };
            if replace {
                best_candidate = Some(cand);
            }
        }

        let Some((_, winner_replica, winner_node_id, winner_peer)) = best_candidate else {
            self.fence_local_at_term(target_term)?;
            return Err(Error::Conflict(
                "no eligible surviving candidate available for RPO=0 promotion".into(),
            ));
        };

        Ok(QuorumElection {
            winner_replica,
            winner_node_id,
            winner_peer,
            max_observed_order,
            quorum_confirmed,
        })
    }

    fn catchup_promotion_logs(
        &self,
        target_term: AuthorityTerm,
        election: &QuorumElection,
        confirmed_peers: &[(PeerEndpoint, u64)],
    ) -> Result<CatchupStage> {
        // Non-elected surviving followers catch up from the elected winner via `FetchLog` (`P0`)
        // and persist `target_term` so stale old Primary writes are permanently fenced.
        if election.winner_replica != self.config.replica_id {
            if let Some(ref peer) = election.winner_peer {
                let _ = self.applier.catch_up_from(peer.client.as_ref());
            }
            self.fence_local_at_term(target_term)?;
            return Ok(CatchupStage::FollowerFenced {
                durable_order: self
                    .applier
                    .applied_order()
                    .max(election.max_observed_order),
            });
        }

        // Elected winner: pull any missing entries via `FetchLog` (`GJRPC01` `P0`) before
        // committing Primary leadership at `target_term` (`RPO=0`).
        if self.applier.applied_order() < election.max_observed_order {
            for (peer, _) in confirmed_peers {
                let _ = self.applier.catch_up_from(peer.client.as_ref());
                if self.applier.applied_order() >= election.max_observed_order {
                    break;
                }
            }
        }

        Ok(CatchupStage::WinnerReady)
    }

    fn commit_promoted_primary(
        &self,
        target_term: AuthorityTerm,
        quorum_peers: &[PeerEndpoint],
        max_observed_order: u64,
    ) -> Result<u64> {
        let durable_order = match self
            .applier
            .promote_to_term(target_term, max_observed_order)
        {
            Ok(order) => order,
            Err(err) => {
                let actual_term = self.applier.current_term()?;
                if actual_term != target_term {
                    if actual_term > target_term {
                        let _ = self.fence_local_at_term(actual_term);
                    }
                    return Err(err);
                }
                let order = self.applier.applied_order();
                if order < max_observed_order {
                    return Err(Error::Conflict(format!(
                        "elected winner durable order {order} lags behind required {max_observed_order}"
                    )));
                }
                let last_entry_term = AuthorityTerm(self.runtime.last_term());
                if order > 0 && last_entry_term > AuthorityTerm::ZERO {
                    self.state
                        .record_committed(target_term, order, last_entry_term)?;
                } else {
                    self.state.advance_term(target_term)?;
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
        let mut quorum_cfg =
            QuorumConfig::new(self.config.group_id, self.config.replica_id, target_term);
        quorum_cfg.rpc_timeout = self.config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            coord_peers,
            self.state.clone(),
            self.catchup.clone(),
            self.runtime.last_order(),
            AuthorityTerm(self.runtime.last_term()),
        )?;

        if let Err(err) = coord.read_fence(durable_order) {
            coord.shutdown();
            return Err(err);
        }

        self.applier.attach_coordinator(&coord);
        let prev_rt_coord = self.runtime.replace_quorum(coord.clone());
        let prev_role_coord = {
            let _write = self.role_state_lock.lock_or_recover();
            let mut next = (**self.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            let prev = next.coordinator.replace(coord);
            self.role_state.store(Arc::new(next));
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

    fn build_promotion_outcome(&self, params: OutcomeParams<'_>) -> GroupPromotionOutcome {
        GroupPromotionOutcome {
            epoch: params.epoch,
            group_id: self.config.group_id,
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

    fn fence_local_at_term(&self, term: AuthorityTerm) -> Result<()> {
        self.demote_to_follower_on_higher_term(term);
        self.runtime.set_follower_mode();
        let _ = self.state.advance_term(term)?;
        Ok(())
    }

    /// Return all group replica IDs not present in `fenced_replicas`.
    pub fn surviving_members(&self, fenced_replicas: &[ReplicaId]) -> Vec<ReplicaId> {
        let fenced: BTreeSet<ReplicaId> = fenced_replicas.iter().copied().collect();
        let mut members = Vec::new();
        if !fenced.contains(&self.config.replica_id) {
            members.push(self.config.replica_id);
        }
        let guard = self.role_state.load();
        for peer in &guard.peers {
            let id = peer.config.replica_id;
            if !fenced.contains(&id) && !members.contains(&id) {
                members.push(id);
            }
        }
        members.sort();
        members
    }
}
