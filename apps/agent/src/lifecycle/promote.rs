//! Tier 1 planned step-down, manual `promote_term`, and parallel RPO=0 quorum self-promotion
//! driven by incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`) over `GJRPC01` `P0`.

use super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::{ReplicationConfig, ReplicationPeer, ReplicationRole};
use contracts::{
    agent::{
        NodeState, PromotePeer, PromoteTermReply, PromoteTermRequest, StepDownReply,
        StepDownRequest,
    },
    controller::ClusterMapEpoch,
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        quorum_size,
    },
};
use model::{Error, Result};
use pool::replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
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

impl ReplicationCluster {
    /// Execute RPO=0 quorum self-promotion on this group when `epoch` (`min_term = E+1`) indicates
    /// this agent belongs to an affected replica group whose leader failed:
    /// 1. Immediately fence stale-term old Primary writes once `min_term = E+1` takes effect.
    /// 2. Run parallel majority `ReadFence(term >= E+1)` across surviving peers via `GJRPC01` `P0`.
    /// 3. Elect unique highest `durable_order` surviving candidate (`0% split-brain`, `RPO=0`).
    /// 4. Pull any missing entries via `FetchLog` (`P0` lane) and commit Primary locally if elected,
    ///    otherwise fence local term and catch up as Follower.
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

        let (current_role, existing_peers) = {
            let guard = self.role_state.read().unwrap_or_else(|e| e.into_inner());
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
            return Ok(None);
        }

        // Check whether any quorum peer in this group failed/fenced in `epoch`.
        let any_peer_unavailable = quorum_peers
            .iter()
            .any(|p| unavailable.contains(&p.config.replica_id));
        if !any_peer_unavailable {
            return Ok(None);
        }

        // Idempotent shortcut if this node already committed Primary at `>= target_term`.
        let durable_term = self.applier.current_term()?;
        if current_role == ReplicationRole::Primary && durable_term >= target_term {
            let order = self.applier.applied_order();
            return Ok(Some(GroupPromotionOutcome {
                epoch: epoch.epoch,
                group_id: self.config.group_id,
                new_term: durable_term,
                winner_replica: self.config.replica_id,
                winner_node_id: self.node_id.clone(),
                durable_order: order,
                quorum_confirmed: 1 + quorum_peers.len(),
                total_replicas: 1 + quorum_peers.len(),
                promoted_locally: true,
                fenced_replicas: unavailable.into_iter().collect(),
                elapsed_ms: started.elapsed().as_millis() as u64,
            }));
        }

        // Immediately fence any stale-term Primary role on this node once `min_term = E+1` takes
        // effect, BEFORE probing peers, so zero stale-term writes can commit concurrently.
        if current_role == ReplicationRole::Primary {
            self.demote_to_follower_on_higher_term(target_term);
        }

        let total_replicas = 1 + quorum_peers.len();
        let needed_quorum = quorum_size(total_replicas);
        let local_order = self.applier.applied_order();

        // Parallel `ReadFence(target_term)` across all quorum peers via `GJRPC01` `P0` lane.
        let fence_req = ReadFenceRequest {
            group: self.config.group_id,
            term: target_term,
            leader: self.config.replica_id,
            read_order: local_order,
        };
        enum ProbeOutcome {
            Confirmed {
                peer: PeerEndpoint,
                durable_order: u64,
            },
            StaleTerm(AuthorityTerm),
            Unreachable,
        }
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
                } => {
                    confirmed_peers.push((peer, durable_order));
                }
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

        let quorum_confirmed = 1 + confirmed_peers.len();
        if quorum_confirmed < needed_quorum {
            self.fence_local_at_term(target_term)?;
            return Err(Error::Conflict(format!(
                "parallel promotion failed closed without quorum ({quorum_confirmed} < {needed_quorum})"
            )));
        }

        // Highest `durable_order` election among surviving, eligible candidates (`RPO=0`).
        let mut max_observed_order = local_order;
        for &(_, peer_order) in &confirmed_peers {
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

        for (peer, peer_order) in &confirmed_peers {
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

        // Non-elected surviving followers catch up from the elected winner via `FetchLog` (`P0`)
        // and persist `target_term` so stale old Primary writes are permanently fenced.
        if winner_replica != self.config.replica_id {
            if let Some(ref peer) = winner_peer {
                let _ = self.applier.catch_up_from(peer.client.as_ref());
            }
            self.fence_local_at_term(target_term)?;
            return Ok(Some(GroupPromotionOutcome {
                epoch: epoch.epoch,
                group_id: self.config.group_id,
                new_term: target_term,
                winner_replica,
                winner_node_id,
                durable_order: self.applier.applied_order().max(max_observed_order),
                quorum_confirmed,
                total_replicas,
                promoted_locally: false,
                fenced_replicas: unavailable.into_iter().collect(),
                elapsed_ms: started.elapsed().as_millis() as u64,
            }));
        }

        // Elected winner: pull any missing entries via `FetchLog` (`GJRPC01` `P0`) before
        // committing Primary leadership at `target_term` (`RPO=0`).
        if self.applier.applied_order() < max_observed_order {
            for (peer, _) in &confirmed_peers {
                let _ = self.applier.catch_up_from(peer.client.as_ref());
                if self.applier.applied_order() >= max_observed_order {
                    break;
                }
            }
        }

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
            let mut guard = self.role_state.write().unwrap_or_else(|e| e.into_inner());
            guard.role = ReplicationRole::Primary;
            guard.coordinator.replace(coord)
        };
        if let Some(old) = prev_role_coord {
            self.retire_coordinator(old);
        }
        if let Some(old) = prev_rt_coord {
            self.retire_coordinator(old);
        }
        self.wake_heartbeat();

        Ok(Some(GroupPromotionOutcome {
            epoch: epoch.epoch,
            group_id: self.config.group_id,
            new_term: target_term,
            winner_replica: self.config.replica_id,
            winner_node_id: self.node_id.clone(),
            durable_order,
            quorum_confirmed,
            total_replicas,
            promoted_locally: true,
            fenced_replicas: unavailable.into_iter().collect(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        }))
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
        let guard = self.role_state.read().unwrap_or_else(|e| e.into_inner());
        for peer in &guard.peers {
            let id = peer.config.replica_id;
            if !fenced.contains(&id) && !members.contains(&id) {
                members.push(id);
            }
        }
        members.sort();
        members
    }

    pub fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("step-down group_id mismatch"));
        }
        let coord = self.require_active_primary()?;
        let (fenced_term, final_order) = coord.planned_step_down(
            req.expected_term,
            Duration::from_millis(req.drain_timeout_ms),
        )?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    /// Complete Tier 1 promotion & fencing handshake:
    /// 1. Resolve quorum peer endpoints (from `req.peers` or configured quorum peers).
    /// 2. Execute `FetchLog` catch-up from surviving peers if local order < `min_required_order`.
    /// 3. Persist `ReplMeta.term = new_term` and verify `durable_order >= min_required_order`.
    /// 4. Build `QuorumCoordinator` at `new_term` and execute `ReadFence(new_term)` across quorum
    ///    (fencing any returning stale Primary); fail closed without switching role if quorum fails.
    /// 5. ONLY after `ReadFence` + catch-up succeed, attach/switch `Runtime` quorum and flip role
    ///    to `Primary` (caller then wakes immediate heartbeat to `gamja-controller`).
    pub fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("promote_term group_id mismatch"));
        }
        let _promote_guard = self
            .promote_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("promote_term lock poisoned".into()))?;

        let existing_peers = self
            .role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .clone();
        let quorum_endpoints = self.resolve_promote_peers(&req, &existing_peers)?;

        // 1. Pull missing log entries from surviving peers BEFORE advancing local term.
        if self.applier.applied_order() < req.min_required_order {
            let mut catchup_peers = quorum_endpoints.clone();
            for existing in &existing_peers {
                if existing.config.quorum
                    && !catchup_peers
                        .iter()
                        .any(|p| p.config.replica_id == existing.config.replica_id)
                {
                    catchup_peers.push(existing.clone());
                }
            }
            for _round in 0..4 {
                let before = self.applier.applied_order();
                if before >= req.min_required_order {
                    break;
                }
                for peer in &catchup_peers {
                    let _ = self.applier.catch_up_from(peer.client.as_ref());
                    if self.applier.applied_order() >= req.min_required_order {
                        break;
                    }
                }
                if self.applier.applied_order() == before {
                    break;
                }
            }
        }

        // 2. Persist `ReplMeta.term = new_term` and enforce `durable_order >= min_required_order`.
        let durable_order = self
            .applier
            .promote_to_term(req.new_term, req.min_required_order)?;

        // 3. Connect `QuorumCoordinator` at `new_term` and execute quorum `ReadFence(new_term)`.
        let quorum_peers: Vec<QuorumPeer> = quorum_endpoints
            .iter()
            .map(|peer| QuorumPeer {
                replica: peer.config.replica_id,
                node: peer.config.node.clone(),
                client: peer.client.clone(),
            })
            .collect();
        let mut quorum_cfg =
            QuorumConfig::new(self.config.group_id, self.config.replica_id, req.new_term);
        quorum_cfg.rpc_timeout = self.config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            quorum_peers,
            self.state.clone(),
            self.catchup.clone(),
            self.runtime.last_order(),
            AuthorityTerm(self.runtime.last_term()),
        )?;

        if let Err(err) = coord.read_fence(durable_order) {
            // Fail closed: do NOT flip role or attach coordinator if quorum ReadFence failed!
            coord.shutdown();
            return Err(err);
        }

        // 4. Quorum ReadFence + catch-up succeeded -> switch Runtime quorum and flip to Primary!
        self.applier.attach_coordinator(&coord);
        let prev_rt_coord = self.runtime.replace_quorum(coord.clone());
        let prev_role_coord = {
            let mut guard = self.role_state.write().unwrap_or_else(|e| e.into_inner());
            guard.role = ReplicationRole::Primary;
            let mut next_peers: Vec<PeerEndpoint> = guard
                .peers
                .iter()
                .filter(|p| !p.config.quorum)
                .cloned()
                .collect();
            next_peers.extend(quorum_endpoints);
            guard.peers = next_peers;
            guard.coordinator.replace(coord)
        };
        if let Some(old) = prev_role_coord {
            self.retire_coordinator(old);
        }
        if let Some(old) = prev_rt_coord {
            self.retire_coordinator(old);
        }

        Ok(PromoteTermReply {
            term: req.new_term,
            leader: self.config.replica_id,
            durable_order,
        })
    }

    fn resolve_promote_peers(
        &self,
        req: &PromoteTermRequest,
        existing_peers: &[PeerEndpoint],
    ) -> Result<Vec<PeerEndpoint>> {
        if !req.force_subquorum && req.peers.is_empty() {
            return Ok(existing_peers
                .iter()
                .filter(|p| p.config.quorum)
                .cloned()
                .collect());
        }
        let tls_guard = self.tls.read().unwrap_or_else(|e| e.into_inner());
        let tls_tuple = tls_guard
            .as_ref()
            .map(|t| (t.ca.as_slice(), t.cert.as_slice(), t.key.as_slice()));
        let bearer = self.bearer.as_deref().map(String::as_str);

        let mut out = Vec::with_capacity(req.peers.len());
        for promote_peer in &req.peers {
            if promote_peer.replica == self.config.replica_id {
                continue;
            }
            let addr = parse_promote_peer_addr(promote_peer)?;
            if let Some(existing) = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica && p.config.address == addr)
            {
                let mut cloned = existing.clone();
                cloned.config.quorum = true;
                out.push(cloned);
                continue;
            }
            let base = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica);
            let peer_cfg = ReplicationPeer {
                replica_id: promote_peer.replica,
                node: promote_peer.node.clone(),
                rack: base.and_then(|b| b.config.rack.clone()),
                pool: base.and_then(|b| b.config.pool.clone()),
                address: addr,
                quorum: true,
                backing_devices: base
                    .map(|b| b.config.backing_devices.clone())
                    .unwrap_or_default(),
                capacity_bytes: base.map_or(100 << 30, |b| b.config.capacity_bytes),
                unavailable_bytes: base.map_or(0, |b| b.config.unavailable_bytes),
                weight: base.map_or(1, |b| b.config.weight),
                draining: false,
                unhealthy: false,
            };
            let client =
                Arc::new(peer_cfg.connect(self.config.rpc_timeout(), tls_tuple, bearer)?);
            out.push(PeerEndpoint {
                config: peer_cfg,
                client,
            });
        }
        Ok(out)
    }
}

pub(super) fn probe_higher_peer_term(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    read_order: u64,
) -> Option<AuthorityTerm> {
    let quorum_peers: Vec<&PeerEndpoint> = peers.iter().filter(|p| p.config.quorum).collect();
    if quorum_peers.is_empty() {
        return None;
    }
    let req = ReadFenceRequest {
        group: config.group_id,
        term: AuthorityTerm(config.term),
        leader: config.replica_id,
        read_order,
    };
    thread::scope(|scope| {
        let handles: Vec<_> = quorum_peers
            .iter()
            .map(|peer| {
                let client = peer.client.clone();
                scope.spawn(move || match client.read_fence(req) {
                    Ok(ReadFenceReply::StaleTerm { current_term })
                        if current_term > AuthorityTerm(config.term) =>
                    {
                        Some(current_term)
                    }
                    _ => None,
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .max()
    })
}

fn parse_promote_peer_addr(peer: &PromotePeer) -> Result<SocketAddr> {
    peer.rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            peer.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        })
        .ok_or(Error::InvalidArgument("invalid promote peer rpc_addr"))
}
