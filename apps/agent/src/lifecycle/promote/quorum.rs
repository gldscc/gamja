//! Quorum peer probing, RPO=0 candidate election, and `FetchLog` catch-up stages.

use crate::lifecycle::cluster::{PeerEndpoint, ReplicationCluster};
use contracts::replication::{
    AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId, quorum_size,
};
use model::{Error, Result};
use std::{collections::BTreeSet, thread};

enum ProbeOutcome {
    Confirmed {
        peer: PeerEndpoint,
        durable_order: u64,
    },
    StaleTerm(AuthorityTerm),
    Unreachable,
}

pub(super) struct QuorumElection {
    pub(super) winner_replica: ReplicaId,
    pub(super) winner_node_id: String,
    pub(super) winner_peer: Option<PeerEndpoint>,
    pub(super) max_observed_order: u64,
    pub(super) quorum_confirmed: usize,
}

pub(super) enum CatchupStage {
    FollowerFenced { durable_order: u64 },
    WinnerReady,
}

impl ReplicationCluster {
    pub(super) fn probe_quorum_peers(
        &self,
        target_term: AuthorityTerm,
        local_order: u64,
        quorum_peers: &[PeerEndpoint],
    ) -> Result<Vec<(PeerEndpoint, u64)>> {
        let fence_req = ReadFenceRequest {
            group: self.meta.config.group_id,
            term: target_term,
            leader: self.meta.config.replica_id,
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
            return Err(Error::Conflict(
                format!("parallel promotion superseded by strictly higher term {higher}").into(),
            ));
        }

        Ok(confirmed_peers)
    }

    pub(super) fn elect_quorum_winner(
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
            ).into()));
        }

        let mut max_observed_order = local_order;
        for &(_, peer_order) in confirmed_peers {
            max_observed_order = max_observed_order.max(peer_order);
        }

        let mut best_candidate: Option<(u64, ReplicaId, String, Option<PeerEndpoint>)> =
            (!ineligible.contains(&self.meta.config.replica_id)).then(|| {
                (
                    local_order,
                    self.meta.config.replica_id,
                    self.meta.node_id.clone(),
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

    pub(super) fn catchup_promotion_logs(
        &self,
        target_term: AuthorityTerm,
        election: &QuorumElection,
        confirmed_peers: &[(PeerEndpoint, u64)],
    ) -> Result<CatchupStage> {
        // Non-elected surviving followers catch up from the elected winner via `FetchLog` (`P0`)
        // and persist `target_term` so stale old Primary writes are permanently fenced.
        if election.winner_replica != self.meta.config.replica_id {
            if let Some(ref peer) = election.winner_peer {
                let _ = self.engines.applier.catch_up_from(peer.client.as_ref());
            }
            self.fence_local_at_term(target_term)?;
            return Ok(CatchupStage::FollowerFenced {
                durable_order: self
                    .engines
                    .applier
                    .applied_order()
                    .max(election.max_observed_order),
            });
        }

        // Elected winner: pull any missing entries via `FetchLog` (`GJRPC01` `P0`) before
        // committing Primary leadership at `target_term` (`RPO=0`).
        if self.engines.applier.applied_order() < election.max_observed_order {
            for (peer, _) in confirmed_peers {
                let _ = self.engines.applier.catch_up_from(peer.client.as_ref());
                if self.engines.applier.applied_order() >= election.max_observed_order {
                    break;
                }
            }
        }

        Ok(CatchupStage::WinnerReady)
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
}
