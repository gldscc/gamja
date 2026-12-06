//! Raft-equivalent Tier 1 replica-group election.
//!
//! This module is the single authority for RPO=0 leader election of a replica group at a target
//! authority term:
//!
//! 1. **Probe** every quorum peer with `ReadFence(term)`. The fence moves peers to `term` (fencing
//!    the failed Primary's stale-term writes) and reports each peer's last log cursor, but it never
//!    grants leadership.
//! 2. **Rank** the eligible candidates by Raft's up-to-date rule — last log entry term, then last
//!    order — with the replica id as a deterministic tiebreak ([`election_rank`]). A longer
//!    stale-term uncommitted tail therefore never outranks the committed newer-term log.
//! 3. **Vote**: only the top-ranked replica stands. It records its own vote for `term` and asks
//!    every peer for theirs (`RequestVote`). Each replica grants at most one candidate per term,
//!    durably, and only a candidate whose log is at least as up-to-date as its own, so at most one
//!    candidate can gather a quorum per term even when replicas see different probe sets.
//! 4. **Commit**: the winner claims the term ([`ReplicaApplier::promote_to_term`]) and establishes a
//!    verified coordinator ([`ReplicaApplier::assume_leadership`]). Non-winners catch up from the
//!    winner via `FetchLog` and stay followers at `term`.
//!
//! On every failure path the local replica has durably adopted at least `term` before the error
//! is returned, so the caller only needs to demote its role to the replica's current term.

use crate::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
use contracts::controller::VoteRequest;
use contracts::replication::{
    AuthorityTerm, LogCursor, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId,
    quorum_size,
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc};

/// Deterministic total order of election candidates: Raft up-to-date log cursor first
/// (`(last_term, last_order)`), replica id second.
pub fn election_rank(log: LogCursor, replica: ReplicaId) -> (LogCursor, ReplicaId) {
    (log, replica)
}

/// Result of [`run_election`] for the local replica.
pub enum ElectionOutcome {
    /// The local replica won `term` with a quorum of votes and leads behind a verified,
    /// attached [`QuorumCoordinator`].
    Leader {
        coordinator: Arc<QuorumCoordinator>,
        durable_order: u64,
        /// Replicas (including the local one) that granted their vote.
        votes_granted: usize,
    },
    /// Another replica ranks highest; the local replica caught up from it and follows at `term`.
    Follower {
        winner: ReplicaId,
        winner_node: String,
        durable_order: u64,
        /// Replicas (including the local one) that confirmed the probe.
        quorum_confirmed: usize,
    },
}

struct ProbedPeer {
    peer: QuorumPeer,
    log: LogCursor,
}

enum Probe {
    Confirmed(LogCursor),
    HigherTerm(AuthorityTerm),
    NoAnswer,
}

/// Run one election for `config.term` among the local `applier` and its quorum `peers`.
///
/// Replicas in `ineligible` are probed and asked to vote but never stand as candidates.
pub fn run_election(
    applier: &ReplicaApplier,
    config: QuorumConfig,
    peers: Vec<QuorumPeer>,
    ineligible: &BTreeSet<ReplicaId>,
) -> Result<ElectionOutcome> {
    config.validate()?;
    if config.group != applier.group() || config.replica != applier.replica_id() {
        return Err(Error::InvalidArgument(
            "election config does not match the local replica".into(),
        ));
    }
    let term = config.term;
    let local = applier.last_log();

    let probed = match probe_peers(&config, &peers)? {
        Ok(probed) => probed,
        Err(higher) => return Err(superseded(applier, higher)),
    };

    let total_replicas = 1 + peers.len();
    let needed = quorum_size(total_replicas);
    let quorum_confirmed = 1 + probed.len();
    if quorum_confirmed < needed {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!(
                "election for term {term} failed closed without quorum ({quorum_confirmed} < {needed})"
            )
            .into(),
        ));
    }

    let local_candidate = (!ineligible.contains(&config.replica)).then_some((local, None));
    let winner = local_candidate
        .into_iter()
        .chain(
            probed
                .iter()
                .filter(|p| !ineligible.contains(&p.peer.replica))
                .map(|p| (p.log, Some(&p.peer))),
        )
        .max_by_key(|(log, peer)| election_rank(*log, peer.map_or(config.replica, |p| p.replica)));
    let Some((winner_log, winner_peer)) = winner else {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!("no eligible candidate available for term {term}").into(),
        ));
    };

    match winner_peer {
        Some(winner) => follow_winner(applier, term, winner, winner_log, quorum_confirmed),
        None => stand_for_election(applier, config, peers),
    }
}

fn follow_winner(
    applier: &ReplicaApplier,
    term: AuthorityTerm,
    winner: &QuorumPeer,
    winner_log: LogCursor,
    quorum_confirmed: usize,
) -> Result<ElectionOutcome> {
    let caught_up = if winner_log > applier.last_log() {
        applier.catch_up_from(winner.client.as_ref()).map(|_| ())
    } else {
        Ok(())
    };
    applier.observe_term(term)?;
    caught_up?;
    Ok(ElectionOutcome::Follower {
        winner: winner.replica,
        winner_node: winner.node.clone(),
        durable_order: applier.applied_order(),
        quorum_confirmed,
    })
}

fn stand_for_election(
    applier: &ReplicaApplier,
    config: QuorumConfig,
    peers: Vec<QuorumPeer>,
) -> Result<ElectionOutcome> {
    let term = config.term;
    let local = applier.last_log();
    let request = VoteRequest {
        group: config.group,
        term,
        candidate: config.replica,
        last_order: local.order,
        last_term: local.term,
    };
    request.validate()?;

    let own = applier.request_vote(request)?;
    if !own.granted {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!("term {term} was already granted to another candidate").into(),
        ));
    }

    let replies = model::exec::global_fanout_pool().map(
        peers.iter().map(|p| p.client.clone()).collect(),
        move |client| client.request_vote(request),
    )?;
    let mut votes_granted = 1usize;
    let mut higher: Option<AuthorityTerm> = None;
    for reply in replies.into_iter().flatten() {
        if reply.term > term {
            higher = Some(higher.map_or(reply.term, |h| h.max(reply.term)));
        } else if reply.granted {
            votes_granted += 1;
        }
    }
    if let Some(higher) = higher {
        return Err(superseded(applier, higher));
    }
    let needed = quorum_size(1 + peers.len());
    if votes_granted < needed {
        return Err(Error::Conflict(
            format!("election for term {term} lost: {votes_granted} of {needed} votes granted")
                .into(),
        ));
    }

    let durable_order = applier.promote_to_term(term, local.order)?;
    let coordinator = applier.assume_leadership(config, peers)?;
    Ok(ElectionOutcome::Leader {
        coordinator,
        durable_order,
        votes_granted,
    })
}

/// Probe every peer with `ReadFence(config.term)`. Returns `Err(higher)` (inner) when any peer
/// already holds a strictly higher term.
fn probe_peers(
    config: &QuorumConfig,
    peers: &[QuorumPeer],
) -> Result<std::result::Result<Vec<ProbedPeer>, AuthorityTerm>> {
    let request = ReadFenceRequest::probe(config.group, config.term, config.replica);
    request.validate()?;
    let probes = model::exec::global_fanout_pool().map(peers.to_vec(), move |peer| {
        let probe = match peer.client.read_fence(request) {
            Ok(ReadFenceReply::Confirmed {
                durable_order,
                durable_term,
                ..
            }) => Probe::Confirmed(LogCursor::new(durable_term, durable_order)),
            Ok(ReadFenceReply::StaleTerm { current_term }) => Probe::HigherTerm(current_term),
            Err(_) => Probe::NoAnswer,
        };
        (peer, probe)
    })?;

    let mut higher: Option<AuthorityTerm> = None;
    let mut probed = Vec::with_capacity(probes.len());
    for (peer, probe) in probes {
        match probe {
            Probe::Confirmed(log) => probed.push(ProbedPeer { peer, log }),
            Probe::HigherTerm(current) if current > config.term => {
                higher = Some(higher.map_or(current, |h| h.max(current)));
            }
            Probe::HigherTerm(_) | Probe::NoAnswer => {}
        }
    }
    Ok(higher.map_or(Ok(probed), Err))
}

fn superseded(applier: &ReplicaApplier, higher: AuthorityTerm) -> Error {
    if let Err(error) = applier.observe_term(higher) {
        return error;
    }
    Error::Conflict(format!("election superseded by strictly higher term {higher}").into())
}
