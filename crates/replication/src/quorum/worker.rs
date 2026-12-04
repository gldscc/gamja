//! Per-peer persistent sender loop, `LogGap` backfill, and read-fence RPC execution.

use super::{
    MAX_LOG_GAP_BACKFILL_ROUNDS,
    state::{PeerCommand, PeerTrack, SharedState, VoteState},
};
use contracts::replication::{
    AuthorityTerm, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReplicateReply, ReplicatedBatch,
};
use model::{Error, ErrorKind};
use std::sync::{Arc, atomic::Ordering};

pub(super) fn peer_worker_loop(
    shared: Arc<SharedState>,
    track: Arc<PeerTrack>,
    client: Arc<dyn QuorumReplica>,
) {
    loop {
        match track.queue.pop_blocking() {
            PeerCommand::Shutdown => break,
            PeerCommand::Replicate { batch, votes } => {
                handle_peer_replicate(&shared, &track, client.as_ref(), &batch, &votes);
            }
            PeerCommand::ReadFence { request, votes } => {
                handle_peer_read_fence(&shared, &track, client.as_ref(), request, &votes);
            }
            PeerCommand::Barrier(barrier) => {
                barrier.arrive();
            }
        }
    }
}

fn handle_peer_replicate(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    batch: &ReplicatedBatch,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.replicate_batch(batch) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            track.reachable.store(true, Ordering::Release);
            track
                .durable_order
                .fetch_max(durable_order, Ordering::AcqRel);
            votes.record_success();
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Ok(ReplicateReply::LogGap {
            term,
            last_durable_order,
            ..
        }) => {
            track.reachable.store(true, Ordering::Release);
            if term > batch.term {
                shared.handle_stale_term(term);
                votes.record_stale_term(term);
                return;
            }
            track
                .durable_order
                .fetch_max(last_durable_order, Ordering::AcqRel);
            match backfill_peer(shared, track, client, last_durable_order, batch.prev_order) {
                BackfillResult::CaughtUp { restamped_term } => {
                    let retry_owned;
                    let retry_batch = match restamped_term {
                        Some(term) if batch.prev_term < term => {
                            let mut cloned = batch.clone();
                            cloned.prev_term = term;
                            retry_owned = cloned;
                            &retry_owned
                        }
                        _ => batch,
                    };
                    match client.replicate_batch(retry_batch) {
                        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                            track.reachable.store(true, Ordering::Release);
                            track
                                .durable_order
                                .fetch_max(durable_order, Ordering::AcqRel);
                            votes.record_success();
                        }
                        Ok(ReplicateReply::StaleTerm { current_term })
                            if current_term > shared.identity.term =>
                        {
                            shared.handle_stale_term(current_term);
                            votes.record_stale_term(current_term);
                        }
                        _ => {
                            votes.record_failure();
                        }
                    }
                }
                BackfillResult::StaleTerm(higher) => {
                    if higher > shared.identity.term {
                        shared.handle_stale_term(higher);
                        votes.record_stale_term(higher);
                    } else {
                        votes.record_failure();
                    }
                }
                BackfillResult::Failed => {
                    votes.record_failure();
                }
            }
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            votes.record_failure();
        }
    }
}

enum BackfillResult {
    CaughtUp {
        restamped_term: Option<AuthorityTerm>,
    },
    StaleTerm(AuthorityTerm),
    Failed,
}

fn backfill_peer(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    mut cursor: u64,
    target_prev_order: u64,
) -> BackfillResult {
    if cursor >= target_prev_order {
        return BackfillResult::CaughtUp {
            restamped_term: None,
        };
    }
    let mut restamped_term: Option<AuthorityTerm> = None;
    for _ in 0..MAX_LOG_GAP_BACKFILL_ROUNDS {
        if cursor >= target_prev_order {
            return BackfillResult::CaughtUp { restamped_term };
        }
        let Ok(slice) =
            shared
                .storage
                .catchup
                .fetch(cursor, MAX_FETCH_LOG_ENTRIES, MAX_FETCH_LOG_BYTES)
        else {
            return BackfillResult::Failed;
        };
        if slice.batches.is_empty() {
            return BackfillResult::Failed;
        }
        let mut progressed = false;
        for mut missing in slice.batches {
            if missing.first_order() > target_prev_order {
                return BackfillResult::CaughtUp { restamped_term };
            }
            if missing.last_order() > target_prev_order {
                missing.entries.retain(|e| e.order <= target_prev_order);
                if missing.entries.is_empty() {
                    return BackfillResult::CaughtUp { restamped_term };
                }
            }
            // If this committed historical batch originated in an earlier term, re-wrap it
            // under this leader's active authority term so a follower already at `shared.identity.term`
            // accepts the backfill while still checking the authentic predecessor term on the
            // first backfilled batch.
            if let Some(prev) = restamped_term
                && missing.prev_order > 0
                && missing.prev_term < prev
            {
                missing.prev_term = prev;
            }
            if missing.term < shared.identity.term {
                missing.term = shared.identity.term;
                missing.leader = shared.identity.replica;
                restamped_term = Some(shared.identity.term);
            }
            missing.leader_commit = shared.progress.committed_order.load(Ordering::Acquire);
            match client.replicate_batch(&missing) {
                Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                    track.reachable.store(true, Ordering::Release);
                    track
                        .durable_order
                        .fetch_max(durable_order, Ordering::AcqRel);
                    if durable_order > cursor {
                        cursor = durable_order;
                        progressed = true;
                    }
                }
                Ok(ReplicateReply::StaleTerm { current_term }) => {
                    if current_term > shared.identity.term {
                        return BackfillResult::StaleTerm(current_term);
                    }
                    return BackfillResult::Failed;
                }
                Ok(ReplicateReply::LogGap {
                    term,
                    last_durable_order,
                    ..
                }) => {
                    if term > shared.identity.term {
                        return BackfillResult::StaleTerm(term);
                    }
                    if last_durable_order < cursor {
                        cursor = last_durable_order;
                        restamped_term = None;
                        progressed = true;
                    }
                    break;
                }
                Err(error) => {
                    track.record_rpc_failure(&error);
                    return BackfillResult::Failed;
                }
            }
        }
        if !progressed {
            return BackfillResult::Failed;
        }
    }
    if cursor >= target_prev_order {
        BackfillResult::CaughtUp { restamped_term }
    } else {
        BackfillResult::Failed
    }
}

fn handle_peer_read_fence(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    request: ReadFenceRequest,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.read_fence(request) {
        Ok(ReadFenceReply::Confirmed { durable_order, .. }) => {
            track.reachable.store(true, Ordering::Release);
            track
                .durable_order
                .fetch_max(durable_order, Ordering::AcqRel);
            votes.record_success();
        }
        Ok(ReadFenceReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            votes.record_failure();
        }
    }
}

/// Whether a failed peer RPC means the peer did not answer at all.
///
/// Transport failures carry no answer: a connect or socket error (`Io`), a
/// closed or timed-out exchange (`OutcomeUnknown`) and an opaque transport or
/// runtime failure (`Backend`). Every other kind is a reply from a peer that
/// rejected the request (it may be lagging, misconfigured or unauthorized), so
/// the peer stays reachable: its vote still fails, but step-down keeps it as a
/// catch-up flush target.
fn peer_unreachable(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io | ErrorKind::OutcomeUnknown | ErrorKind::Backend => true,
        ErrorKind::Unauthorized
        | ErrorKind::InvalidArgument
        | ErrorKind::NotFound
        | ErrorKind::Conflict
        | ErrorKind::Corruption
        | ErrorKind::ResourceExhausted => false,
    }
}

impl PeerTrack {
    /// Record the reachability a failed RPC to this peer proves.
    fn record_rpc_failure(&self, error: &Error) {
        self.reachable
            .store(!peer_unreachable(error), Ordering::Release);
    }
}

#[cfg(test)]
mod reachability_tests {
    use super::*;

    #[test]
    fn only_transport_failures_mark_a_peer_unreachable() {
        let errors = [
            Error::InvalidArgument("bad batch".into()),
            Error::NotFound,
            Error::Conflict("stale".into()),
            Error::Corruption("bad reply".into()),
            Error::ResourceExhausted("busy".into()),
            Error::OutcomeUnknown("RPC mux connection closed".into()),
            Error::Io(std::io::Error::other("connection refused")),
            Error::backend_message("runtime gone"),
            Error::Unauthorized,
        ];
        let kinds: Vec<_> = errors.iter().map(Error::kind).collect();
        assert_eq!(kinds, ErrorKind::ALL.to_vec());
        for error in &errors {
            let transport = matches!(
                error.kind(),
                ErrorKind::Io | ErrorKind::OutcomeUnknown | ErrorKind::Backend
            );
            assert_eq!(peer_unreachable(error), transport, "{error}");
        }
    }
}
