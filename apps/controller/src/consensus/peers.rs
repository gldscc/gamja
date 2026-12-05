use super::types::ControllerTlsMaterial;
use crate::{config::ControllerPeerConfig, store::ControllerStore};
use arc_swap::ArcSwap;
use contracts::{
    controller::{ConsensusHeartbeat, ConsensusHeartbeatReply, VoteReply, VoteRequest},
    replication::{AuthorityTerm, ReplicaId, ReplicateReply, ReplicatedBatch},
};
use model::Result;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use transport::ControllerClient;

/// Outbound consensus RPC transport abstraction for a single peer replica.
pub(super) trait PeerRpcTransport: Send + Sync + 'static {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply>;

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply>;

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply>;
}

/// Production mTLS consensus RPC transport backed by [`ControllerClient`].
pub(super) struct TlsPeerTransport {
    tls: Arc<ArcSwap<ControllerTlsMaterial>>,
}

impl TlsPeerTransport {
    pub(super) fn new(tls: Arc<ArcSwap<ControllerTlsMaterial>>) -> Self {
        Self { tls }
    }
}

impl PeerRpcTransport for TlsPeerTransport {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        let tls = self.tls.load();
        ControllerClient::request_vote_once(
            &peer.addr,
            &tls.ca_pem,
            &tls.cert_pem,
            &tls.key_pem,
            req,
            timeout,
        )
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        let tls = self.tls.load();
        ControllerClient::consensus_heartbeat_once(
            &peer.addr,
            &tls.ca_pem,
            &tls.cert_pem,
            &tls.key_pem,
            hb,
            timeout,
        )
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        let tls = self.tls.load();
        ControllerClient::replicate_batch_once(
            &peer.addr,
            &tls.ca_pem,
            &tls.cert_pem,
            &tls.key_pem,
            batch,
            timeout,
        )
    }
}

pub(super) enum PeerReplicateResult {
    Accepted { durable_order: u64 },
    StaleTerm { current_term: AuthorityTerm },
    Unavailable,
}

#[derive(Clone, Copy)]
pub(super) struct CatchUpTask {
    pub(super) from_order: u64,
    pub(super) leader_term: AuthorityTerm,
    pub(super) leader_id: ReplicaId,
    pub(super) leader_commit: u64,
}

const REPL_RPC_TIMEOUT: Duration = Duration::from_millis(600);

pub(super) fn replicate_to_single_peer(
    peer: &ControllerPeerConfig,
    transport: &dyn PeerRpcTransport,
    store: &ControllerStore,
    batch: &ReplicatedBatch,
    deadline: Instant,
) -> PeerReplicateResult {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return PeerReplicateResult::Unavailable;
    }
    match transport.replicate_batch(peer, batch, REPL_RPC_TIMEOUT.min(remaining)) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            PeerReplicateResult::Accepted { durable_order }
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            PeerReplicateResult::StaleTerm { current_term }
        }
        Ok(ReplicateReply::LogGap {
            last_durable_order, ..
        }) => {
            // Replay missing batches from local 4 MiB catch-up log up to `batch.last_order()`.
            let mut cursor = last_durable_order;
            let target = batch.last_order();
            let mut last_ack = cursor;
            while cursor < target {
                if Instant::now() >= deadline {
                    return PeerReplicateResult::Unavailable;
                }
                let (_, missing, _) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
                if missing.is_empty() {
                    return PeerReplicateResult::Unavailable;
                }
                for mut item in missing {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return PeerReplicateResult::Unavailable;
                    }
                    let ord = item.last_order();
                    // Re-envelope historical entries under the active leader's current term while
                    // preserving each entry's original creation term (`entry.epoch`) and `prev_term`.
                    item.term = batch.term;
                    item.leader = batch.leader;
                    item.leader_commit = batch.leader_commit;
                    match transport.replicate_batch(peer, &item, REPL_RPC_TIMEOUT.min(rem)) {
                        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                            last_ack = durable_order;
                            cursor = ord;
                        }
                        Ok(ReplicateReply::StaleTerm { current_term }) => {
                            return PeerReplicateResult::StaleTerm { current_term };
                        }
                        _ => return PeerReplicateResult::Unavailable,
                    }
                    if cursor >= target {
                        break;
                    }
                }
            }
            PeerReplicateResult::Accepted {
                durable_order: last_ack,
            }
        }
        Err(_) => PeerReplicateResult::Unavailable,
    }
}

pub(super) fn catch_up_peer(
    peer: &ControllerPeerConfig,
    transport: &dyn PeerRpcTransport,
    store: &ControllerStore,
    task: &CatchUpTask,
    should_yield: &impl Fn() -> bool,
) {
    let mut cursor = task.from_order;
    for _ in 0..8 {
        if should_yield() {
            return;
        }
        let (_, missing, has_more) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
        if missing.is_empty() {
            break;
        }
        for mut item in missing {
            if should_yield() {
                return;
            }
            let ord = item.last_order();
            item.term = task.leader_term;
            item.leader = task.leader_id;
            item.leader_commit = task.leader_commit;
            match transport.replicate_batch(peer, &item, REPL_RPC_TIMEOUT) {
                Ok(ReplicateReply::Accepted { .. }) => cursor = ord,
                _ => return,
            }
        }
        if !has_more {
            break;
        }
    }
}
