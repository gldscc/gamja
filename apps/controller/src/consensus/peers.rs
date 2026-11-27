use super::types::ControllerTlsMaterial;
use crate::{config::ControllerPeerConfig, store::ControllerStore};
use contracts::replication::{AuthorityTerm, ReplicaId, ReplicateReply, ReplicatedBatch};
use std::time::Duration;
use transport::ControllerClient;

pub(super) enum PeerReplicateResult {
    Accepted { durable_order: u64 },
    StaleTerm { current_term: AuthorityTerm },
    Unavailable,
}

const REPL_RPC_TIMEOUT: Duration = Duration::from_millis(600);

pub(super) fn replicate_to_single_peer(
    peer: &ControllerPeerConfig,
    tls: &ControllerTlsMaterial,
    store: &ControllerStore,
    batch: &ReplicatedBatch,
) -> PeerReplicateResult {
    match ControllerClient::replicate_batch_once(
        &peer.addr,
        &tls.ca_pem,
        &tls.cert_pem,
        &tls.key_pem,
        batch,
        REPL_RPC_TIMEOUT,
    ) {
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
                let (_, missing, _) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
                if missing.is_empty() {
                    return PeerReplicateResult::Unavailable;
                }
                for mut item in missing {
                    let ord = item.last_order();
                    // Re-envelope historical entries under the active leader's current term while
                    // preserving each entry's original creation term (`entry.epoch`) and `prev_term`.
                    item.term = batch.term;
                    item.leader = batch.leader;
                    item.leader_commit = batch.leader_commit;
                    match ControllerClient::replicate_batch_once(
                        &peer.addr,
                        &tls.ca_pem,
                        &tls.cert_pem,
                        &tls.key_pem,
                        &item,
                        REPL_RPC_TIMEOUT,
                    ) {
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
    tls: &ControllerTlsMaterial,
    store: &ControllerStore,
    from_order: u64,
    leader_term: AuthorityTerm,
    leader_id: ReplicaId,
    leader_commit: u64,
) {
    let mut cursor = from_order;
    for _ in 0..8 {
        let (_, missing, has_more) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
        if missing.is_empty() {
            break;
        }
        for mut item in missing {
            let ord = item.last_order();
            item.term = leader_term;
            item.leader = leader_id;
            item.leader_commit = leader_commit;
            match ControllerClient::replicate_batch_once(
                &peer.addr,
                &tls.ca_pem,
                &tls.cert_pem,
                &tls.key_pem,
                &item,
                REPL_RPC_TIMEOUT,
            ) {
                Ok(ReplicateReply::Accepted { .. }) => cursor = ord,
                _ => return,
            }
        }
        if !has_more {
            break;
        }
    }
}
