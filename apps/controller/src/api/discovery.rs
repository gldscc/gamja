use super::{
    ApiState,
    response::{error_json, error_response, ok_json, propose_error_response, run_blocking},
};
use crate::consensus::ConsensusEngine;
use contracts::controller::{
    ClusterSnapshot, DiscoverReply, DiscoverRequest, WatchTopologyDeltaReply,
    WatchTopologyDeltaRequest,
};
use pki::unix_now_ms;
use std::{sync::Arc, time::Duration};
use transport::ControllerHttpResponse;

async fn wait_for_revision(consensus: &ConsensusEngine, since_revision: u64, wait_timeout_ms: u64) {
    let mut rx = consensus.subscribe_revision();
    let current = *rx.borrow();
    if wait_timeout_ms == 0 || current > since_revision {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_timeout_ms);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let wait_slice = (deadline - now).min(Duration::from_millis(250));
        match tokio::time::timeout(wait_slice, rx.changed()).await {
            Ok(Ok(())) => {
                if *rx.borrow() > since_revision {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                if !consensus.has_active_quorum() {
                    break;
                }
            }
        }
    }
}

pub(super) async fn handle_discover(
    state: Arc<ApiState>,
    req: DiscoverRequest,
) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if let Err(err) = state.consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    wait_for_revision(&state.consensus, req.since_revision, req.wait_timeout_ms).await;
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let consensus = state.consensus.clone();
    run_blocking("discover worker failed", move || {
        let meta = consensus.store().raft_meta();
        let agents = match consensus.store().list_agents() {
            Ok(a) => consensus.liveness().merge_agents(a),
            Err(err) => return error_response(err),
        };
        let replica_groups = match consensus.store().list_replica_groups() {
            Ok(g) => g,
            Err(err) => return error_response(err),
        };
        ok_json(&DiscoverReply {
            revision: meta.revision,
            leader_id,
            leader_addr,
            controller_seeds: consensus.config().all_seeds(),
            agents,
            replica_groups,
        })
    })
    .await
}

pub(super) async fn handle_watch_delta(
    state: Arc<ApiState>,
    req: WatchTopologyDeltaRequest,
) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if let Err(err) = state.consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    wait_for_revision(&state.consensus, req.since_revision, req.wait_timeout_ms).await;
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let consensus = state.consensus.clone();
    run_blocking("watch-delta worker failed", move || {
        let agents = match consensus.store().list_agents() {
            Ok(a) => consensus.liveness().merge_agents(a),
            Err(err) => return error_response(err),
        };
        let (revision, epoch, delta, full_snapshot) = consensus.store().watch_topology_delta(
            req.since_revision,
            req.max_delta_entries,
            &agents,
        );
        ok_json(&WatchTopologyDeltaReply {
            revision,
            epoch,
            leader_id,
            leader_addr,
            delta,
            full_snapshot,
        })
    })
    .await
}

pub(super) fn handle_cluster_snapshot(state: &ApiState) -> ControllerHttpResponse {
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let now_ms = unix_now_ms();
    let store = state.consensus.store();
    let meta = store.raft_meta();
    let ca_pin = match store.get_ca_root() {
        Ok(Some(ca)) => ca.ca_sha256_pin,
        Ok(None) => [0u8; 32],
        Err(err) => return error_response(err),
    };
    let agents = match store.list_agents() {
        Ok(a) => state.consensus.liveness().merge_agents(a),
        Err(err) => return error_response(err),
    };
    let replica_groups = match store.list_replica_groups() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };
    let (active_join_tokens, issued_certs_count) = match store.token_and_cert_counts(now_ms) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    let _ = error_json;
    ok_json(&ClusterSnapshot {
        cluster_id: state.consensus.config().cluster_id.clone(),
        revision: meta.revision,
        term: contracts::replication::AuthorityTerm(meta.current_term),
        committed_order: meta.committed_order,
        applied_order: meta.applied_order,
        leader_id,
        leader_addr,
        quorum_size: state.consensus.config().quorum(),
        controllers: state.consensus.controller_statuses(),
        agents,
        replica_groups,
        ca_sha256_pin: ca_pin,
        active_join_tokens,
        issued_certs_count,
        audit_head_seq: meta.audit_head_seq,
        audit_head_hash: meta.audit_head_hash,
        captured_at_ms: now_ms,
    })
}
