//! PKI enrollment/renewal, join tokens, audit listing, and placement authority handlers
//! separated from `api.rs` to keep every module compact.

use crate::{
    api::{ApiState, error_json, error_response, ok_json, propose_error_response},
    audit::AuditInput,
    ca::{self, JoinTokenRecord},
    store::ControllerCommand,
};
use contracts::controller::{
    AuditListReply, AuditListRequest, EnrollReply, EnrollRequest, IssuedJoinToken, JoinTokenSpec,
    RenewReply, RenewRequest, RevokeJoinTokenRequest,
};
use transport::{
    ControllerHttpResponse,
    control::{Owner, Placement},
    pki::{JoinToken, PeerPrincipal, unix_now_ms, unix_now_secs},
};

pub(crate) fn handle_enroll(state: &ApiState, req: EnrollRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let _sign_guard = state.ca_sign_lock.lock().unwrap_or_else(|e| e.into_inner());
    let now_secs = unix_now_secs();
    let now_ms = now_secs.saturating_mul(1_000);

    let token_rec = match state.consensus.store().get_join_token(&req.token_id) {
        Ok(Some(rec)) => rec,
        Ok(None) => return error_json(401, "unknown join token"),
        Err(err) => return error_response(err),
    };
    if let Err(err) = ca::verify_enrollment_request(&token_rec, &req, now_ms) {
        return error_response(err);
    }
    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        ca_root.next_serial,
        token_rec.role,
        &req.node_id,
        &req.dns_names,
        &req.ip_addrs,
        &req.pubkey_sec1,
        now_secs,
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: req.node_id.clone(),
        actor_role: token_rec.role,
        action: "cert_enroll".into(),
        target: format!("{}:{}", token_rec.role.as_str(), req.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state.consensus.propose(ControllerCommand::EnrollCert {
        token_id: req.token_id,
        now_ms,
        cert_record,
        audit,
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&EnrollReply {
        cluster_id: ca_root.cluster_id,
        role: token_rec.role,
        node_id: req.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem,
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

pub(crate) fn handle_renew(
    state: &ApiState,
    peer: PeerPrincipal,
    req: RenewRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = ca::verify_renewal_request(peer.role, &peer.node_id, &req) {
        return error_response(err);
    }
    let _sign_guard = state.ca_sign_lock.lock().unwrap_or_else(|e| e.into_inner());
    let now_secs = unix_now_secs();
    let now_ms = now_secs.saturating_mul(1_000);

    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        ca_root.next_serial,
        peer.role,
        &peer.node_id,
        &req.dns_names,
        &req.ip_addrs,
        &req.pubkey_sec1,
        now_secs,
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "cert_renew".into(),
        target: format!("{}:{}", peer.role.as_str(), peer.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state
        .consensus
        .propose(ControllerCommand::RenewCert { cert_record, audit })
    {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&RenewReply {
        cluster_id: ca_root.cluster_id,
        role: peer.role,
        node_id: peer.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem,
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

pub(crate) fn handle_issue_token(
    state: &ApiState,
    peer: PeerPrincipal,
    spec: JoinTokenSpec,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = spec.validate() {
        return error_response(err);
    }
    let ca = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let token = match JoinToken::generate(ca.ca_sha256_pin) {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    let now_ms = unix_now_ms();
    let record = JoinTokenRecord {
        token_id: token.token_id,
        secret_hash: token.secret_hash(),
        role: spec.role,
        node_hint: spec.node_hint.clone(),
        created_by: peer.node_id.clone(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(spec.ttl_secs.saturating_mul(1_000)),
        max_uses: spec.max_uses,
        used_count: 0,
        revoked: false,
    };
    let summary = record.summary();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id,
        actor_role: peer.role,
        action: "join_token_issue".into(),
        target: spec
            .node_hint
            .unwrap_or_else(|| format!("role:{}", spec.role.as_str())),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("max_uses={} ttl_secs={}", spec.max_uses, spec.ttl_secs),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::IssueJoinToken { record, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&IssuedJoinToken {
        token: token.encode().to_string(),
        summary,
    })
}

pub(crate) fn handle_list_tokens(state: &ApiState) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    match state.consensus.store().list_join_tokens() {
        Ok(tokens) => ok_json(&tokens),
        Err(err) => error_response(err),
    }
}

pub(crate) fn handle_revoke_token(
    state: &ApiState,
    peer: PeerPrincipal,
    req: RevokeJoinTokenRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "join_token_revoke".into(),
        target: format!("{:02x?}", req.token_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: "join token revoked".into(),
    };
    let committed = match state.consensus.propose(ControllerCommand::RevokeJoinToken {
        token_id: req.token_id,
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "revoked": true }))
}

pub(crate) fn handle_list_audit(state: &ApiState, req: AuditListRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    match state.consensus.store().list_audit(req.after_seq, req.limit) {
        Ok((entries, head_seq, head_hash, has_more)) => ok_json(&AuditListReply {
            entries,
            head_seq,
            head_hash,
            has_more,
        }),
        Err(err) => error_response(err),
    }
}

pub(crate) fn handle_register_owner(
    state: &ApiState,
    peer: PeerPrincipal,
    owner: Owner,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = owner.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "owner_register".into(),
        target: owner.address.to_string(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("dataset={} epoch={}", owner.dataset, owner.epoch),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::RegisterOwner { owner, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "ok": true }))
}

pub(crate) fn handle_create_placement(
    state: &ApiState,
    peer: PeerPrincipal,
    placement: Placement,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = placement.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "placement_create".into(),
        target: format!(
            "dataset={}/shard={}",
            placement.owner.dataset, placement.shard
        ),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: placement.owner.address.to_string(),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::CreatePlacement { placement, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "ok": true }))
}

pub(crate) fn handle_authorize_placement(
    state: &ApiState,
    placement: Placement,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    match state.consensus.store().authorize_placement(&placement) {
        Ok(()) => ok_json(&serde_json::json!({ "authorized": true })),
        Err(err) => error_response(err),
    }
}
