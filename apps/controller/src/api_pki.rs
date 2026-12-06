//! PKI enrollment/renewal, join tokens, audit listing, and placement authority handlers
//! separated from `api.rs` to keep every module compact.

use crate::{
    api::{
        ApiState, GuardedMutation, error_json, error_response,
        guarded_op::{GuardedOpInput, run_guarded_op_dedup},
        ok_json, ok_json_arcs, propose_error_response,
    },
    audit::AuditInput,
    ca::{self, CaRootRecord, IssuedCertRecord, JoinTokenRecord},
    consensus::ProposeError,
    store::ControllerCommand,
};
use contracts::controller::{
    AuditListReply, AuditListRequest, EnrollReply, EnrollRequest, IssuedJoinToken, JoinTokenSpec,
    JoinTokenSummary, RenewReply, RenewRequest, RevokeJoinTokenRequest, derive_join_token_id,
};
use model::Error;
use pki::{JoinToken, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerPrincipal, now_secs};
use transport::{ControllerHttpResponse, control::Owner, control::Placement};

fn enroll_reply_from_record(ca_root: &CaRootRecord, cert: &IssuedCertRecord) -> EnrollReply {
    EnrollReply {
        cluster_id: ca_root.cluster_id.clone(),
        role: cert.role,
        node_id: cert.node_id.clone(),
        serial: cert.serial,
        ca_cert_pem: ca_root.root_cert_pem.clone(),
        cert_pem: cert.cert_pem.clone(),
        issued_at_ms: cert.issued_at_ms,
        expires_at_ms: cert.expires_at_ms,
    }
}

fn load_idempotent_enroll_reply(
    store: &crate::store::ControllerStore,
    ca_root: &CaRootRecord,
    token_rec: &JoinTokenRecord,
    pubkey_hash: &[u8; 32],
    node_id: &str,
) -> std::result::Result<Option<EnrollReply>, ControllerHttpResponse> {
    let Some(existing) = token_rec.find_enrollment(pubkey_hash) else {
        return Ok(None);
    };
    if existing.node_id != node_id {
        return Err(error_response(Error::Conflict(
            "join token pubkey already enrolled for a different node_id".into(),
        )));
    }
    let cert = store
        .get_issued_cert(existing.serial)
        .map_err(error_response)?
        .ok_or_else(|| error_json(409, "join token already consumed"))?;
    if cert.revoked {
        return Err(error_json(401, "issued certificate has been revoked"));
    }
    if cert.cert_pem.is_empty() {
        return Err(error_json(409, "join token already consumed"));
    }
    Ok(Some(enroll_reply_from_record(ca_root, &cert)))
}

pub(crate) fn handle_enroll(state: &ApiState, req: EnrollRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let _sign_guard = state.ca_sign_lock.lock();
    let now_secs = now_secs();
    let now_ms = now_secs.saturating_mul(1_000);
    let store = state.consensus.store();

    let token_rec = match store.get_join_token(&req.token_id) {
        Ok(Some(rec)) => rec,
        Ok(None) => return error_json(401, "unknown join token"),
        Err(err) => return error_response(err),
    };
    if let Err(err) = ca::verify_enrollment_auth(&token_rec, &req, now_ms) {
        return error_response(err);
    }
    let ca_root = match store.get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let pubkey_hash = ca::pubkey_sha256(&req.pubkey_sec1);
    match load_idempotent_enroll_reply(store, &ca_root, &token_rec, &pubkey_hash, &req.node_id) {
        Ok(Some(reply)) => return ok_json(&reply),
        Ok(None) => {}
        Err(resp) => return resp,
    }
    if token_rec.summary.used_count >= token_rec.summary.max_uses {
        return error_response(Error::Conflict(
            "join token has already been consumed (one-time replay rejected)".into(),
        ));
    }
    let parsed_ips = match LeafCertSpec::parse_ip_sans(&req.ip_addrs) {
        Ok(ips) => ips,
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: ca_root.next_serial,
            role: token_rec.summary.role,
            node_id: &req.node_id,
            dns_names: &req.dns_names,
            ip_addrs: &parsed_ips,
            pubkey_sec1: &req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_secs,
        },
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: req.node_id.clone(),
        actor_role: token_rec.summary.role,
        action: "cert_enroll".into(),
        target: format!("{}:{}", token_rec.summary.role.as_str(), req.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state.consensus.propose(ControllerCommand::EnrollCert {
        token_id: req.token_id,
        now_ms,
        cert_record: Box::new(cert_record),
        audit: Box::new(audit),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    if let Ok(Some(updated_tok)) = store.get_join_token(&req.token_id)
        && let Ok(Some(reply)) =
            load_idempotent_enroll_reply(store, &ca_root, &updated_tok, &pubkey_hash, &req.node_id)
    {
        return ok_json(&reply);
    }

    ok_json(&EnrollReply {
        cluster_id: ca_root.cluster_id.clone(),
        role: token_rec.summary.role,
        node_id: req.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem.clone(),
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
    let _sign_guard = state.ca_sign_lock.lock();
    let now_secs = now_secs();
    let now_ms = now_secs.saturating_mul(1_000);

    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let parsed_ips = match LeafCertSpec::parse_ip_sans(&req.ip_addrs) {
        Ok(ips) => ips,
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: ca_root.next_serial,
            role: peer.role,
            node_id: &peer.node_id,
            dns_names: &req.dns_names,
            ip_addrs: &parsed_ips,
            pubkey_sec1: &req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_secs,
        },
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

    let committed = match state.consensus.propose(ControllerCommand::RenewCert {
        cert_record: Box::new(cert_record),
        audit: Box::new(audit),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&RenewReply {
        cluster_id: ca_root.cluster_id.clone(),
        role: peer.role,
        node_id: peer.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem.clone(),
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

pub(crate) fn handle_issue_token(
    state: &ApiState,
    peer: PeerPrincipal,
    spec: JoinTokenSpec,
    request_id: Option<String>,
) -> ControllerHttpResponse {
    run_guarded_op_dedup(
        GuardedOpInput {
            consensus: &state.consensus,
            peer: &peer,
            req: spec,
            request_id,
        },
        |s| s.validate(),
        |ctx, s| {
            let ca = ctx.consensus.store().get_ca_root()?.ok_or_else(|| {
                ProposeError::NoQuorum("controller Root CA is not initialized".into())
            })?;
            let mut token = JoinToken::generate(ca.ca_sha256_pin)?;
            if let Some(ref rid) = ctx.request_id {
                let det_id = derive_join_token_id(rid)?;
                if ctx.consensus.store().get_join_token(&det_id)?.is_some() {
                    return Err(ProposeError::Other(Error::Conflict(
                        "join token already issued for request_id".into(),
                    )));
                }
                token.token_id = det_id;
            }
            let summary = JoinTokenSummary {
                token_id: token.token_id,
                role: s.role,
                node_hint: s.node_hint.clone(),
                created_by: ctx.peer.node_id.clone(),
                created_at_ms: ctx.now_ms,
                expires_at_ms: ctx.now_ms.saturating_add(s.ttl_secs.saturating_mul(1_000)),
                max_uses: s.max_uses,
                used_count: 0,
                revoked: false,
            };
            let record = JoinTokenRecord {
                summary: summary.clone(),
                secret_hash: token.secret_hash(),
                enrollments: Vec::new(),
            };
            let target = s
                .node_hint
                .unwrap_or_else(|| format!("role:{}", s.role.as_str()));
            let audit = ctx.audit(
                "join_token_issue",
                target,
                format!("max_uses={} ttl_secs={}", s.max_uses, s.ttl_secs),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::IssueJoinToken {
                    record: Box::new(record),
                    audit: Box::new(audit),
                },
                IssuedJoinToken {
                    token: token.encode().to_string(),
                    summary,
                },
            )
            .without_reply_cache())
        },
        |_, _| {},
    )
}

pub(crate) fn handle_list_tokens(state: &ApiState) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    match state.consensus.store().list_join_tokens() {
        Ok(tokens) => ok_json_arcs(&tokens),
        Err(err) => error_response(err),
    }
}

pub(crate) fn handle_revoke_token(
    state: &ApiState,
    peer: PeerPrincipal,
    req: RevokeJoinTokenRequest,
    request_id: Option<String>,
) -> ControllerHttpResponse {
    run_guarded_op_dedup(
        GuardedOpInput {
            consensus: &state.consensus,
            peer: &peer,
            req,
            request_id,
        },
        |r| r.validate(),
        |ctx, r| {
            let audit = ctx.audit(
                "join_token_revoke",
                format!("{:02x?}", r.token_id),
                "join token revoked",
            );
            Ok(GuardedMutation::new(
                ControllerCommand::RevokeJoinToken {
                    token_id: r.token_id,
                    audit: Box::new(audit),
                },
                serde_json::json!({ "revoked": true }),
            ))
        },
        |_, _| {},
    )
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
    request_id: Option<String>,
) -> ControllerHttpResponse {
    run_guarded_op_dedup(
        GuardedOpInput {
            consensus: &state.consensus,
            peer: &peer,
            req: owner,
            request_id,
        },
        |o| o.validate(),
        |ctx, o| {
            let audit = ctx.audit(
                "owner_register",
                o.address.to_string(),
                format!("dataset={} epoch={}", o.dataset, o.epoch),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::RegisterOwner {
                    owner: Box::new(o),
                    audit: Box::new(audit),
                },
                serde_json::json!({ "ok": true }),
            ))
        },
        |_, _| {},
    )
}

pub(crate) fn handle_create_placement(
    state: &ApiState,
    peer: PeerPrincipal,
    placement: Placement,
    request_id: Option<String>,
) -> ControllerHttpResponse {
    run_guarded_op_dedup(
        GuardedOpInput {
            consensus: &state.consensus,
            peer: &peer,
            req: placement,
            request_id,
        },
        |p| p.validate(),
        |ctx, p| {
            let audit = ctx.audit(
                "placement_create",
                format!("dataset={}/shard={}", p.owner.dataset, p.shard),
                p.owner.address.to_string(),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::CreatePlacement {
                    placement: Box::new(p),
                    audit: Box::new(audit),
                },
                serde_json::json!({ "ok": true }),
            ))
        },
        |_, _| {},
    )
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
