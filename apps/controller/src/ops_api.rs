//! HTTP/1.1 JSON-over-mTLS & SSE handlers for outbox events, hooks, DLQ, telemetry,
//! doctor/preflight, quotas, ILM, backup schedules, topology planning, and upgrade gates.

use crate::{
    api::{error_json, error_response, ok_json, parse_json, propose_error_response, require_roles},
    audit::AuditInput,
    consensus::ConsensusEngine,
    ops_ctrl,
    store::{ControllerCommand, StoredHookConfig},
};
use contracts::{
    controller::PeerRole,
    events::{CloudEvent, HookUpsertRequest, OutboxEventRecord, OutboxReplayRequest},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{
        HookDlqReplayRequest, HookIdRequest, OutboxListRequest, TelemetryQueryRequest,
        UpgradeTargetRequest,
    },
    pki::{PeerPrincipal, unix_now_ms},
};

const OPS_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::CsiController,
];

const OPS_ADMIN_ROLES: &[PeerRole] = &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin];

#[derive(Debug, Default, Deserialize)]
struct HookTestRequest {
    hook_id: String,
    #[serde(default)]
    event: Option<CloudEvent>,
}

#[derive(Debug, Default, Deserialize)]
struct SseStreamRequest {
    #[serde(default)]
    since_seq: u64,
    #[serde(default)]
    wait_ms: u64,
}

pub(crate) async fn handle_request(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let (route_path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };
    match route_path {
        "/v1/ctrl/events/outbox" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxListRequest = if req.body.is_empty() {
                OutboxListRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus
                .store()
                .list_outbox_events(body.since_seq, body.limit)
            {
                Ok(events) => ok_json(&events),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/events/replay" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxReplayRequest = if req.body.is_empty() {
                OutboxReplayRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            let records =
                match consensus
                    .store()
                    .replay_outbox_events(body.from_seq, body.to_seq, body.limit)
                {
                    Ok(recs) => recs,
                    Err(err) => return error_response(err),
                };
            if body.hook_id.is_some()
                && consensus.is_leader()
                && let Err(err) = consensus
                    .hooks()
                    .dispatch_outbox_records(consensus, &records, body.hook_id.as_deref())
                    .await
            {
                return error_response(err);
            }
            ok_json(&records)
        }
        "/v1/events/stream" | "/v1/ctrl/events/stream" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            handle_events_sse(consensus, query, &req.body).await
        }
        "/v1/ctrl/hooks/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus.store().list_hooks() {
                Ok(hooks) => ok_json(&hooks),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/upsert" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: HookUpsertRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_upsert_hook(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "hook upsert worker failed"))
        }
        "/v1/ctrl/hooks/delete" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: HookIdRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_delete_hook(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "hook delete worker failed"))
        }
        "/v1/ctrl/hooks/dlq/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus.store().list_hook_dlq() {
                Ok(entries) => ok_json(&entries),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/dlq/replay" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let body: HookDlqReplayRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            match consensus
                .hooks()
                .replay_dlq(consensus, &body.entry_id)
                .await
            {
                Ok(record) => ok_json(&record),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/test" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let body: HookTestRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let check = HookIdRequest {
                hook_id: body.hook_id.clone(),
            };
            if let Err(err) = check.validate() {
                return error_response(err);
            }
            match consensus
                .hooks()
                .test_hook(consensus, &body.hook_id, body.event)
                .await
            {
                Ok(record) => ok_json(&record),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/telemetry" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            let body: TelemetryQueryRequest = if req.body.is_empty() {
                TelemetryQueryRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match ops_ctrl::build_cluster_telemetry(consensus, body.window) {
                Ok(summary) => ok_json(&summary),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/doctor" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || match ops_ctrl::build_doctor_report(&consensus) {
                Ok(report) => ok_json(&report),
                Err(err) => error_response(err),
            })
            .await
            .unwrap_or_else(|_| error_json(500, "doctor worker failed"))
        }
        "/v1/ctrl/ops/preflight" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || {
                match ops_ctrl::build_preflight_report(&consensus) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                }
            })
            .await
            .unwrap_or_else(|_| error_json(500, "preflight worker failed"))
        }
        "/v1/ctrl/ops/quotas/upsert" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: TenantQuota = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_upsert_quota(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "quota upsert worker failed"))
        }
        "/v1/ctrl/ops/quotas/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus.store().list_tenant_quotas() {
                Ok(quotas) => ok_json(&quotas),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/ilm/upsert" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: IlmPolicy = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_upsert_ilm(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "ilm upsert worker failed"))
        }
        "/v1/ctrl/ops/ilm/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus.store().list_ilm_policies() {
                Ok(policies) => ok_json(&policies),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/backups/schedule/upsert" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: SnapshotSchedule = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_upsert_schedule(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "backup schedule upsert worker failed"))
        }
        "/v1/ctrl/ops/backups/schedule/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match consensus.store().list_snapshot_schedules() {
                Ok(schedules) => ok_json(&schedules),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/topology/plan" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match ops_ctrl::build_topology_plan(consensus) {
                Ok(plan) => ok_json(&plan),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/upgrade/plan" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: UpgradeTargetRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match ops_ctrl::build_upgrade_plan(consensus, &body.target_version) {
                Ok(plan) => ok_json(&plan),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/upgrade/verify" => {
            let peer = match require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: UpgradeTargetRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || {
                match ops_ctrl::verify_and_activate_upgrade(&consensus, &peer, &body.target_version)
                {
                    Ok(report) => ok_json(&report),
                    Err(err) => propose_error_response(err),
                }
            })
            .await
            .unwrap_or_else(|_| error_json(500, "upgrade verify worker failed"))
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn handle_events_sse(
    consensus: &Arc<ConsensusEngine>,
    query: Option<&str>,
    body: &[u8],
) -> ControllerHttpResponse {
    let mut params = if body.is_empty() {
        SseStreamRequest::default()
    } else {
        serde_json::from_slice(body).unwrap_or_default()
    };
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "since_seq" {
                    if let Ok(seq) = v.parse::<u64>() {
                        params.since_seq = seq;
                    }
                } else if k == "wait_ms"
                    && let Ok(ms) = v.parse::<u64>()
                {
                    params.wait_ms = ms;
                }
            }
        }
    }
    let mut rx = consensus.store().subscribe_outbox();
    let mut records = consensus
        .store()
        .list_outbox_events(params.since_seq, 256)
        .unwrap_or_default();

    if records.is_empty() && params.wait_ms > 0 {
        let wait = Duration::from_millis(params.wait_ms.min(15_000));
        if let Ok(Ok(evt)) = tokio::time::timeout(wait, rx.recv()).await
            && evt.seq > params.since_seq
        {
            records.push(evt);
        }
    }

    ControllerHttpResponse {
        status: 200,
        content_type: "text/event-stream",
        body: format_sse_stream(&records, true),
        leader_hint: None,
    }
}

/// Format [`OutboxEventRecord`]s as an RFC/WHATWG Server-Sent Events (`text/event-stream`) payload.
pub fn format_sse_stream(records: &[OutboxEventRecord], include_keepalive: bool) -> Vec<u8> {
    let mut out = String::new();
    for rec in records {
        if let Ok(json) = rec.event.to_json() {
            out.push_str(&format!(
                "id: {}\nevent: {}\ndata: {}\n\n",
                rec.seq, rec.event.event_type, json
            ));
        }
    }
    if include_keepalive {
        out.push_str(": keepalive\n\n");
    }
    out.into_bytes()
}

fn handle_upsert_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookUpsertRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let stored = StoredHookConfig::from_upsert(&req);
    let masked = stored.to_masked_config();
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "hook_upsert".into(),
        target: stored.id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("preset={} enabled={}", stored.preset, stored.enabled),
    };
    let committed = match consensus.propose(ControllerCommand::UpsertHook {
        hook: stored,
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    let _ = consensus.hooks().sync_from_store(consensus.store());
    ok_json(&masked)
}

fn handle_delete_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookIdRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "hook_delete".into(),
        target: req.hook_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: "deleted webhook configuration".into(),
    };
    let committed = match consensus.propose(ControllerCommand::DeleteHook {
        hook_id: req.hook_id.clone(),
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    let _ = consensus.hooks().sync_from_store(consensus.store());
    ok_json(&serde_json::json!({ "deleted": true, "hook_id": req.hook_id }))
}

fn handle_upsert_quota(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    quota: TenantQuota,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = quota.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "quota_upsert".into(),
        target: quota.tenant_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("soft={} hard={}", quota.soft_bytes, quota.hard_bytes),
    };
    let committed = match consensus.propose(ControllerCommand::UpsertTenantQuota {
        quota: quota.clone(),
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&quota)
}

fn handle_upsert_ilm(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    mut policy: IlmPolicy,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = policy.validate() {
        return error_response(err);
    }
    let now_ms = unix_now_ms();
    if policy.updated_at_ms == 0 {
        policy.updated_at_ms = now_ms;
    }
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id,
        actor_role: peer.role,
        action: "ilm_policy_upsert".into(),
        target: policy.policy_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("dataset={} rules={}", policy.dataset, policy.rules.len()),
    };
    let committed = match consensus.propose(ControllerCommand::UpsertIlmPolicy {
        policy: policy.clone(),
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&policy)
}

fn handle_upsert_schedule(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    schedule: SnapshotSchedule,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = schedule.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "backup_schedule_upsert".into(),
        target: schedule.schedule_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "dataset={} interval_secs={}",
            schedule.dataset, schedule.interval_secs
        ),
    };
    let committed = match consensus.propose(ControllerCommand::UpsertSnapshotSchedule {
        schedule: schedule.clone(),
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&schedule)
}
