//! HTTP/1.1 JSON-over-mTLS & SSE handlers for outbox events, hooks, DLQ, telemetry,
//! doctor/preflight, quotas, ILM, backup schedules, topology planning, and upgrade gates.

mod autorag;
mod branches;
mod mutations;
mod projections;
mod shield;

use crate::{
    api::{
        dispatch_with_roles, error_json, error_response, ok_json, ok_json_arcs,
        propose_error_response, require_roles, run_blocking,
    },
    consensus::ConsensusEngine,
    ops_telemetry,
    svc::ops as ops_svc,
};
use contracts::{
    controller::PeerRole,
    events::{CloudEvent, HookUpsertRequest, OutboxReplayRequest},
    ops::{ExternalAuthUpsertReq, IlmPolicy, SnapshotSchedule, TenantQuota},
};
use mutations::{
    handle_delete_hook, handle_events_sse, handle_rotate_scim_token, handle_upsert_external_auth,
    handle_upsert_hook, handle_upsert_ilm, handle_upsert_quota, handle_upsert_schedule,
};
use serde::Deserialize;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{
        HookDlqReplayRequest, HookIdRequest, OutboxListRequest, TelemetryQueryRequest,
        UpgradeTargetRequest,
    },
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
const OPS_CONSOLE_ONLY_ROLES: &[PeerRole] = &[PeerRole::Console];

#[derive(Debug, Default, Deserialize)]
struct HookTestRequest {
    hook_id: String,
    #[serde(default)]
    event: Option<CloudEvent>,
}

pub(crate) async fn handle_request(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let (route_path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (req.path.clone(), None),
    };
    let path = route_path.as_str();
    match path {
        "/v1/ctrl/events/outbox"
        | "/v1/ctrl/events/replay"
        | "/v1/events/stream"
        | "/v1/ctrl/events/stream" => {
            handle_events_routes(consensus, path, query.as_deref(), req).await
        }
        "/v1/ctrl/hooks/list"
        | "/v1/ctrl/hooks/upsert"
        | "/v1/ctrl/hooks/delete"
        | "/v1/ctrl/hooks/dlq/list"
        | "/v1/ctrl/hooks/dlq/replay"
        | "/v1/ctrl/hooks/test" => handle_hooks_routes(consensus, path, req).await,
        "/v1/ctrl/ops/telemetry"
        | "/v1/ctrl/ops/doctor"
        | "/v1/ctrl/ops/preflight"
        | "/v1/ctrl/ops/topology/plan"
        | "/v1/ctrl/ops/upgrade/plan"
        | "/v1/ctrl/ops/upgrade/verify"
        | "/v1/ctrl/ops/runtime-limits" => {
            handle_ops_diagnostics_routes(consensus, path, req).await
        }
        "/v1/ctrl/ops/quotas/upsert"
        | "/v1/ctrl/ops/quotas/list"
        | "/v1/ctrl/ops/ilm/upsert"
        | "/v1/ctrl/ops/ilm/list"
        | "/v1/ctrl/ops/backups/schedule/upsert"
        | "/v1/ctrl/ops/backups/schedule/list" => {
            handle_ops_policy_routes(consensus, path, req).await
        }
        "/v1/ctrl/ops/auth/get"
        | "/v1/ctrl/ops/auth/runtime"
        | "/v1/ctrl/ops/auth/upsert"
        | "/v1/ctrl/ops/auth/scim/rotate" => handle_ops_auth_routes(consensus, path, req).await,
        p if p.starts_with("/v1/ctrl/ops/autorag/") => {
            autorag::handle_autorag_request(consensus, p, req).await
        }
        p if p.starts_with("/v1/ctrl/ops/branches/") => {
            branches::handle_branch_request(consensus, p, req).await
        }
        p if p.starts_with("/v1/ctrl/ops/projections/") => {
            projections::handle_projection_request(consensus, p, req).await
        }
        p if p.starts_with("/v1/ctrl/ops/shield/") => {
            shield::handle_shield_request(consensus, p, req).await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

fn require_readable(
    consensus: &ConsensusEngine,
    req: &ControllerHttpRequest,
    roles: &[PeerRole],
) -> Result<(), ControllerHttpResponse> {
    require_roles(req.peer.as_ref(), roles)?;
    consensus
        .require_readable_quorum()
        .map(|_| ())
        .map_err(propose_error_response)
}

async fn handle_events_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    query: Option<&str>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/events/outbox" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxListRequest =
                match transport::http_json::parse_optional_json_body(&req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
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
                Ok(events) => ok_json_arcs(&events),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/events/replay" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxReplayRequest =
                match transport::http_json::parse_optional_json_body(&req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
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
                    .ephemeral()
                    .hooks()
                    .dispatch_outbox_records(consensus, &records, body.hook_id.as_deref())
                    .await
            {
                return error_response(err);
            }
            ok_json_arcs(&records)
        }
        "/v1/events/stream" | "/v1/ctrl/events/stream" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            handle_events_sse(consensus, query, &req.body).await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn handle_hooks_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/hooks/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            match consensus.store().list_hooks() {
                Ok(hooks) => ok_json(&hooks),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "hook upsert worker failed",
                move |peer, body: HookUpsertRequest| handle_upsert_hook(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/hooks/delete" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "hook delete worker failed",
                move |peer, body: HookIdRequest| handle_delete_hook(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/hooks/dlq/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            match consensus.store().list_hook_dlq() {
                Ok(entries) => ok_json_arcs(&entries),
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
            let body: HookDlqReplayRequest = match transport::http_json::parse_json_body(&req.body)
            {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            match consensus
                .ephemeral()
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
            let body: HookTestRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let check = HookIdRequest {
                hook_id: body.hook_id.clone(),
            };
            if let Err(err) = check.validate() {
                return error_response(err);
            }
            match consensus
                .ephemeral()
                .hooks()
                .test_hook(consensus, &body.hook_id, body.event)
                .await
            {
                Ok(record) => ok_json(&record),
                Err(err) => error_response(err),
            }
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn handle_ops_diagnostics_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/telemetry" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_READ_ROLES) {
                return resp;
            }
            let body: TelemetryQueryRequest =
                match transport::http_json::parse_optional_json_body(&req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match ops_telemetry::build_cluster_telemetry(consensus, body.window) {
                Ok(summary) => ok_json(&summary),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/doctor" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            let consensus = consensus.clone();
            run_blocking(
                "doctor worker failed",
                move || match ops_svc::build_doctor_report(&consensus) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/ops/preflight" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            let consensus = consensus.clone();
            run_blocking(
                "preflight worker failed",
                move || match ops_svc::build_preflight_report(&consensus) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/ops/topology/plan" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES) {
                return resp;
            }
            match ops_svc::build_topology_plan(consensus) {
                Ok(plan) => ok_json(&plan),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/upgrade/plan" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: UpgradeTargetRequest = match transport::http_json::parse_json_body(&req.body)
            {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_readable_quorum() {
                return propose_error_response(err);
            }
            match ops_svc::build_upgrade_plan(consensus, &body.target_version) {
                Ok(plan) => ok_json(&plan),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/upgrade/verify" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "upgrade verify worker failed",
                move |peer, body: UpgradeTargetRequest| {
                    if let Err(err) = body.validate() {
                        return error_response(err);
                    }
                    match ops_svc::verify_and_activate_upgrade(
                        &consensus,
                        &peer,
                        &body.target_version,
                    ) {
                        Ok(report) => ok_json(&report),
                        Err(err) => propose_error_response(err),
                    }
                },
            )
            .await
        }
        "/v1/ctrl/ops/runtime-limits" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES) {
                return resp;
            }
            ok_json(&consensus.store().runtime_limits())
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn handle_ops_policy_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/quotas/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "quota upsert worker failed",
                move |peer, body: TenantQuota| handle_upsert_quota(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/quotas/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES) {
                return resp;
            }
            match consensus.store().list_tenant_quotas() {
                Ok(quotas) => ok_json_arcs(&quotas),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/ilm/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "ilm upsert worker failed",
                move |peer, body: IlmPolicy| handle_upsert_ilm(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/ilm/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES) {
                return resp;
            }
            match consensus.store().list_ilm_policies() {
                Ok(policies) => ok_json_arcs(&policies),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/backups/schedule/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "backup schedule upsert worker failed",
                move |peer, body: SnapshotSchedule| handle_upsert_schedule(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/backups/schedule/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES) {
                return resp;
            }
            match consensus.store().list_snapshot_schedules() {
                Ok(schedules) => ok_json_arcs(&schedules),
                Err(err) => error_response(err),
            }
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn handle_ops_auth_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/auth/get" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES) {
                return resp;
            }
            ok_json(&consensus.store().external_auth_config())
        }
        "/v1/ctrl/ops/auth/runtime" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_CONSOLE_ONLY_ROLES) {
                return resp;
            }
            ok_json(&consensus.store().external_auth_runtime_config())
        }
        "/v1/ctrl/ops/auth/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "external auth upsert worker failed",
                move |peer, body: ExternalAuthUpsertReq| {
                    handle_upsert_external_auth(&consensus, peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/ops/auth/scim/rotate" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "scim token rotate worker failed",
                move |peer, _: serde_json::Value| handle_rotate_scim_token(&consensus, peer),
            )
            .await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}
