use super::{
    AdminRouteCtx, AdminRouteMethod, RouterState,
    codec::{
        RouterBoxBody as BoxBody, bytes_response, parse_json, parse_query, run_blocking, run_ops,
        to_val, validate_segment_id,
    },
};
use crate::table_view::{
    ConsoleHybridSearchRequest, ConsoleMultiVecSearchRequest, execute_hybrid_search,
    execute_multivec_search,
};
use bytes::Bytes;
use contracts::ops::{
    ExternalAuthUpsertReq, IlmPolicy, OidcDiscoveryTestReq, RollupWindow, SnapshotSchedule,
    TenantQuota,
};
use http::Response;
use model::{Error, Result};
use std::sync::Arc;

impl RouterState {
    pub(super) async fn handle_admin_auth(
        &self,
        ctx: AdminRouteCtx<'_>,
    ) -> Result<serde_json::Value> {
        match (ctx.method, ctx.path) {
            (AdminRouteMethod::Get, "/console/api/admin/auth/config") => {
                to_val(self.auth_ops.get_config().await?)
            }
            (AdminRouteMethod::Put, "/console/api/admin/auth/config") => {
                let req: ExternalAuthUpsertReq = parse_json(ctx.body_bytes)?;
                to_val(self.auth_ops.upsert_config(req).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/auth/oidc/test") => {
                let req: OidcDiscoveryTestReq = parse_json(ctx.body_bytes)?;
                to_val(self.auth_ops.test_oidc_discovery(req).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/auth/scim/rotate") => {
                to_val(self.auth_ops.rotate_scim_token().await?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_autopilot(
        &self,
        method: AdminRouteMethod,
        path: &str,
        body_bytes: Bytes,
        principal: &str,
    ) -> Result<Response<BoxBody>> {
        let reply = self
            .autopilot
            .forward_route(
                method == AdminRouteMethod::Get,
                method == AdminRouteMethod::Post,
                path,
                body_bytes,
                principal,
            )
            .await?;
        Ok(bytes_response(reply.status, reply.content_type, reply.body))
    }

    pub(super) async fn handle_ops(&self, ctx: AdminRouteCtx<'_>) -> Result<serde_json::Value> {
        match (ctx.method, ctx.path) {
            (AdminRouteMethod::Get, "/console/api/ops/telemetry") => {
                let params = parse_query(ctx.query);
                let window = match params.get("window").map(String::as_str) {
                    Some("5m") => RollupWindow::FiveMin,
                    Some("1h") => RollupWindow::OneHour,
                    _ => RollupWindow::OneMin,
                };
                to_val(run_ops(&self.ops, move |ops| ops.telemetry(window)).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/doctor") => {
                to_val(run_ops(&self.ops, |ops| ops.doctor()).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/preflight") => {
                to_val(run_ops(&self.ops, |ops| ops.preflight()).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/quotas") => {
                let list = run_ops(&self.ops, |ops| ops.list_quotas()).await?;
                Ok(serde_json::json!({ "quotas": list }))
            }
            (AdminRouteMethod::Post, "/console/api/ops/quotas") => {
                let q: TenantQuota = parse_json(ctx.body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_quota(q)).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/ilm") => {
                let list = run_ops(&self.ops, |ops| ops.list_ilm()).await?;
                Ok(serde_json::json!({ "policies": list }))
            }
            (AdminRouteMethod::Post, "/console/api/ops/ilm") => {
                let p: IlmPolicy = parse_json(ctx.body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_ilm(p)).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/backups/schedules") => {
                let list = run_ops(&self.ops, |ops| ops.list_backup_schedules()).await?;
                Ok(serde_json::json!({ "schedules": list }))
            }
            (AdminRouteMethod::Post, "/console/api/ops/backups/schedules") => {
                let s: SnapshotSchedule = parse_json(ctx.body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_backup_schedule(s)).await?)
            }
            (AdminRouteMethod::Get, "/console/api/ops/erasure") => {
                to_val(run_ops(&self.ops, |ops| ops.erasure_summary()).await?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_table_search(
        &self,
        path: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        let rest = path
            .strip_prefix("/console/api/tables/")
            .ok_or(Error::NotFound)?;
        let provider = Arc::clone(self.ops.provider());
        if let Some(table_name) = rest.strip_suffix("/hybrid-search") {
            validate_segment_id(table_name)?;
            let table = table_name.to_owned();
            let req: ConsoleHybridSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_hybrid_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return to_val(resp);
        }
        if let Some(table_name) = rest.strip_suffix("/multivec-search") {
            validate_segment_id(table_name)?;
            let table = table_name.to_owned();
            let req: ConsoleMultiVecSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_multivec_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return to_val(resp);
        }
        Err(Error::NotFound)
    }
}
