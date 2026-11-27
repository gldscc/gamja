use super::{
    RouterState,
    codec::{
        BoxBody, apply_security_headers, parse_json, parse_query, run_blocking, run_ops, to_val,
        validate_segment_id,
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
use http::{HeaderValue, Response};
use http_body_util::Full;
use model::{Error, Result};
use std::sync::Arc;

impl RouterState {
    pub(super) async fn handle_admin_auth(
        &self,
        is_get: bool,
        is_post: bool,
        is_put: bool,
        path: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, is_put, path) {
            (true, false, false, "/console/api/admin/auth/config") => {
                to_val(self.auth_ops.get_config().await?)
            }
            (false, false, true, "/console/api/admin/auth/config") => {
                let req: ExternalAuthUpsertReq = parse_json(body_bytes)?;
                to_val(self.auth_ops.upsert_config(req).await?)
            }
            (false, true, false, "/console/api/admin/auth/oidc/test") => {
                let req: OidcDiscoveryTestReq = parse_json(body_bytes)?;
                to_val(self.auth_ops.test_oidc_discovery(req).await?)
            }
            (false, true, false, "/console/api/admin/auth/scim/rotate") => {
                to_val(self.auth_ops.rotate_scim_token().await?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_autopilot(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        body_bytes: Bytes,
        principal: &str,
    ) -> Result<Response<BoxBody>> {
        let reply = self
            .autopilot
            .forward_route(is_get, is_post, path, body_bytes, principal)
            .await?;
        let mut resp = Response::new(BoxBody::new(Full::new(reply.body)));
        *resp.status_mut() = reply.status;
        resp.headers_mut()
            .insert(http::header::CONTENT_TYPE, reply.content_type);
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        apply_security_headers(&mut resp);
        Ok(resp)
    }

    pub(super) async fn handle_ops(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/ops/telemetry") => {
                let params = parse_query(query);
                let window = match params.get("window").map(String::as_str) {
                    Some("5m") => RollupWindow::FiveMin,
                    Some("1h") => RollupWindow::OneHour,
                    _ => RollupWindow::OneMin,
                };
                to_val(run_ops(&self.ops, move |ops| ops.telemetry(window)).await?)
            }
            (true, false, "/console/api/ops/doctor") => {
                to_val(run_ops(&self.ops, |ops| ops.doctor()).await?)
            }
            (true, false, "/console/api/ops/preflight") => {
                to_val(run_ops(&self.ops, |ops| ops.preflight()).await?)
            }
            (true, false, "/console/api/ops/quotas") => {
                let list = run_ops(&self.ops, |ops| ops.list_quotas()).await?;
                Ok(serde_json::json!({ "quotas": list }))
            }
            (false, true, "/console/api/ops/quotas") => {
                let q: TenantQuota = parse_json(body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_quota(q)).await?)
            }
            (true, false, "/console/api/ops/ilm") => {
                let list = run_ops(&self.ops, |ops| ops.list_ilm()).await?;
                Ok(serde_json::json!({ "policies": list }))
            }
            (false, true, "/console/api/ops/ilm") => {
                let p: IlmPolicy = parse_json(body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_ilm(p)).await?)
            }
            (true, false, "/console/api/ops/backups/schedules") => {
                let list = run_ops(&self.ops, |ops| ops.list_backup_schedules()).await?;
                Ok(serde_json::json!({ "schedules": list }))
            }
            (false, true, "/console/api/ops/backups/schedules") => {
                let s: SnapshotSchedule = parse_json(body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_backup_schedule(s)).await?)
            }
            (true, false, "/console/api/ops/erasure") => {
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
