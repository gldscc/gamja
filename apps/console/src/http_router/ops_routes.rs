use super::{
    RouterState,
    codec::{parse_json, parse_query, run_blocking, run_ops, to_val, validate_segment_id},
};
use crate::{
    autopilot_service::{AskRequest, RejectRequest, TicketIngestPayload},
    table_view::{
        ConsoleHybridSearchRequest, ConsoleMultiVecSearchRequest, execute_hybrid_search,
        execute_multivec_search,
    },
};
use contracts::ops::{IlmPolicy, RollupWindow, SnapshotSchedule, TenantQuota};
use model::{Error, Result};
use std::sync::Arc;

impl RouterState {
    pub(super) async fn handle_autopilot(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, path) {
            (false, true, "/console/api/autopilot/tickets") => {
                let payload: TicketIngestPayload = parse_json(body_bytes)?;
                self.autopilot.ingest_ticket(payload).await
            }
            (false, true, "/console/api/autopilot/ask") => {
                let ask: AskRequest = parse_json(body_bytes)?;
                self.autopilot.ask(ask).await
            }
            (true, false, "/console/api/autopilot/status") => {
                to_val(self.autopilot.status().await?)
            }
            (false, true, p) if p.starts_with("/console/api/autopilot/approvals/") => {
                let rest = p
                    .strip_prefix("/console/api/autopilot/approvals/")
                    .unwrap_or("");
                if let Some(id) = rest.strip_suffix("/approve") {
                    validate_segment_id(id)?;
                    self.autopilot.approve_card(id, principal).await
                } else if let Some(id) = rest.strip_suffix("/reject") {
                    validate_segment_id(id)?;
                    let rej: RejectRequest = if body_bytes.is_empty() {
                        RejectRequest::default()
                    } else {
                        parse_json(body_bytes)?
                    };
                    let reason = rej
                        .reason
                        .as_deref()
                        .unwrap_or("rejected by console operator");
                    self.autopilot.reject_card(id, principal, reason).await
                } else {
                    Err(Error::NotFound)
                }
            }
            _ => Err(Error::NotFound),
        }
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
