use super::{
    RouterState,
    codec::{parse_json, parse_query, query_param, to_val},
    user::UserHttpAuth,
};
use crate::{
    branch_ops::parse_scope_query,
    user_ops::{ApiResult, UserOpsService},
};
use contracts::branch::{
    AsOfPoint, BranchId, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
};
use model::Error;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAsOfBody {
    #[serde(default)]
    as_of: Option<AsOfPoint>,
    #[serde(default)]
    ts_ms: Option<u64>,
    #[serde(default)]
    generation: Option<u64>,
}

fn parse_as_of_from_query(params: &BTreeMap<String, String>) -> model::Result<AsOfPoint> {
    if let Some(raw) = query_param(params, "ts_ms") {
        let ts = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("ts_ms must be an unsigned integer".into()))?;
        return Ok(AsOfPoint::TimestampMs(ts));
    }
    if let Some(raw) = query_param(params, "generation") {
        let g = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("generation must be an unsigned integer".into()))?;
        return Ok(AsOfPoint::Generation(g));
    }
    Ok(AsOfPoint::Latest)
}

fn parse_as_of_from_body(body_bytes: &[u8]) -> model::Result<AsOfPoint> {
    if body_bytes.is_empty() {
        return Ok(AsOfPoint::Latest);
    }
    let body: ResolveAsOfBody = parse_json(body_bytes)?;
    if let Some(pt) = body.as_of {
        return Ok(pt);
    }
    if let Some(ts) = body.ts_ms {
        return Ok(AsOfPoint::TimestampMs(ts));
    }
    if let Some(g) = body.generation {
        return Ok(AsOfPoint::Generation(g));
    }
    Ok(AsOfPoint::Latest)
}

fn parse_diff_from_query(params: &BTreeMap<String, String>) -> model::Result<DiffBranchReq> {
    let source = query_param(params, "source")
        .or_else(|| query_param(params, "source_branch"))
        .ok_or(Error::InvalidArgument("diff requires source branch".into()))?;
    let target = query_param(params, "target")
        .or_else(|| query_param(params, "target_branch"))
        .unwrap_or("main");
    let prefix_hex = query_param(params, "prefix_hex").map(str::to_owned);
    let limit = query_param(params, "limit")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| Error::InvalidArgument("diff limit must be an integer".into()))
        })
        .transpose()?;
    let req = DiffBranchReq {
        source_branch: BranchId::parse(source)?,
        target_branch: BranchId::parse(target)?,
        prefix_hex,
        limit,
    };
    req.validate()?;
    Ok(req)
}

fn create_admin_branch(
    user_ops: &UserOpsService,
    body_bytes: &[u8],
    principal: &str,
) -> model::Result<serde_json::Value> {
    let req: CreateBranchReq = parse_json(body_bytes)?;
    let created = user_ops.branch_catalog().create_branch(&req)?;
    if let Err(err) = user_ops.save_branch_owner(&created.branch_id, principal) {
        model::log::error(
            "gamja-console",
            "branch created upstream but failed to persist owner",
            &[
                model::log::Field::display("branch_id", &created.branch_id),
                model::log::Field::str("principal", principal),
                model::log::Field::display("error", &err),
            ],
        );
        return Err(Error::OutcomeUnknown(
            format!(
                "branch '{}' created but ownership registration failed: {err}",
                created.branch_id
            )
            .into(),
        ));
    }
    to_val(created)
}

fn delete_admin_branch(
    user_ops: &UserOpsService,
    body_bytes: &[u8],
) -> model::Result<serde_json::Value> {
    let req: DeleteBranchReq = parse_json(body_bytes)?;
    user_ops.branch_catalog().delete_branch(&req)?;
    if let Err(err) = user_ops.remove_branch_owner(&req.branch_id) {
        model::log::warn(
            "gamja-console",
            "branch deleted upstream but failed to remove owner record",
            &[
                model::log::Field::display("branch_id", &req.branch_id),
                model::log::Field::display("error", &err),
            ],
        );
    }
    Ok(serde_json::json!({
        "deleted": true,
        "branch_id": req.branch_id,
    }))
}

impl RouterState {
    pub(super) async fn handle_admin_branches(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> model::Result<serde_json::Value> {
        let branches = self.user_ops.branch_catalog();
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/branches") => {
                let params = parse_query(query);
                let scope = parse_scope_query(&params)?;
                let list = branches.list_branches(scope.as_ref())?;
                Ok(serde_json::json!({ "branches": list }))
            }
            (false, true, "/console/api/admin/branches") => {
                create_admin_branch(&self.user_ops, body_bytes, principal)
            }
            (true, false, "/console/api/admin/branches/diff") => {
                let params = parse_query(query);
                let req = parse_diff_from_query(&params)?;
                let entries = branches.diff_branches(&req)?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": entries,
                }))
            }
            (false, true, "/console/api/admin/branches/diff") => {
                let req: DiffBranchReq = parse_json(body_bytes)?;
                let entries = branches.diff_branches(&req)?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": entries,
                }))
            }
            (false, true, "/console/api/admin/branches/merge") => {
                let req: MergeBranchReq = parse_json(body_bytes)?;
                to_val(branches.merge_branch(&req)?)
            }
            (false, true, "/console/api/admin/branches/delete") => {
                delete_admin_branch(&self.user_ops, body_bytes)
            }
            (true, false, "/console/api/admin/branches/resolve-as-of") => {
                let params = parse_query(query);
                let pt = parse_as_of_from_query(&params)?;
                let generation = branches.resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            (false, true, "/console/api/admin/branches/resolve-as-of") => {
                let pt = parse_as_of_from_body(body_bytes)?;
                let generation = branches.resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_user_branches(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/user/branches") => {
                let params = parse_query(query);
                let scope = parse_scope_query(&params)?;
                let list = self
                    .user_ops
                    .user_list_branches(auth, scope.as_ref())
                    .await?;
                Ok(serde_json::json!({ "branches": list }))
            }
            (false, true, "/console/api/user/branches") => {
                let req: CreateBranchReq = parse_json(body_bytes)?;
                Ok(to_val(self.user_ops.user_create_branch(auth, req).await?)?)
            }
            (true, false, "/console/api/user/branches/diff") => {
                let params = parse_query(query);
                let req = parse_diff_from_query(&params)?;
                let entries = self.user_ops.user_diff_branches(auth, &req).await?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": entries,
                }))
            }
            (false, true, "/console/api/user/branches/diff") => {
                let req: DiffBranchReq = parse_json(body_bytes)?;
                let entries = self.user_ops.user_diff_branches(auth, &req).await?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": entries,
                }))
            }
            (false, true, "/console/api/user/branches/merge") => {
                let req: MergeBranchReq = parse_json(body_bytes)?;
                Ok(to_val(self.user_ops.user_merge_branch(auth, req).await?)?)
            }
            (false, true, "/console/api/user/branches/delete") => {
                let req: DeleteBranchReq = parse_json(body_bytes)?;
                self.user_ops.user_delete_branch(auth, &req).await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "branch_id": req.branch_id,
                }))
            }
            (true, false, "/console/api/user/branches/resolve-as-of") => {
                let params = parse_query(query);
                let pt = parse_as_of_from_query(&params)?;
                let generation = self.user_ops.branch_catalog().resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            (false, true, "/console/api/user/branches/resolve-as-of") => {
                let pt = parse_as_of_from_body(body_bytes)?;
                let generation = self.user_ops.branch_catalog().resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        branch_ops::{BranchCatalogService, InMemoryBranchBackend},
        shared::tests::{test_failing_write_tables, test_tables},
        user_ops::tests::test_user_ops,
    };
    use std::sync::Arc;

    const SAMPLE_CREATE_BODY: &[u8] =
        br#"{"branch_id":"admin/owner-err","scope":{"kind":"namespace","target":"global"}}"#;
    const SAMPLE_DELETE_BODY: &[u8] = br#"{"branch_id":"admin/owner-err"}"#;

    #[tokio::test]
    async fn admin_branch_owner_persistence_failure_fails_closed_and_delete_tolerates_owner_error()
    {
        let mut failing_ops = test_user_ops(Some(test_failing_write_tables())).await;
        failing_ops.branches =
            BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));

        let err = create_admin_branch(&failing_ops, SAMPLE_CREATE_BODY, "admin").unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(ref msg) if msg.contains("admin/owner-err")),
            "expected Error::OutcomeUnknown when branch owner persistence fails, got {err:?}"
        );
        let branch_id = BranchId::parse("admin/owner-err").unwrap();
        assert!(failing_ops.branch_catalog().get_branch(&branch_id).is_ok());

        let deleted = delete_admin_branch(&failing_ops, SAMPLE_DELETE_BODY).unwrap();
        assert_eq!(deleted["deleted"], serde_json::json!(true));
        assert!(matches!(
            failing_ops.branch_catalog().get_branch(&branch_id),
            Err(Error::NotFound)
        ));

        // Healthy user_state persists and cleans up branch owner metadata cleanly.
        let mut ok_ops = test_user_ops(Some(test_tables())).await;
        ok_ops.branches =
            BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));
        let created = create_admin_branch(&ok_ops, SAMPLE_CREATE_BODY, "admin").unwrap();
        assert_eq!(created["branch_id"], serde_json::json!("admin/owner-err"));
        assert_eq!(
            ok_ops
                .user_state
                .load_branch_owners()
                .unwrap()
                .get("admin/owner-err")
                .map(String::as_str),
            Some("admin")
        );
        delete_admin_branch(&ok_ops, SAMPLE_DELETE_BODY).unwrap();
        assert!(ok_ops.user_state.load_branch_owners().unwrap().is_empty());
    }
}
