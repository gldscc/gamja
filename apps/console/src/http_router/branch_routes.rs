use super::{
    RouterState,
    codec::{parse_json, parse_query, to_val},
    user_routes::UserHttpAuth,
};
use crate::{branch_ops::parse_scope_query, user_ops::ApiResult};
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
    if let Some(raw) = params
        .get("ts_ms")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    {
        let ts = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("ts_ms must be an unsigned integer"))?;
        return Ok(AsOfPoint::TimestampMs(ts));
    }
    if let Some(raw) = params
        .get("generation")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    {
        let g = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("generation must be an unsigned integer"))?;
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
    let source = params
        .get("source")
        .or_else(|| params.get("source_branch"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument("diff requires source branch"))?;
    let target = params
        .get("target")
        .or_else(|| params.get("target_branch"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("main");
    let prefix_hex = params
        .get("prefix_hex")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let limit = params
        .get("limit")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| Error::InvalidArgument("diff limit must be an integer"))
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
                let req: CreateBranchReq = parse_json(body_bytes)?;
                let created = branches.create_branch(&req, principal)?;
                to_val(created)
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
                let req: DeleteBranchReq = parse_json(body_bytes)?;
                branches.delete_branch(&req)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "branch_id": req.branch_id,
                }))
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
                let entries = self.user_ops.user_diff_branches(auth, req.clone()).await?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": entries,
                }))
            }
            (false, true, "/console/api/user/branches/diff") => {
                let req: DiffBranchReq = parse_json(body_bytes)?;
                let entries = self.user_ops.user_diff_branches(auth, req.clone()).await?;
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
                self.user_ops.user_delete_branch(auth, req.clone()).await?;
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
