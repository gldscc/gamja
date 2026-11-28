use super::{
    RouterState,
    codec::{parse_json, parse_query, to_val},
    user_routes::UserHttpAuth,
};
use crate::{projection_ops::parse_create_projection_payload, user_ops::ApiResult};
use contracts::unified_view::{DeleteProjectionReq, ProjectionId};
use model::Error;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteProjectionBody {
    projection_id: ProjectionId,
}

fn parse_delete_id(path: &str, prefix: &str, body_bytes: &[u8]) -> model::Result<ProjectionId> {
    if let Some(rest) = path.strip_prefix(prefix)
        && let Some(raw_id) = rest.strip_suffix("/delete")
        && !raw_id.is_empty()
    {
        return ProjectionId::parse(raw_id);
    }
    if path == format!("{prefix}delete") {
        let body: DeleteProjectionBody = parse_json(body_bytes)?;
        return Ok(body.projection_id);
    }
    Err(Error::NotFound)
}

impl RouterState {
    pub(super) async fn handle_admin_projections(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> model::Result<serde_json::Value> {
        let projections = self.user_ops.projection_catalog();
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/projections") => {
                let params = parse_query(query);
                let source_kind = params
                    .get("source_kind")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let list = projections.list_projections(source_kind)?;
                Ok(serde_json::json!({ "projections": list }))
            }
            (
                false,
                true,
                "/console/api/admin/projections" | "/console/api/admin/projections/create",
            ) => {
                let (req, _) = parse_create_projection_payload(body_bytes, principal)?;
                let created = projections.create_projection(&req, principal)?;
                to_val(created)
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/projections/") && p.ends_with("/delete") =>
            {
                let projection_id =
                    parse_delete_id(p, "/console/api/admin/projections/", body_bytes)?;
                projections.delete_projection(&DeleteProjectionReq {
                    projection_id: projection_id.clone(),
                })?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "projection_id": projection_id,
                }))
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_user_projections(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/user/projections") => {
                let params = parse_query(query);
                let source_kind = params
                    .get("source_kind")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let list = self
                    .user_ops
                    .user_list_projections(auth, source_kind)
                    .await?;
                Ok(serde_json::json!({ "projections": list }))
            }
            (
                false,
                true,
                "/console/api/user/projections" | "/console/api/user/projections/create",
            ) => {
                let (req, explicit_rbac) =
                    parse_create_projection_payload(body_bytes, &auth.principal)?;
                Ok(to_val(
                    self.user_ops
                        .user_create_projection(auth, req, explicit_rbac)
                        .await?,
                )?)
            }
            (false, true, p)
                if p.starts_with("/console/api/user/projections/") && p.ends_with("/delete") =>
            {
                let projection_id =
                    parse_delete_id(p, "/console/api/user/projections/", body_bytes)?;
                self.user_ops
                    .user_delete_projection(auth, &projection_id)
                    .await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "projection_id": projection_id,
                }))
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
