use super::{
    RouterState,
    codec::{parse_json, parse_optional_json, parse_query, to_val},
    user_routes::UserHttpAuth,
};
use crate::{
    autorag_ops::{parse_upsert_autorag_payload, validate_policy_id},
    user_ops::ApiResult,
};
use model::Error;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteAutoRagBody {
    policy_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayAutoRagDlqBody {
    #[serde(default)]
    entry_id: Option<String>,
}

fn parse_delete_policy_id(path: &str, prefix: &str, body_bytes: &[u8]) -> model::Result<String> {
    if let Some(rest) = path.strip_prefix(prefix)
        && let Some(raw_id) = rest.strip_suffix("/delete")
        && !raw_id.is_empty()
    {
        validate_policy_id(raw_id)?;
        return Ok(raw_id.to_owned());
    }
    if path == format!("{prefix}delete") {
        let body: DeleteAutoRagBody = parse_json(body_bytes)?;
        validate_policy_id(&body.policy_id)?;
        return Ok(body.policy_id);
    }
    Err(Error::NotFound)
}

fn parse_dlq_replay_policy_id(path: &str, prefix: &str) -> model::Result<String> {
    if let Some(rest) = path.strip_prefix(prefix)
        && let Some(raw_id) = rest.strip_suffix("/dlq/replay")
        && !raw_id.is_empty()
    {
        validate_policy_id(raw_id)?;
        return Ok(raw_id.to_owned());
    }
    Err(Error::NotFound)
}

fn parse_dlq_get_policy_id(path: &str, prefix: &str) -> model::Result<String> {
    if let Some(rest) = path.strip_prefix(prefix)
        && let Some(raw_id) = rest.strip_suffix("/dlq")
        && !raw_id.is_empty()
    {
        validate_policy_id(raw_id)?;
        return Ok(raw_id.to_owned());
    }
    Err(Error::NotFound)
}

impl RouterState {
    pub(super) async fn handle_admin_autorag(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> model::Result<serde_json::Value> {
        let autorag = self.user_ops.autorag_catalog();
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/autorag") => {
                let params = parse_query(query);
                let bucket = params
                    .get("bucket")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let policy_id = params
                    .get("policy_id")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let policies = autorag.list_statuses(bucket, policy_id)?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, "/console/api/admin/autorag/dlq") => {
                let params = parse_query(query);
                let policy_id = params
                    .get("policy_id")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let entries = autorag.list_dlq(policy_id)?;
                Ok(serde_json::json!({ "entries": entries }))
            }
            (true, false, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq") =>
            {
                let policy_id = parse_dlq_get_policy_id(p, "/console/api/admin/autorag/")?;
                let status = autorag.get_status(&policy_id)?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": status.dlq_entries,
                }))
            }
            (true, false, p) if p.starts_with("/console/api/admin/autorag/") => {
                let policy_id = p.trim_start_matches("/console/api/admin/autorag/");
                validate_policy_id(policy_id)?;
                to_val(autorag.get_status(policy_id)?)
            }
            (
                false,
                true,
                "/console/api/admin/autorag"
                | "/console/api/admin/autorag/create"
                | "/console/api/admin/autorag/upsert",
            ) => {
                let req = parse_upsert_autorag_payload(body_bytes)?;
                to_val(autorag.upsert_policy(&req, principal)?)
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/delete") =>
            {
                let policy_id =
                    parse_delete_policy_id(p, "/console/api/admin/autorag/", body_bytes)?;
                autorag.delete_policy(&policy_id)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq/replay") =>
            {
                let policy_id = parse_dlq_replay_policy_id(p, "/console/api/admin/autorag/")?;
                let body: ReplayAutoRagDlqBody = parse_optional_json(body_bytes)?;
                to_val(autorag.replay_dlq(&policy_id, body.entry_id.as_deref())?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_user_autorag(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/user/autorag") => {
                let params = parse_query(query);
                let bucket = params
                    .get("bucket")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let policies = self.user_ops.user_list_autorag(auth, bucket).await?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/dlq") =>
            {
                let policy_id = parse_dlq_get_policy_id(p, "/console/api/user/autorag/")?;
                let entries = self
                    .user_ops
                    .user_list_autorag_dlq(auth, &policy_id)
                    .await?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": entries,
                }))
            }
            (true, false, p) if p.starts_with("/console/api/user/autorag/") => {
                let policy_id = p.trim_start_matches("/console/api/user/autorag/");
                validate_policy_id(policy_id)?;
                Ok(to_val(
                    self.user_ops
                        .user_get_autorag_status(auth, policy_id)
                        .await?,
                )?)
            }
            (
                false,
                true,
                "/console/api/user/autorag"
                | "/console/api/user/autorag/create"
                | "/console/api/user/autorag/upsert",
            ) => {
                let req = parse_upsert_autorag_payload(body_bytes)?;
                Ok(to_val(self.user_ops.user_upsert_autorag(auth, req).await?)?)
            }
            (false, true, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/delete") =>
            {
                let policy_id =
                    parse_delete_policy_id(p, "/console/api/user/autorag/", body_bytes)?;
                self.user_ops.user_delete_autorag(auth, &policy_id).await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            (false, true, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/dlq/replay") =>
            {
                let policy_id = parse_dlq_replay_policy_id(p, "/console/api/user/autorag/")?;
                let body: ReplayAutoRagDlqBody = parse_optional_json(body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .user_replay_autorag_dlq(auth, &policy_id, body.entry_id.as_deref())
                        .await?,
                )?)
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
