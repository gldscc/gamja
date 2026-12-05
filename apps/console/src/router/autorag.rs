use super::{
    RouterState,
    codec::{parse_json, parse_optional_json, parse_query, query_param, to_val},
    user::UserHttpAuth,
};
use crate::{
    autorag_ops::parse_upsert_autorag_payload,
    user_ops::{ApiResult, UserOpsService},
};
use contracts::auto_rag::validate_policy_id;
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

fn upsert_admin_autorag(
    user_ops: &UserOpsService,
    body_bytes: &[u8],
    principal: &str,
) -> model::Result<serde_json::Value> {
    let req = parse_upsert_autorag_payload(body_bytes)?;
    let status = user_ops.autorag_catalog().upsert_policy(&req)?;
    if let Err(err) = user_ops.save_autorag_owner(&req.policy_id, principal) {
        model::log::error(
            "gamja-console",
            "autorag policy created upstream but failed to persist owner",
            &[
                model::log::Field::str("policy_id", &req.policy_id),
                model::log::Field::str("principal", principal),
                model::log::Field::display("error", &err),
            ],
        );
        return Err(Error::OutcomeUnknown(
            format!(
                "Auto-RAG policy '{}' created but ownership registration failed: {err}",
                req.policy_id
            )
            .into(),
        ));
    }
    to_val(status)
}

fn delete_admin_autorag(
    user_ops: &UserOpsService,
    path: &str,
    body_bytes: &[u8],
) -> model::Result<serde_json::Value> {
    let policy_id = parse_delete_policy_id(path, "/console/api/admin/autorag/", body_bytes)?;
    user_ops.autorag_catalog().delete_policy(&policy_id)?;
    if let Err(err) = user_ops.remove_autorag_owner(&policy_id) {
        model::log::warn(
            "gamja-console",
            "autorag policy deleted upstream but failed to remove owner record",
            &[
                model::log::Field::str("policy_id", &policy_id),
                model::log::Field::display("error", &err),
            ],
        );
    }
    Ok(serde_json::json!({
        "deleted": true,
        "policy_id": policy_id,
    }))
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
                let bucket = query_param(&params, "bucket");
                let policy_id = query_param(&params, "policy_id");
                let policies = autorag.list_statuses(bucket, policy_id)?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, "/console/api/admin/autorag/dlq") => {
                let params = parse_query(query);
                let policy_id = query_param(&params, "policy_id");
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
            ) => upsert_admin_autorag(&self.user_ops, body_bytes, principal),
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/delete") =>
            {
                delete_admin_autorag(&self.user_ops, p, body_bytes)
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
                let bucket = query_param(&params, "bucket");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        autorag_ops::{AutoRagCatalogService, InMemoryAutoRagBackend},
        shared::tests::TestStateStore,
        user_ops::tests::test_user_ops,
    };
    use std::sync::Arc;

    const SAMPLE_UPSERT_BODY: &[u8] =
        br#"{"policy_id":"rag-owner-test","source_bucket":"bucket-a","target_table":"docs_tbl"}"#;

    #[tokio::test]
    async fn admin_autorag_owner_persistence_failure_fails_closed_and_delete_tolerates_owner_error()
    {
        let mut failing_ops = test_user_ops(Some(Arc::new(TestStateStore::failing()))).await;
        failing_ops.autorag =
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));

        let err = upsert_admin_autorag(&failing_ops, SAMPLE_UPSERT_BODY, "admin").unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(ref msg) if msg.contains("rag-owner-test")),
            "expected Error::OutcomeUnknown when owner persistence fails, got {err:?}"
        );
        // Upstream policy was created; subsequent admin delete still succeeds even if owner cleanup fails.
        assert!(
            failing_ops
                .autorag_catalog()
                .get_status("rag-owner-test")
                .is_ok()
        );
        let deleted = delete_admin_autorag(
            &failing_ops,
            "/console/api/admin/autorag/rag-owner-test/delete",
            b"{}",
        )
        .unwrap();
        assert_eq!(deleted["deleted"], serde_json::json!(true));
        assert!(matches!(
            failing_ops.autorag_catalog().get_status("rag-owner-test"),
            Err(Error::NotFound)
        ));

        // Healthy user_state persists and cleans up owner metadata cleanly.
        let mut ok_ops = test_user_ops(Some(Arc::new(TestStateStore::mem()))).await;
        ok_ops.autorag =
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));
        let created = upsert_admin_autorag(&ok_ops, SAMPLE_UPSERT_BODY, "admin").unwrap();
        assert_eq!(
            created["policy"]["policy_id"],
            serde_json::json!("rag-owner-test")
        );
        assert_eq!(
            ok_ops
                .user_state
                .load_autorag_owners()
                .unwrap()
                .get("rag-owner-test")
                .map(String::as_str),
            Some("admin")
        );
        delete_admin_autorag(
            &ok_ops,
            "/console/api/admin/autorag/rag-owner-test/delete",
            b"{}",
        )
        .unwrap();
        assert!(ok_ops.user_state.load_autorag_owners().unwrap().is_empty());
    }
}
