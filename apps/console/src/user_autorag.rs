#![forbid(unsafe_code)]
//! Tenant-scoped User Space Auto-RAG policy ACLs and operations for `gamja-console`.
//!
//! Enforces fail-closed caller ACLs on BOTH `source_bucket` AND `target_table`
//! (denying cross-tenant access with `403 Forbidden`), and ALWAYS masks `api_key`.

use crate::{
    autorag_ops::{AutoRagCatalogService, AutoRagReplayReply, validate_policy_id},
    http_router::user_routes::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::auto_rag::{AutoRagDlqEntry, AutoRagStatusReply, CreateAutoRagPolicyReq};

impl UserOpsService {
    pub(crate) fn autorag_catalog(&self) -> &AutoRagCatalogService {
        &self.autorag
    }

    /// Fail-closed authorization check verifying the caller can access BOTH
    /// `source_bucket` (`s3:ListBucket` + `s3:GetObject` under `prefix_filter`)
    /// AND `target_table` (`put` on mutations, `query` on reads).
    pub(crate) async fn authorize_autorag_resources(
        &self,
        auth: &UserHttpAuth,
        source_bucket: &str,
        prefix_filter: &str,
        target_table: &str,
        write: bool,
    ) -> ApiResult<()> {
        let list_ok = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:ListBucket",
                &format!("arn:aws:s3:::{source_bucket}"),
            )
            .await?;
        if !list_ok {
            return Err(UserApiError::Forbidden(
                "Auto-RAG source bucket access denied by RBAC",
            ));
        }

        let trimmed_prefix = prefix_filter.trim_start_matches('/');
        let obj_resource = format!("arn:aws:s3:::{source_bucket}/{trimmed_prefix}*");
        let get_ok = self
            .authority
            .authorize_session(&auth.cookie, "s3:GetObject", &obj_resource)
            .await?;
        if !get_ok {
            return Err(UserApiError::Forbidden(
                "Auto-RAG source object prefix access denied by RBAC",
            ));
        }

        let table_action = if write { "put" } else { "query" };
        self.authorize_table(auth, target_table, table_action)
            .await?;
        Ok(())
    }

    pub async fn user_list_autorag(
        &self,
        auth: &UserHttpAuth,
        bucket: Option<&str>,
    ) -> ApiResult<Vec<AutoRagStatusReply>> {
        let records = self.autorag.list_records()?;
        let mut out = Vec::new();
        for rec in records {
            if let Some(b) = bucket
                && rec.policy.source_bucket != b
            {
                continue;
            }
            if !auth.is_admin && rec.owner != auth.principal {
                continue;
            }
            if self
                .authorize_autorag_resources(
                    auth,
                    &rec.policy.source_bucket,
                    &rec.policy.prefix_filter,
                    &rec.policy.target_table,
                    false,
                )
                .await
                .is_ok()
            {
                out.push(rec.to_masked_reply());
            }
        }
        Ok(out)
    }

    pub async fn user_get_autorag_status(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
    ) -> ApiResult<AutoRagStatusReply> {
        let rec = self.autorag.get_record(policy_id)?;
        if !auth.is_admin && rec.owner != auth.principal {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG policy access denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &rec.policy.source_bucket,
            &rec.policy.prefix_filter,
            &rec.policy.target_table,
            false,
        )
        .await?;
        Ok(rec.to_masked_reply())
    }

    pub async fn user_list_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
    ) -> ApiResult<Vec<AutoRagDlqEntry>> {
        let status = self.user_get_autorag_status(auth, policy_id).await?;
        Ok(status.dlq_entries)
    }

    pub async fn user_upsert_autorag(
        &self,
        auth: &UserHttpAuth,
        req: CreateAutoRagPolicyReq,
    ) -> ApiResult<AutoRagStatusReply> {
        req.validate()?;
        if let Ok(existing) = self.autorag.get_record(&req.policy_id)
            && !auth.is_admin
            && existing.owner != auth.principal
        {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG policy update denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &req.source_bucket,
            &req.prefix_filter,
            &req.target_table,
            true,
        )
        .await?;
        Ok(self.autorag.upsert_policy(&req, &auth.principal)?)
    }

    pub async fn user_delete_autorag(&self, auth: &UserHttpAuth, policy_id: &str) -> ApiResult<()> {
        validate_policy_id(policy_id)?;
        let rec = self.autorag.get_record(policy_id)?;
        if !auth.is_admin && rec.owner != auth.principal {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG policy delete denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &rec.policy.source_bucket,
            &rec.policy.prefix_filter,
            &rec.policy.target_table,
            true,
        )
        .await?;
        Ok(self.autorag.delete_policy(policy_id)?)
    }

    pub async fn user_replay_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> ApiResult<AutoRagReplayReply> {
        validate_policy_id(policy_id)?;
        let rec = self.autorag.get_record(policy_id)?;
        if !auth.is_admin && rec.owner != auth.principal {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG DLQ replay denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &rec.policy.source_bucket,
            &rec.policy.prefix_filter,
            &rec.policy.target_table,
            true,
        )
        .await?;
        Ok(self.autorag.replay_dlq(policy_id, entry_id)?)
    }
}
