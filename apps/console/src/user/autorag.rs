#![forbid(unsafe_code)]
//! IAM-scoped User Space Auto-RAG policy ACLs and operations for `gamja-console`.
//!
//! Enforces fail-closed caller ACLs on BOTH `source_bucket` AND `target_table`
//! (denying cross-tenant access with `403 Forbidden`), and ALWAYS masks `api_key`.

use crate::{
    autorag_ops::{AutoRagCatalogService, AutoRagReplayReply},
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::auto_rag::{
    AutoRagDlqEntry, AutoRagStatusReply, CreateAutoRagPolicyReq, validate_policy_id,
};

fn autorag_arn(policy_id: &str) -> String {
    format!("arn:gamja:storage:::autorag/{policy_id}")
}

impl UserOpsService {
    pub(crate) fn autorag_catalog(&self) -> &AutoRagCatalogService {
        &self.autorag
    }

    pub(crate) fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> model::Result<()> {
        self.user_state.save_autorag_owner(policy_id, owner)
    }

    pub(crate) fn remove_autorag_owner(&self, policy_id: &str) -> model::Result<()> {
        self.user_state.remove_autorag_owner(policy_id)
    }

    async fn is_autorag_admin(&self, auth: &UserHttpAuth, _write: bool) -> ApiResult<bool> {
        self.authorize_authz(auth, "system:ConfigPut", "*").await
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
        self.require_authz(
            auth,
            "s3:ListBucket",
            &format!("arn:aws:s3:::{source_bucket}"),
            "Auto-RAG source bucket access denied by IAM policy",
        )
        .await?;

        let trimmed_prefix = prefix_filter.trim_start_matches('/');
        let obj_resource = format!("arn:aws:s3:::{source_bucket}/{trimmed_prefix}*");
        self.require_authz(
            auth,
            contracts::iam_actions::s3::GET_OBJECT,
            &obj_resource,
            "Auto-RAG source object prefix access denied by IAM policy",
        )
        .await?;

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
        let is_admin = self.is_autorag_admin(auth, false).await?;
        let statuses = self.autorag.list_statuses(bucket, None)?;
        let owners = self.user_state.load_autorag_owners()?;
        let mut out = Vec::new();
        for status in statuses {
            if !is_admin
                && let Some(owner) = owners.get(&status.policy.policy_id)
                && owner != &auth.principal
            {
                continue;
            }
            if !self
                .authorize_authz(
                    auth,
                    "storage:AutoRagList",
                    &autorag_arn(&status.policy.policy_id),
                )
                .await?
            {
                continue;
            }
            if self
                .authorize_autorag_resources(
                    auth,
                    &status.policy.source_bucket,
                    &status.policy.prefix_filter,
                    &status.policy.target_table,
                    false,
                )
                .await
                .is_ok()
            {
                out.push(status);
            }
        }
        Ok(out)
    }

    pub async fn user_get_autorag_status(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
    ) -> ApiResult<AutoRagStatusReply> {
        let status = self.autorag.get_status(policy_id)?;
        self.require_authz(
            auth,
            "storage:AutoRagList",
            &autorag_arn(policy_id),
            "Auto-RAG policy access denied by IAM policy",
        )
        .await?;
        let owners = self.user_state.load_autorag_owners()?;
        if let Some(owner) = owners.get(policy_id)
            && owner != &auth.principal
            && !self.is_autorag_admin(auth, false).await?
        {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG policy access denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &status.policy.source_bucket,
            &status.policy.prefix_filter,
            &status.policy.target_table,
            false,
        )
        .await?;
        Ok(status)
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
        self.require_authz(
            auth,
            "storage:AutoRagManage",
            &autorag_arn(&req.policy_id),
            "Auto-RAG policy upsert denied by IAM policy",
        )
        .await?;
        let owners = self.user_state.load_autorag_owners()?;
        if self.autorag.get_status(&req.policy_id).is_ok()
            && let Some(owner) = owners.get(&req.policy_id)
            && owner != &auth.principal
            && !self.is_autorag_admin(auth, true).await?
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
        let status = self.autorag.upsert_policy(&req)?;
        if !owners.contains_key(&req.policy_id) {
            self.save_autorag_owner(&req.policy_id, &auth.principal)?;
        }
        Ok(status)
    }

    pub async fn user_delete_autorag(&self, auth: &UserHttpAuth, policy_id: &str) -> ApiResult<()> {
        validate_policy_id(policy_id)?;
        self.require_authz(
            auth,
            "storage:AutoRagManage",
            &autorag_arn(policy_id),
            "Auto-RAG policy delete denied by IAM policy",
        )
        .await?;
        let status = self.autorag.get_status(policy_id)?;
        let owners = self.user_state.load_autorag_owners()?;
        if let Some(owner) = owners.get(policy_id)
            && owner != &auth.principal
            && !self.is_autorag_admin(auth, true).await?
        {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG policy delete denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &status.policy.source_bucket,
            &status.policy.prefix_filter,
            &status.policy.target_table,
            true,
        )
        .await?;
        self.autorag.delete_policy(policy_id)?;
        self.remove_autorag_owner(policy_id)?;
        Ok(())
    }

    pub async fn user_replay_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> ApiResult<AutoRagReplayReply> {
        validate_policy_id(policy_id)?;
        self.require_authz(
            auth,
            "storage:AutoRagManage",
            &autorag_arn(policy_id),
            "Auto-RAG DLQ replay denied by IAM policy",
        )
        .await?;
        let status = self.autorag.get_status(policy_id)?;
        let owners = self.user_state.load_autorag_owners()?;
        if let Some(owner) = owners.get(policy_id)
            && owner != &auth.principal
            && !self.is_autorag_admin(auth, true).await?
        {
            return Err(UserApiError::Forbidden(
                "cross-tenant Auto-RAG DLQ replay denied",
            ));
        }
        self.authorize_autorag_resources(
            auth,
            &status.policy.source_bucket,
            &status.policy.prefix_filter,
            &status.policy.target_table,
            true,
        )
        .await?;
        Ok(self.autorag.replay_dlq(policy_id, entry_id)?)
    }
}
