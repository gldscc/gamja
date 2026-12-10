//! Tenant-scoped Webhook CRUD, synthetic test delivery, and DLQ replay operations.

use crate::{
    encode_hex,
    router::user::UserHttpAuth,
    shared::{
        hooks_client::{HookTestRequest, HooksClient},
        proxy_transport::ProxyTransport,
    },
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::{
    events::{HookConfig, HookDlqEntry, HookEventFilter, HookUpsertRequest},
    validation::{MAX_IDENTIFIER_BYTES, validate_identifier},
};
use model::{Error, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const USER_ALLOWED_EVENT_PREFIXES: &[&str] = &[
    "object.",
    "s3.",
    "file.",
    "files.",
    "table.",
    "registry.",
    "volume.",
    "snapshot.",
];

impl UserOpsService {
    async fn run_ops_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&HooksClient) -> Result<T> + Send + 'static,
    {
        let hooks = Arc::clone(&self.hooks);
        ProxyTransport::run_blocking(label, move || task(&hooks)).await
    }

    pub async fn list_webhooks(&self, auth: &UserHttpAuth) -> ApiResult<Vec<HookConfig>> {
        let prefix = user_hook_prefix(&auth.principal);
        let list = self
            .run_ops_blocking("list hooks failed", |ops| ops.list_hooks())
            .await?;
        Ok(list
            .into_iter()
            .filter_map(|mut h| {
                let raw = h.id.strip_prefix(&prefix)?.to_owned();
                h.id = raw;
                Some(h)
            })
            .collect())
    }

    pub async fn upsert_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookUpsertRequest,
    ) -> ApiResult<HookConfig> {
        if req.id.starts_with("u.") {
            return Err(UserApiError::Forbidden("reserved user hook id prefix"));
        }
        let allow_wildcard = self
            .authorize_authz(auth, "system:ConfigPut", "*")
            .await
            .unwrap_or(false);
        if !allow_wildcard {
            validate_user_hook_filter(&req.filter)?;
        }
        let raw_id = req.id.clone();
        req.id = scope_hook_id(&auth.principal, &raw_id)?;
        let mut saved = self
            .run_ops_blocking("upsert hook failed", move |ops| ops.upsert_hook(req))
            .await?;
        saved.id = raw_id;
        Ok(saved)
    }

    pub async fn test_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookTestRequest,
    ) -> ApiResult<Value> {
        if let Some(id) = req.hook_id.as_deref() {
            if id.starts_with("u.") {
                return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
            }
            req.hook_id = Some(scope_hook_id(&auth.principal, id)?);
        }
        if let Some(hook) = req.hook.as_mut() {
            if hook.id.starts_with("u.") {
                return Err(UserApiError::Forbidden("reserved user hook id prefix"));
            }
            let allow_wildcard = self
                .authorize_authz(auth, "system:ConfigPut", "*")
                .await
                .unwrap_or(false);
            if !allow_wildcard {
                validate_user_hook_filter(&hook.filter)?;
            }
            hook.id = scope_hook_id(&auth.principal, &hook.id)?;
        }
        Ok(self.hooks.test_hook(req).await?)
    }

    pub async fn delete_webhook(&self, auth: &UserHttpAuth, id: &str) -> ApiResult<Value> {
        if id.starts_with("u.") {
            return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
        }
        let scoped = scope_hook_id(&auth.principal, id)?;
        let scoped_check = scoped.clone();
        let exists = self
            .run_ops_blocking("hook lookup failed", move |ops| {
                Ok(ops.list_hooks()?.into_iter().any(|h| h.id == scoped_check))
            })
            .await?;
        if !exists {
            return Err(Error::NotFound.into());
        }
        let _ = self
            .run_ops_blocking("delete hook failed", move |ops| ops.delete_hook(&scoped))
            .await?;
        Ok(serde_json::json!({ "deleted": true, "hook_id": id }))
    }

    pub async fn list_webhook_dlq(&self, auth: &UserHttpAuth) -> ApiResult<Vec<HookDlqEntry>> {
        let prefix = user_hook_prefix(&auth.principal);
        let entries = self
            .run_ops_blocking("list hook dlq failed", |ops| ops.list_hook_dlq())
            .await?;
        Ok(entries
            .into_iter()
            .filter_map(|mut e| {
                let raw = e.hook_id.strip_prefix(&prefix)?.to_owned();
                e.hook_id = raw;
                Some(e)
            })
            .collect())
    }

    pub async fn replay_webhook_dlq(
        &self,
        auth: &UserHttpAuth,
        entry_id: &str,
    ) -> ApiResult<Value> {
        let prefix = user_hook_prefix(&auth.principal);
        let target_id = entry_id.to_owned();
        let matched = self
            .run_ops_blocking("dlq lookup failed", move |ops| {
                Ok(ops
                    .list_hook_dlq()?
                    .into_iter()
                    .find(|e| e.entry_id == target_id))
            })
            .await?;
        let Some(entry) = matched else {
            return Err(Error::NotFound.into());
        };
        if !entry.hook_id.starts_with(&prefix) {
            return Err(UserApiError::Forbidden("cross-tenant DLQ replay denied"));
        }
        let mut record = self.hooks.replay_hook_dlq(entry_id).await?;
        if let Some(raw) = record.hook_id.strip_prefix(&prefix) {
            record.hook_id = raw.to_owned();
        }
        Ok(serde_json::to_value(record).map_err(Error::backend)?)
    }
}

fn user_hook_prefix(principal: &str) -> String {
    let digest = Sha256::digest(principal.as_bytes());
    let tag = encode_hex(&digest[..8]);
    format!("u.{tag}.")
}

fn scope_hook_id(principal: &str, raw_id: &str) -> Result<String> {
    validate_identifier(raw_id, MAX_IDENTIFIER_BYTES, "invalid hook identifier")?;
    let scoped = format!("{}{raw_id}", user_hook_prefix(principal));
    if scoped.len() > 128 {
        return Err(Error::InvalidArgument(
            "hook identifier exceeds 109 chars".into(),
        ));
    }
    Ok(scoped)
}

fn validate_user_hook_filter(filter: &HookEventFilter) -> ApiResult<()> {
    filter.validate()?;
    if filter.event_types.is_empty() {
        return Err(UserApiError::Forbidden(
            "non-admin webhooks must specify user-space event_types",
        ));
    }
    for pat in &filter.event_types {
        if !USER_ALLOWED_EVENT_PREFIXES
            .iter()
            .any(|prefix| pat.starts_with(prefix))
        {
            return Err(UserApiError::Forbidden(
                "admin-only or wildcard event filter rejected for non-admin tenant",
            ));
        }
    }
    for subj in &filter.subjects {
        if subj == "*"
            || subj.starts_with("node:")
            || subj.starts_with("cluster:")
            || subj.starts_with("controller:")
            || subj.starts_with("admin:")
        {
            return Err(UserApiError::Forbidden(
                "admin-only subject filter rejected for non-admin tenant",
            ));
        }
    }
    Ok(())
}
