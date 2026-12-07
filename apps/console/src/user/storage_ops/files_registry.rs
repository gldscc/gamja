//! File Share rename and OCI Registry repository creation operations for User Space.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService},
};
use auth::user::storage::{Storage, validate_path};
use contracts::validation::{MAX_IDENTIFIER_BYTES, oci_repo, validate_identifier};
use model::Error;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameFileRequest {
    pub share: String,
    pub path: String,
    pub target: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub repository: String,
}

impl UserOpsService {
    pub async fn rename_file(
        &self,
        auth: &UserHttpAuth,
        req: RenameFileRequest,
    ) -> ApiResult<Value> {
        validate_identifier(&req.share, MAX_IDENTIFIER_BYTES, "invalid share identifier")?;
        validate_path(&req.path)?;
        validate_path(&req.target)?;
        if req.path.is_empty() || req.target.is_empty() || req.path == req.target {
            return Err(Error::InvalidArgument(
                "source and target paths must be non-empty and distinct".into(),
            )
            .into());
        }
        self.require_authz(
            auth,
            "webdav:List",
            &format!("arn:gamja:webdav:::share/{}", req.share),
            "file rename share read denied by IAM policy",
        )
        .await?;
        self.require_authz(
            auth,
            "webdav:Delete",
            &format!("arn:gamja:webdav:::share/{}/{}", req.share, req.path),
            "file rename delete denied by IAM policy",
        )
        .await?;
        self.require_authz(
            auth,
            "webdav:Write",
            &format!("arn:gamja:webdav:::share/{}/{}", req.share, req.target),
            "file rename write denied by IAM policy",
        )
        .await?;
        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let files = Arc::clone(&self.file_share_storage);
                let share = req.share.clone();
                let path = req.path.clone();
                tokio::task::spawn_blocking(move || files.stat(&share, &path))
                    .await
                    .map_err(|_| Error::ResourceExhausted("file stat failed".into()))??
                    .version
            }
        };
        if !auth.cookie.is_empty() {
            self.authority
                .verify_session_write(&auth.cookie, &auth.csrf_token)
                .await?;
        } else {
            self.authority.check_write_allowed(&auth.principal, None)?;
        }
        let files = Arc::clone(&self.file_share_storage);
        let share = req.share.clone();
        let path = req.path.clone();
        let target = req.target.clone();
        let moved = tokio::task::spawn_blocking(move || {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            files.move_item(&share, &path, &version, &share, &target, &cancel)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("file move failed".into()))??;
        Ok(serde_json::json!({
            "ok": true,
            "source_removed": moved.source_removed,
        }))
    }

    pub async fn create_repository(
        &self,
        auth: &UserHttpAuth,
        req: CreateRepositoryRequest,
    ) -> ApiResult<Value> {
        oci_repo(&req.repository)?;
        self.require_authz(
            auth,
            "registry:Push",
            &format!("arn:gamja:registry:::repository/{}", req.repository),
            "registry push denied",
        )
        .await?;
        let Some(port) = self.user_registry.clone() else {
            return Ok(serde_json::json!({
                "configured": false,
                "items": [],
                "next_cursor": null
            }));
        };
        let map_unauth = |err: Error| match err {
            Error::Unauthorized => {
                crate::shared::error_mapper::UserApiError::Forbidden("registry push denied")
            }
            other => crate::shared::error_mapper::UserApiError::Core(other),
        };
        if !auth.cookie.is_empty() {
            let policy = self
                .authority
                .resolve_session_access(&auth.cookie, Some(&auth.csrf_token))
                .await
                .map_err(map_unauth)?;
            self.authority
                .check_principal_write_allowed(&policy.principal, Some(&policy.upload_owner))?;
            if let Some(identity) = self
                .authority
                .resolve_session_identity(&auth.cookie)
                .await
                .map_err(map_unauth)?
            {
                let grants = port.grants(&identity, Some(&req.repository));
                if !grants.push {
                    return Err(crate::shared::error_mapper::UserApiError::Forbidden(
                        "registry push denied",
                    ));
                }
            }
        } else {
            self.authority
                .check_principal_write_allowed("sts-caller", None)?;
        }
        let permit = self.authority.try_acquire_catalog_slot()?;
        let repo = req.repository;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            port.create_repository(&repo)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("registry metadata worker failed".into()))?
        .map_err(map_unauth)?;
        Ok(serde_json::json!({ "ok": true }))
    }
}
