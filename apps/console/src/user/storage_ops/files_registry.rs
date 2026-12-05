//! File Share rename and OCI Registry repository creation operations for User Space.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
    user_tables_ops::eval_effective_rules,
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
        let rbac_configured = self.is_rbac_configured().await?;
        if rbac_configured && !auth.is_admin {
            let rules = auth.effective_rules();
            let share_ok = eval_effective_rules(rules, "shares", "get", &req.share);
            let del_ok = eval_effective_rules(
                rules,
                "files",
                "delete",
                &format!("{}/{}", req.share, req.path),
            );
            let put_ok = eval_effective_rules(
                rules,
                "files",
                "put",
                &format!("{}/{}", req.share, req.target),
            );
            if !share_ok || !del_ok || !put_ok {
                return Err(UserApiError::Forbidden("file rename denied by RBAC"));
            }
        }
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
        let payload = serde_json::json!({
            "operation": "move",
            "share": req.share,
            "path": req.path,
            "version": version,
            "target": req.target,
        });
        self.delegate_authority_post(auth, "/console/api/user/files/command", &payload)
            .await
    }

    pub async fn create_repository(
        &self,
        auth: &UserHttpAuth,
        req: CreateRepositoryRequest,
    ) -> ApiResult<Value> {
        oci_repo(&req.repository)?;
        if let Some(range) = &auth.viewer_range {
            if !range.spaces.registry.configured {
                return Err(Error::NotFound.into());
            }
            if !range.spaces.registry.can_push
                || (self.is_rbac_configured().await?
                    && !auth.is_admin
                    && !eval_effective_rules(
                        auth.effective_rules(),
                        "registry",
                        "push",
                        &req.repository,
                    ))
            {
                return Err(UserApiError::Forbidden("registry push denied"));
            }
        }
        let payload = serde_json::json!({
            "operation": "create",
            "repository": req.repository,
        });
        self.delegate_authority_post(auth, "/console/api/user/registry/command", &payload)
            .await
    }
}
