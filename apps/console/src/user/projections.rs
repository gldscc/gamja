#![forbid(unsafe_code)]
//! Tenant-scoped User Space unified projection ACLs and CRUD operations for `gamja-console`.

use crate::{
    projection_ops::ProjectionCatalogService,
    router::user::UserHttpAuth,
    shared::auth_gate::check_owner_or_admin,
    user_ops::{ApiResult, UserApiError, UserOpsService},
    user_tables_ops::eval_effective_rules,
};
use contracts::unified_view::{
    CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionMode, ProjectionRef,
    ProjectionSource,
};

impl UserOpsService {
    pub(crate) fn projection_catalog(&self) -> &ProjectionCatalogService {
        &self.projections
    }

    /// Fail-closed authorization check verifying the caller can access `source`
    /// (`S3Bucket` or `OciRepositoryTag`) with `write` when requesting `CowBranchOverlay`.
    pub(crate) async fn authorize_projection_source(
        &self,
        auth: &UserHttpAuth,
        source: &ProjectionSource,
        write: bool,
    ) -> ApiResult<()> {
        source.validate()?;
        let rbac = self.is_rbac_configured().await?;
        match source {
            ProjectionSource::S3Bucket { bucket, prefix } => {
                let list_ok = self
                    .authority
                    .authorize_session(
                        &auth.cookie,
                        "s3:ListBucket",
                        &format!("arn:aws:s3:::{bucket}"),
                    )
                    .await?;
                if !list_ok {
                    return Err(UserApiError::Forbidden(
                        "S3 bucket projection access denied",
                    ));
                }
                let trimmed_prefix = prefix.trim_start_matches('/');
                let obj_resource = format!("arn:aws:s3:::{bucket}/{trimmed_prefix}*");
                let get_ok = self
                    .authority
                    .authorize_session(&auth.cookie, "s3:GetObject", &obj_resource)
                    .await?;
                if !get_ok {
                    return Err(UserApiError::Forbidden(
                        "S3 object prefix projection access denied",
                    ));
                }
                if write && !auth.is_admin {
                    let put_ok = self
                        .authority
                        .authorize_session(&auth.cookie, "s3:PutObject", &obj_resource)
                        .await?;
                    let create_ok = self
                        .authority
                        .authorize_session(
                            &auth.cookie,
                            "s3:CreateBucket",
                            &format!("arn:aws:s3:::{bucket}"),
                        )
                        .await?;
                    if !put_ok && !create_ok {
                        return Err(UserApiError::Forbidden(
                            "S3 bucket COW projection mutation denied by RBAC",
                        ));
                    }
                }
                Ok(())
            }
            ProjectionSource::OciRepositoryTag {
                repository,
                reference: _,
            } => {
                if auth.is_admin {
                    if rbac
                        && !auth.effective_rules().is_empty()
                        && !eval_effective_rules(
                            auth.effective_rules(),
                            "registry",
                            if write { "push" } else { "pull" },
                            repository,
                        )
                    {
                        return Err(UserApiError::Forbidden(
                            "OCI repository projection denied by RBAC",
                        ));
                    }
                    return Ok(());
                }

                if let Some(range) = &auth.viewer_range {
                    if !range.spaces.registry.configured {
                        return Err(UserApiError::Forbidden(
                            "OCI registry is not configured for user projections",
                        ));
                    }
                    if write && !range.spaces.registry.can_push {
                        return Err(UserApiError::Forbidden(
                            "OCI COW projection requires registry push permission",
                        ));
                    }
                    if !write && !range.spaces.registry.can_pull && !range.spaces.registry.can_push
                    {
                        return Err(UserApiError::Forbidden(
                            "OCI projection requires registry pull permission",
                        ));
                    }
                } else if !rbac {
                    return Err(UserApiError::Forbidden(
                        "OCI repository projection denied (no RBAC range)",
                    ));
                }

                if rbac {
                    let rules = auth.effective_rules();
                    let pull_ok = eval_effective_rules(rules, "registry", "pull", repository);
                    let push_ok = eval_effective_rules(rules, "registry", "push", repository);
                    if write && !push_ok {
                        return Err(UserApiError::Forbidden("OCI COW projection denied by RBAC"));
                    }
                    if !write && !pull_ok && !push_ok {
                        return Err(UserApiError::Forbidden(
                            "OCI repository projection denied by RBAC",
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    pub async fn user_list_projections(
        &self,
        auth: &UserHttpAuth,
        source_kind: Option<&str>,
    ) -> ApiResult<Vec<ProjectionRef>> {
        let records = self.projections.list_records()?;
        let caller_roles: Vec<String> = auth
            .viewer_range
            .as_ref()
            .map(|r| r.roles.clone())
            .unwrap_or_default();

        let mut out = Vec::new();
        for rec in records {
            if let Some(kind) = source_kind
                && rec.projection.source.kind_str() != kind
            {
                continue;
            }
            if !auth.is_admin
                && rec.owner != auth.principal
                && rec
                    .projection
                    .rbac
                    .authorize(&auth.principal, &caller_roles, false)
                    .is_err()
            {
                continue;
            }
            if self
                .authorize_projection_source(auth, &rec.projection.source, false)
                .await
                .is_ok()
            {
                out.push(rec.projection);
            }
        }
        Ok(out)
    }

    pub async fn user_create_projection(
        &self,
        auth: &UserHttpAuth,
        req: CreateProjectionReq,
        _explicit_rbac: bool,
    ) -> ApiResult<ProjectionRef> {
        req.validate()?;
        check_owner_or_admin(
            auth.is_admin,
            &req.spec.rbac.owner_principal,
            &auth.principal,
            "cross-tenant projection owner denied",
        )?;

        let is_write = !req.spec.mode.is_read_only();
        self.authorize_projection_source(auth, &req.spec.source, is_write)
            .await?;

        if let ProjectionMode::CowBranchOverlay { branch_id } = &req.spec.mode
            && self.branches.get_branch(branch_id).is_ok()
            && !auth.is_admin
            && let Some(owner) = self
                .user_state
                .load_branch_owners()?
                .get(branch_id.as_str())
            && owner != &auth.principal
        {
            return Err(UserApiError::Forbidden(
                "cross-tenant projection overlay branch denied",
            ));
        }

        Ok(self.projections.create_projection(&req, &auth.principal)?)
    }

    pub async fn user_delete_projection(
        &self,
        auth: &UserHttpAuth,
        projection_id: &ProjectionId,
    ) -> ApiResult<()> {
        let rec = self.projections.get_record(projection_id)?;
        check_owner_or_admin(
            auth.is_admin,
            &rec.owner,
            &auth.principal,
            "cross-tenant projection unmount denied",
        )?;
        self.authorize_projection_source(auth, &rec.projection.source, false)
            .await?;
        Ok(self.projections.delete_projection(&DeleteProjectionReq {
            projection_id: projection_id.clone(),
        })?)
    }
}
