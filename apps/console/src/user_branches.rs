#![forbid(unsafe_code)]
//! Tenant-scoped User Space branch ACLs and CRUD operations for `gamja-console`.

use crate::{
    branch_ops::BranchCatalogService,
    http_router::user_routes::UserHttpAuth,
    shared::auth_gate::check_owner_or_admin,
    user_ops::{ApiResult, UserApiError, UserOpsService},
    user_tables_ops::{authorize_table_access, eval_effective_rules},
};
use contracts::branch::{
    BranchDiffEntry, BranchId, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
    DiffBranchReq, MergeBranchReq, MergeReport,
};

impl UserOpsService {
    pub(crate) fn branch_catalog(&self) -> &BranchCatalogService {
        &self.branches
    }

    pub(crate) async fn validate_user_branch_selector(
        &self,
        auth: &UserHttpAuth,
        branch_name: Option<&str>,
    ) -> ApiResult<()> {
        let Some(name) = branch_name.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let parsed = BranchId::parse(name)?;
        if parsed.is_main() {
            return Ok(());
        }
        let rec = self.branches.get_record(&parsed)?;
        check_owner_or_admin(
            auth.is_admin,
            &rec.owner,
            &auth.principal,
            "cross-tenant branch access denied",
        )?;
        self.authorize_branch_scope(auth, &rec.branch.scope, false)
            .await
    }

    pub(crate) async fn authorize_branch_scope(
        &self,
        auth: &UserHttpAuth,
        scope: &BranchScope,
        write: bool,
    ) -> ApiResult<()> {
        scope.validate()?;
        let rbac = self.is_rbac_configured().await?;
        match scope {
            BranchScope::Bucket(bucket) => {
                let list_ok = self
                    .authority
                    .authorize_session(
                        &auth.cookie,
                        "s3:ListBucket",
                        &format!("arn:aws:s3:::{bucket}"),
                    )
                    .await?;
                if !list_ok {
                    return Err(UserApiError::Forbidden("bucket branch access denied"));
                }
                if write && !auth.is_admin {
                    let put_ok = self
                        .authority
                        .authorize_session(
                            &auth.cookie,
                            "s3:PutObject",
                            &format!("arn:aws:s3:::{bucket}/*"),
                        )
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
                            "bucket branch mutation denied by RBAC",
                        ));
                    }
                }
                Ok(())
            }
            BranchScope::Table(table) => {
                let owners = self.load_table_owners()?;
                let action = if write { "put" } else { "get" };
                authorize_table_access(
                    &auth.principal,
                    auth.is_admin,
                    rbac,
                    auth.effective_rules(),
                    table,
                    action,
                    owners.get(table).map(String::as_str),
                )?;
                Ok(())
            }
            BranchScope::Volume(vol_id) => {
                let action = if write { "snapshot" } else { "get" };
                if auth.is_admin {
                    if rbac
                        && !auth.effective_rules().is_empty()
                        && !eval_effective_rules(auth.effective_rules(), "volumes", action, vol_id)
                    {
                        return Err(UserApiError::Forbidden(
                            "volume branch access denied by RBAC",
                        ));
                    }
                    return Ok(());
                }
                if rbac && eval_effective_rules(auth.effective_rules(), "volumes", action, vol_id) {
                    return Ok(());
                }
                if let Some(rec) = self.find_volume(vol_id)?
                    && (rec.owner.as_deref() == Some(auth.principal.as_str())
                        || rec.volume.namespace.as_deref() == Some(auth.principal.as_str()))
                {
                    return Ok(());
                }
                Err(UserApiError::Forbidden("volume branch access denied"))
            }
            BranchScope::Namespace(ns) => {
                if auth.is_admin || ns == &auth.principal {
                    return Ok(());
                }
                if rbac
                    && eval_effective_rules(
                        auth.effective_rules(),
                        "namespaces",
                        if write { "put" } else { "get" },
                        ns,
                    )
                {
                    return Ok(());
                }
                Err(UserApiError::Forbidden(
                    "cross-tenant namespace branch access denied",
                ))
            }
        }
    }

    pub async fn user_list_branches(
        &self,
        auth: &UserHttpAuth,
        scope: Option<&BranchScope>,
    ) -> ApiResult<Vec<BranchRef>> {
        if let Some(s) = scope {
            self.authorize_branch_scope(auth, s, false).await?;
        }
        let (_, records, _) = self.branches.load_all()?;
        let mut out = Vec::new();
        for rec in records.into_values() {
            if let Some(wanted) = scope
                && &rec.branch.scope != wanted
            {
                continue;
            }
            if !auth.is_admin && rec.owner != auth.principal {
                continue;
            }
            if self
                .authorize_branch_scope(auth, &rec.branch.scope, false)
                .await
                .is_ok()
            {
                out.push(rec.branch);
            }
        }
        Ok(out)
    }

    pub async fn user_create_branch(
        &self,
        auth: &UserHttpAuth,
        req: CreateBranchReq,
    ) -> ApiResult<BranchRef> {
        req.validate()?;
        self.authorize_branch_scope(auth, &req.scope, true).await?;
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            let p_rec = self.branches.get_record(parent)?;
            if !auth.is_admin && p_rec.owner != auth.principal {
                return Err(UserApiError::Forbidden(
                    "cross-tenant parent branch access denied",
                ));
            }
        }
        Ok(self.branches.create_branch(&req, &auth.principal)?)
    }

    pub async fn user_diff_branches(
        &self,
        auth: &UserHttpAuth,
        req: &DiffBranchReq,
    ) -> ApiResult<Vec<BranchDiffEntry>> {
        req.validate()?;
        for id in [&req.source_branch, &req.target_branch] {
            if !id.is_main() {
                let rec = self.branches.get_record(id)?;
                if !auth.is_admin && rec.owner != auth.principal {
                    return Err(UserApiError::Forbidden("cross-tenant branch diff denied"));
                }
                self.authorize_branch_scope(auth, &rec.branch.scope, false)
                    .await?;
            }
        }
        Ok(self.branches.diff_branches(req)?)
    }

    pub async fn user_merge_branch(
        &self,
        auth: &UserHttpAuth,
        req: MergeBranchReq,
    ) -> ApiResult<MergeReport> {
        req.validate()?;
        let src = self.branches.get_record(&req.source_branch)?;
        if !auth.is_admin && src.owner != auth.principal {
            return Err(UserApiError::Forbidden("cross-tenant branch merge denied"));
        }
        self.authorize_branch_scope(auth, &src.branch.scope, true)
            .await?;
        if !req.target_branch.is_main() {
            let dst = self.branches.get_record(&req.target_branch)?;
            if !auth.is_admin && dst.owner != auth.principal {
                return Err(UserApiError::Forbidden(
                    "cross-tenant target branch merge denied",
                ));
            }
            self.authorize_branch_scope(auth, &dst.branch.scope, true)
                .await?;
        }
        Ok(self.branches.merge_branch(&req)?)
    }

    pub async fn user_delete_branch(
        &self,
        auth: &UserHttpAuth,
        req: &DeleteBranchReq,
    ) -> ApiResult<()> {
        req.validate()?;
        let rec = self.branches.get_record(&req.branch_id)?;
        if !auth.is_admin && rec.owner != auth.principal {
            return Err(UserApiError::Forbidden("cross-tenant branch delete denied"));
        }
        self.authorize_branch_scope(auth, &rec.branch.scope, true)
            .await?;
        Ok(self.branches.delete_branch(req)?)
    }
}
