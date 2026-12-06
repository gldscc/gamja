#![forbid(unsafe_code)]
//! IAM-scoped User Space branch ACLs and CRUD operations for `gamja-console`.

use crate::{
    branch_ops::BranchCatalogService,
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::branch::{
    BranchDiffEntry, BranchId, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
    DiffBranchReq, MergeBranchReq, MergeReport,
};

fn branch_arn(branch_id: &BranchId) -> String {
    format!("arn:gamja:storage:::branch/{}", branch_id.as_str())
}

impl UserOpsService {
    pub(crate) fn branch_catalog(&self) -> &BranchCatalogService {
        &self.branches
    }

    async fn is_branch_admin(&self, auth: &UserHttpAuth) -> ApiResult<bool> {
        self.authorize_authz(auth, "system:ConfigPut", "*").await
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
        let branch = self.branches.get_branch(&parsed)?;
        let owners = self.user_state.load_branch_owners()?;
        if let Some(owner) = owners.get(parsed.as_str())
            && owner != &auth.principal
            && !self.is_branch_admin(auth).await?
        {
            return Err(UserApiError::Forbidden("cross-tenant branch access denied"));
        }
        self.authorize_branch_scope(auth, &branch.scope, false)
            .await
    }

    pub(crate) async fn authorize_branch_scope(
        &self,
        auth: &UserHttpAuth,
        scope: &BranchScope,
        write: bool,
    ) -> ApiResult<()> {
        scope.validate()?;
        match scope {
            BranchScope::Bucket(bucket) => {
                self.require_authz(
                    auth,
                    "s3:ListBucket",
                    &format!("arn:aws:s3:::{bucket}"),
                    "bucket branch access denied",
                )
                .await?;
                if write {
                    let put_ok = self
                        .authorize_authz(auth, "s3:PutObject", &format!("arn:aws:s3:::{bucket}/*"))
                        .await?;
                    let create_ok = self
                        .authorize_authz(auth, "s3:CreateBucket", &format!("arn:aws:s3:::{bucket}"))
                        .await?;
                    if !put_ok && !create_ok {
                        return Err(UserApiError::Forbidden(
                            "bucket branch mutation denied by IAM policy",
                        ));
                    }
                }
                Ok(())
            }
            BranchScope::Table(table) => {
                let action = if write { "put" } else { "get" };
                self.authorize_table(auth, table, action).await
            }
            BranchScope::Volume(vol_id) => {
                let action = if write { "snapshot" } else { "get" };
                let Some(rec) = self.resolve_real_volume(vol_id)? else {
                    return Err(UserApiError::Forbidden("volume branch access denied"));
                };
                if self.authorize_volume(auth, &rec, action).await? {
                    return Ok(());
                }
                Err(UserApiError::Forbidden("volume branch access denied"))
            }
            BranchScope::Namespace(ns) => {
                self.require_authz(
                    auth,
                    "storage:BranchManage",
                    &format!("arn:gamja:storage:::namespace/{ns}"),
                    "cross-tenant namespace branch access denied",
                )
                .await
            }
        }
    }

    pub(crate) fn save_branch_owner(&self, branch_id: &BranchId, owner: &str) -> model::Result<()> {
        self.user_state.save_branch_owner(branch_id.as_str(), owner)
    }

    pub(crate) fn remove_branch_owner(&self, branch_id: &BranchId) -> model::Result<()> {
        self.user_state.remove_branch_owner(branch_id.as_str())
    }

    pub async fn user_list_branches(
        &self,
        auth: &UserHttpAuth,
        scope: Option<&BranchScope>,
    ) -> ApiResult<Vec<BranchRef>> {
        if let Some(s) = scope {
            self.authorize_branch_scope(auth, s, false).await?;
        }
        let is_admin = self.is_branch_admin(auth).await?;
        let branches = self.branches.list_branches(scope)?;
        let owners = self.user_state.load_branch_owners()?;
        let mut out = Vec::new();
        for branch in branches {
            if !is_admin
                && let Some(owner) = owners.get(branch.branch_id.as_str())
                && owner != &auth.principal
            {
                continue;
            }
            if self
                .authorize_branch_scope(auth, &branch.scope, false)
                .await
                .is_ok()
            {
                out.push(branch);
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
        self.require_authz(
            auth,
            "storage:BranchManage",
            &branch_arn(&req.branch_id),
            "branch creation denied by IAM policy",
        )
        .await?;
        self.authorize_branch_scope(auth, &req.scope, true).await?;
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            let parent_ref = self.branches.get_branch(parent)?;
            let owners = self.user_state.load_branch_owners()?;
            if let Some(owner) = owners.get(parent.as_str())
                && owner != &auth.principal
                && !self.is_branch_admin(auth).await?
            {
                return Err(UserApiError::Forbidden(
                    "cross-tenant parent branch access denied",
                ));
            }
            self.authorize_branch_scope(auth, &parent_ref.scope, false)
                .await?;
        }
        let created = self.branches.create_branch(&req)?;
        self.save_branch_owner(&created.branch_id, &auth.principal)?;
        Ok(created)
    }

    pub async fn user_diff_branches(
        &self,
        auth: &UserHttpAuth,
        req: &DiffBranchReq,
    ) -> ApiResult<Vec<BranchDiffEntry>> {
        req.validate()?;
        let is_admin = self.is_branch_admin(auth).await?;
        let owners = self.user_state.load_branch_owners()?;
        for id in [&req.source_branch, &req.target_branch] {
            if !id.is_main() {
                self.require_authz(
                    auth,
                    "storage:BranchManage",
                    &branch_arn(id),
                    "branch diff denied by IAM policy",
                )
                .await?;
                let branch = self.branches.get_branch(id)?;
                if !is_admin
                    && let Some(owner) = owners.get(id.as_str())
                    && owner != &auth.principal
                {
                    return Err(UserApiError::Forbidden("cross-tenant branch diff denied"));
                }
                self.authorize_branch_scope(auth, &branch.scope, false)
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
        let is_admin = self.is_branch_admin(auth).await?;
        let owners = self.user_state.load_branch_owners()?;
        self.require_authz(
            auth,
            "storage:BranchManage",
            &branch_arn(&req.source_branch),
            "branch merge denied by IAM policy",
        )
        .await?;
        let src = self.branches.get_branch(&req.source_branch)?;
        if !is_admin
            && let Some(owner) = owners.get(req.source_branch.as_str())
            && owner != &auth.principal
        {
            return Err(UserApiError::Forbidden("cross-tenant branch merge denied"));
        }
        self.authorize_branch_scope(auth, &src.scope, true).await?;
        if !req.target_branch.is_main() {
            let dst = self.branches.get_branch(&req.target_branch)?;
            if !is_admin
                && let Some(owner) = owners.get(req.target_branch.as_str())
                && owner != &auth.principal
            {
                return Err(UserApiError::Forbidden(
                    "cross-tenant target branch merge denied",
                ));
            }
            self.authorize_branch_scope(auth, &dst.scope, true).await?;
        }
        Ok(self.branches.merge_branch(&req)?)
    }

    pub async fn user_delete_branch(
        &self,
        auth: &UserHttpAuth,
        req: &DeleteBranchReq,
    ) -> ApiResult<()> {
        req.validate()?;
        self.require_authz(
            auth,
            "storage:BranchManage",
            &branch_arn(&req.branch_id),
            "branch delete denied by IAM policy",
        )
        .await?;
        let branch = self.branches.get_branch(&req.branch_id)?;
        let owners = self.user_state.load_branch_owners()?;
        if let Some(owner) = owners.get(req.branch_id.as_str())
            && owner != &auth.principal
            && !self.is_branch_admin(auth).await?
        {
            return Err(UserApiError::Forbidden("cross-tenant branch delete denied"));
        }
        self.authorize_branch_scope(auth, &branch.scope, true)
            .await?;
        self.branches.delete_branch(req)?;
        self.remove_branch_owner(&req.branch_id)?;
        Ok(())
    }
}
