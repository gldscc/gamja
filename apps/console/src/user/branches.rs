#![forbid(unsafe_code)]
//! IAM-scoped User Space branch ACLs and CRUD operations for `gamja-console`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::{
    authz::{Arn, parse_arn},
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchScope, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    branch_stack::stack_arn,
    iam_actions::{branch as branch_act, s3},
};

impl UserOpsService {
    /// Derive `(region, account)` for branch IAM evaluation from the authenticated
    /// caller identity (never falling back to hardcoded `"us-east-1"` / `"root"`).
    pub(super) async fn resolve_branch_auth_scope(
        &self,
        auth: &UserHttpAuth,
    ) -> ApiResult<(String, String)> {
        if let Some(principal) = &auth.authz_principal {
            let region = principal
                .tags()
                .get("region")
                .or_else(|| principal.claims().get("region").and_then(|v| v.first()))
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let ns = principal.namespace().trim();
            let account = if !ns.is_empty() && ns != "root" {
                ns.to_owned()
            } else if let Some(tid) = principal
                .tags()
                .get("tenant_id")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                tid.to_owned()
            } else if !ns.is_empty() {
                ns.to_owned()
            } else {
                return Err(UserApiError::Forbidden(
                    "missing authenticated namespace for branch authorization",
                ));
            };
            return Ok((region, account));
        }

        if !auth.cookie.is_empty() {
            let session = self.authority.user_session(&auth.cookie).await?;
            if let Some(role_arn) = session.role.as_deref()
                && let Ok(parsed) = parse_arn(role_arn)
                && !parsed.namespace.is_empty()
            {
                return Ok((String::new(), parsed.namespace));
            }
            if session.is_admin && session.principal == "admin" {
                return Ok((String::new(), "root".to_owned()));
            }
        }

        Err(UserApiError::Forbidden(
            "missing authenticated identity for branch authorization",
        ))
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
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::GET_BRANCH,
            &stack_arn(&region, &account, parsed.as_str()),
            "branch access denied by IAM policy",
        )
        .await?;
        let branch = self.catalogs.branches.get_branch(&parsed)?;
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
                    s3::LIST_BUCKET,
                    &Arn::s3_bucket(bucket).to_gamja_arn(),
                    "bucket branch access denied",
                )
                .await?;
                if write {
                    let put_ok = self
                        .authorize_authz(
                            auth,
                            s3::PUT_OBJECT,
                            &Arn::s3_object(bucket, "*").to_gamja_arn(),
                        )
                        .await?;
                    let create_ok = self
                        .authorize_authz(
                            auth,
                            s3::CREATE_BUCKET,
                            &Arn::s3_bucket(bucket).to_gamja_arn(),
                        )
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
                let (region, _) = self.resolve_branch_auth_scope(auth).await?;
                let action = if write {
                    branch_act::CREATE_BRANCH
                } else {
                    branch_act::GET_BRANCH
                };
                self.require_authz(
                    auth,
                    action,
                    &stack_arn(&region, ns, "*"),
                    "cross-tenant namespace branch access denied",
                )
                .await
            }
        }
    }

    pub async fn user_list_branches(
        &self,
        auth: &UserHttpAuth,
        scope: Option<&BranchScope>,
    ) -> ApiResult<Vec<BranchRef>> {
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::LIST_BRANCHES,
            &stack_arn(&region, &account, "*"),
            "branch list denied by IAM policy",
        )
        .await?;
        if let Some(s) = scope {
            self.authorize_branch_scope(auth, s, false).await?;
        }
        let branches = self.catalogs.branches.list_branches(scope)?;
        let mut out = Vec::new();
        for branch in branches {
            let branch_allowed = self
                .authorize_authz(
                    auth,
                    branch_act::GET_BRANCH,
                    &stack_arn(&region, &account, branch.branch_id.as_str()),
                )
                .await?;
            if !branch_allowed {
                continue;
            }
            match self
                .authorize_branch_scope(auth, &branch.scope, false)
                .await
            {
                Ok(()) => out.push(branch),
                Err(UserApiError::Forbidden(_)) => {}
                Err(err) => return Err(err),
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
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::CREATE_BRANCH,
            &stack_arn(&region, &account, req.branch_id.as_str()),
            "branch creation denied by IAM policy",
        )
        .await?;
        self.authorize_branch_scope(auth, &req.scope, true).await?;
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            self.require_authz(
                auth,
                branch_act::GET_BRANCH,
                &stack_arn(&region, &account, parent.as_str()),
                "parent branch access denied by IAM policy",
            )
            .await?;
            let parent_ref = self.catalogs.branches.get_branch(parent)?;
            self.authorize_branch_scope(auth, &parent_ref.scope, false)
                .await?;
        }
        Ok(self.catalogs.branches.create_branch(&req)?)
    }

    pub async fn user_diff_branches(
        &self,
        auth: &UserHttpAuth,
        req: &DiffBranchReq,
    ) -> ApiResult<Vec<BranchDiffEntry>> {
        req.validate()?;
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        for id in [&req.source_branch, &req.target_branch] {
            if !id.is_main() {
                self.require_authz(
                    auth,
                    branch_act::DIFF_BRANCH,
                    &stack_arn(&region, &account, id.as_str()),
                    "branch diff denied by IAM policy",
                )
                .await?;
                let branch = self.catalogs.branches.get_branch(id)?;
                self.authorize_branch_scope(auth, &branch.scope, false)
                    .await?;
            }
        }
        Ok(self.catalogs.branches.diff_branches(req)?)
    }

    pub async fn user_merge_branch(
        &self,
        auth: &UserHttpAuth,
        req: MergeBranchReq,
    ) -> ApiResult<MergeReport> {
        req.validate()?;
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::MERGE_BRANCH,
            &stack_arn(&region, &account, req.source_branch.as_str()),
            "branch merge denied by IAM policy",
        )
        .await?;
        let src = self.catalogs.branches.get_branch(&req.source_branch)?;
        self.authorize_branch_scope(auth, &src.scope, true).await?;
        if !req.target_branch.is_main() {
            self.require_authz(
                auth,
                branch_act::MERGE_BRANCH,
                &stack_arn(&region, &account, req.target_branch.as_str()),
                "target branch merge denied by IAM policy",
            )
            .await?;
            let dst = self.catalogs.branches.get_branch(&req.target_branch)?;
            self.authorize_branch_scope(auth, &dst.scope, true).await?;
        }
        Ok(self.catalogs.branches.merge_branch(&req)?)
    }

    pub async fn user_delete_branch(
        &self,
        auth: &UserHttpAuth,
        req: &DeleteBranchReq,
    ) -> ApiResult<()> {
        req.validate()?;
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::DELETE_BRANCH,
            &stack_arn(&region, &account, req.branch_id.as_str()),
            "branch delete denied by IAM policy",
        )
        .await?;
        let branch = self.catalogs.branches.get_branch(&req.branch_id)?;
        self.authorize_branch_scope(auth, &branch.scope, true)
            .await?;
        Ok(self.catalogs.branches.delete_branch(req)?)
    }

    pub async fn user_resolve_as_of(&self, auth: &UserHttpAuth, pt: AsOfPoint) -> ApiResult<u64> {
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        self.require_authz(
            auth,
            branch_act::GET_BRANCH,
            &stack_arn(&region, &account, "*"),
            "branch as-of resolution denied by IAM policy",
        )
        .await?;
        Ok(self.catalogs.branches.resolve_as_of(pt)?)
    }
}
