#![forbid(unsafe_code)]
//! User Space Table CRUD, item mutation, and hybrid/multi-vector search route handlers.

use super::{
    UserHttpAuth, UserRouteCtx, UserRouteMethod,
    routes::{TABLE_POST_SUBROUTES, TablePostSubroute, match_suffix_route},
};
use crate::{
    router::{
        RouterState,
        codec::{parse_json, run_blocking, to_val, validate_segment_id},
    },
    table_view::{
        HybridSearchReq, MultiVecSearchReq, execute_hybrid_search, execute_multivec_search,
    },
    user_ops::ApiResult,
    user_tables_ops::{
        CreateUserTableRequest, DeleteUserTableItemRequest, PutUserTableItemRequest,
        TableItemsQueryRequest, UpdateUserTableItemRequest,
    },
};
use model::{Error, Result};
use std::sync::Arc;

fn merge_branch_selector(header: Option<&str>, body: Option<String>) -> Result<Option<String>> {
    let body_trimmed = body.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match (header, body_trimmed) {
        (Some(h), Some(b)) if h != b => Err(Error::InvalidArgument(
            "conflicting x-gamja-branch header and branch_name field".into(),
        )),
        (Some(h), _) => Ok(Some(h.to_owned())),
        (None, Some(b)) => Ok(Some(b.to_owned())),
        (None, None) => Ok(None),
    }
}

fn merge_as_of_selector(header: Option<u64>, body: Option<u64>) -> Result<Option<u64>> {
    match (header, body) {
        (Some(h), Some(b)) if h != b => Err(Error::InvalidArgument(
            "conflicting x-gamja-as-of header and as_of_ms field".into(),
        )),
        (Some(h), _) => Ok(Some(h)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

impl RouterState {
    pub(super) async fn dispatch_user_tables(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => {
                ctx.reject_unsupported_branch()?;
                Ok(to_val(self.user_ops.list_tables(ctx.auth).await?)?)
            }
            (UserRouteMethod::Post, None) => {
                ctx.reject_unsupported_branch()?;
                let req: CreateUserTableRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.create_table(ctx.auth, req).await
            }
            (UserRouteMethod::Post, Some(rest)) => {
                self.dispatch_user_table_subroute(ctx, rest).await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_table_subroute(
        &self,
        ctx: UserRouteCtx<'_>,
        rest: &str,
    ) -> ApiResult<serde_json::Value> {
        let auth = ctx.auth;
        let body_bytes = ctx.body_bytes;
        let Some((name, subroute)) = match_suffix_route(rest, TABLE_POST_SUBROUTES) else {
            return Err(Error::NotFound.into());
        };
        validate_segment_id(name)?;
        match subroute {
            TablePostSubroute::ItemsQuery => {
                let mut req: TableItemsQueryRequest = parse_json(body_bytes)?;
                req.branch_name = merge_branch_selector(ctx.branch_hdr, req.branch_name)?;
                req.as_of_ms = merge_as_of_selector(ctx.as_of_hdr, req.as_of_ms)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                Ok(to_val(
                    self.user_ops.query_table_items(auth, name, req).await?,
                )?)
            }
            TablePostSubroute::ItemsPut => {
                ctx.reject_as_of_mutation()?;
                let mut req: PutUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = merge_branch_selector(ctx.branch_hdr, req.branch_name)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops.put_table_item(auth, name, req).await
            }
            TablePostSubroute::ItemsUpdate => {
                ctx.reject_as_of_mutation()?;
                let mut req: UpdateUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = merge_branch_selector(ctx.branch_hdr, req.branch_name)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops.update_table_item(auth, name, req).await
            }
            TablePostSubroute::ItemsDelete => {
                ctx.reject_as_of_mutation()?;
                let mut req: DeleteUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = merge_branch_selector(ctx.branch_hdr, req.branch_name)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops.delete_table_item(auth, name, req).await
            }
            TablePostSubroute::Delete => {
                ctx.reject_unsupported_branch()?;
                self.user_ops.delete_table(auth, name).await
            }
            TablePostSubroute::HybridSearch => {
                ctx.reject_unsupported_branch()?;
                self.run_authorized_table_search::<HybridSearchReq, _, _>(
                    auth,
                    name,
                    body_bytes,
                    execute_hybrid_search,
                )
                .await
            }
            TablePostSubroute::MultiVecSearch => {
                ctx.reject_unsupported_branch()?;
                self.run_authorized_table_search::<MultiVecSearchReq, _, _>(
                    auth,
                    name,
                    body_bytes,
                    execute_multivec_search,
                )
                .await
            }
        }
    }

    async fn run_authorized_table_search<Req, Resp, F>(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        body_bytes: &[u8],
        execute: F,
    ) -> ApiResult<serde_json::Value>
    where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Resp: serde::Serialize + Send + 'static,
        F: FnOnce(
                &transport::AgentPool,
                Option<&transport::ControllerClient>,
                &str,
                Req,
            ) -> Result<Resp>
            + Send
            + 'static,
    {
        self.user_ops
            .authorize_table(auth, table_name, "query")
            .await?;
        let provider = Arc::clone(self.ops.provider());
        let table = table_name.to_owned();
        let req: Req = parse_json(body_bytes)?;
        let resp = run_blocking(move || {
            execute(
                provider.agent_pool(),
                provider.controller_client(),
                &table,
                req,
            )
        })
        .await?;
        Ok(to_val(resp)?)
    }
}
