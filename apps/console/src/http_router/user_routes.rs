#![forbid(unsafe_code)]
//! RBAC-scoped User Space Wave 2.5 HTTP router (`/console/api/user/*`).

use super::{
    RouterState,
    codec::{
        RouterBoxBody as BoxBody, json_response, parse_json, parse_query, query_param,
        read_json_body, run_blocking, to_val, validate_segment_id,
    },
};
use crate::{
    ops_proxy::HookTestRequest,
    shared::{
        auth_gate::{request_cookie, verify_mutation_csrf, verify_mutation_origin},
        error_mapper::ConsoleErrorMapper,
    },
    table_view::{
        ConsoleHybridSearchRequest, ConsoleMultiVecSearchRequest, execute_hybrid_search,
        execute_multivec_search,
    },
    user_ops::{
        ApiResult, CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest,
        RenameFileRequest, StsCredentialsRequest, UserApiError,
    },
    user_tables_ops::{
        CreateUserTableRequest, DeleteUserTableItemRequest, PutUserTableItemRequest,
        TableItemsQueryRequest, UpdateUserTableItemRequest,
    },
    user_volumes_hooks::CreateVolumeSnapshotRequest,
};
use auth::{
    Authority,
    rbac::range::{EffectiveRule, ViewerRange},
};
use bytes::Bytes;
use contracts::events::HookUpsertRequest;
use http::{HeaderMap, Method, Request, Response};
use hyper::body::Incoming;
use model::{Error, Result};
use std::sync::Arc;

pub struct UserHttpAuth {
    pub principal: String,
    pub is_admin: bool,
    pub cookie: String,
    pub csrf_token: String,
    pub viewer_range: Option<ViewerRange>,
}

impl UserHttpAuth {
    pub fn effective_rules(&self) -> &[EffectiveRule] {
        self.viewer_range
            .as_ref()
            .map_or(&[], |r| r.effective_rules.as_slice())
    }
}

pub async fn authorize_user_http(
    authority: &Authority,
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<UserHttpAuth> {
    verify_mutation_origin(method, headers, public_origin)?;

    let cookie = request_cookie(headers, "gamja_session").unwrap_or_default();
    let session = authority.user_session(&cookie).await?;

    verify_mutation_csrf(method, headers, &session.csrf_token)?;

    Ok(UserHttpAuth {
        principal: session.principal,
        is_admin: session.is_admin,
        cookie,
        csrf_token: session.csrf_token,
        viewer_range: session.viewer_range,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserRouteMethod {
    Get,
    Post,
    Other,
}

impl UserRouteMethod {
    fn from_http(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::POST => Self::Post,
            _ => Self::Other,
        }
    }

    fn is_get(self) -> bool {
        self == Self::Get
    }

    fn is_post(self) -> bool {
        self == Self::Post
    }
}

#[derive(Clone, Copy)]
struct UserRouteCtx<'a> {
    auth: &'a UserHttpAuth,
    method: UserRouteMethod,
    path: &'a str,
    query: &'a str,
    body_bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserExactRoute {
    ObjectsCopy,
    ObjectsPresign,
    ObjectsSummary,
    FilesRename,
    RegistryCreateRepo,
    StsCredentials,
    Endpoints,
}

struct ExactRouteSpec {
    method: UserRouteMethod,
    path: &'static str,
    route: UserExactRoute,
}

const EXACT_ROUTES: &[ExactRouteSpec] = &[
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/objects/copy",
        route: UserExactRoute::ObjectsCopy,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/objects/presign",
        route: UserExactRoute::ObjectsPresign,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Get,
        path: "/console/api/user/objects/summary",
        route: UserExactRoute::ObjectsSummary,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/files/rename",
        route: UserExactRoute::FilesRename,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/registry/repositories",
        route: UserExactRoute::RegistryCreateRepo,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/sts/credentials",
        route: UserExactRoute::StsCredentials,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Get,
        path: "/console/api/user/endpoints",
        route: UserExactRoute::Endpoints,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserDomain {
    Tables,
    Volumes,
    Webhooks,
    Branches,
    Projections,
    AutoRag,
}

struct DomainRouteSpec {
    base_path: &'static str,
    prefix: &'static str,
    domain: UserDomain,
}

const DOMAIN_ROUTES: &[DomainRouteSpec] = &[
    DomainRouteSpec {
        base_path: "/console/api/user/tables",
        prefix: "/console/api/user/tables/",
        domain: UserDomain::Tables,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/volumes",
        prefix: "/console/api/user/volumes/",
        domain: UserDomain::Volumes,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/webhooks",
        prefix: "/console/api/user/webhooks/",
        domain: UserDomain::Webhooks,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/branches",
        prefix: "/console/api/user/branches/",
        domain: UserDomain::Branches,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/projections",
        prefix: "/console/api/user/projections/",
        domain: UserDomain::Projections,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/autorag",
        prefix: "/console/api/user/autorag/",
        domain: UserDomain::AutoRag,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TablePostSubroute {
    ItemsQuery,
    ItemsPut,
    ItemsUpdate,
    ItemsDelete,
    Delete,
    HybridSearch,
    MultiVecSearch,
}

/// Ordered table POST subroute suffixes (`/items/delete` MUST precede `/delete`).
const TABLE_POST_SUBROUTES: &[(&str, TablePostSubroute)] = &[
    ("/items/query", TablePostSubroute::ItemsQuery),
    ("/items/put", TablePostSubroute::ItemsPut),
    ("/items/update", TablePostSubroute::ItemsUpdate),
    ("/items/delete", TablePostSubroute::ItemsDelete),
    ("/delete", TablePostSubroute::Delete),
    ("/hybrid-search", TablePostSubroute::HybridSearch),
    ("/multivec-search", TablePostSubroute::MultiVecSearch),
];

fn match_exact_route(method: UserRouteMethod, path: &str) -> Option<UserExactRoute> {
    EXACT_ROUTES
        .iter()
        .find(|spec| spec.method == method && spec.path == path)
        .map(|spec| spec.route)
}

fn match_domain_route(path: &str) -> Option<(UserDomain, Option<&str>)> {
    DOMAIN_ROUTES.iter().find_map(|spec| {
        if path == spec.base_path {
            Some((spec.domain, None))
        } else {
            path.strip_prefix(spec.prefix)
                .map(|rest| (spec.domain, Some(rest)))
        }
    })
}

fn match_suffix_route<'a, T: Copy>(rest: &'a str, table: &[(&str, T)]) -> Option<(&'a str, T)> {
    table
        .iter()
        .find_map(|&(suffix, route)| rest.strip_suffix(suffix).map(|id| (id, route)))
}

fn extract_segment_between<'a>(path: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    if !path.starts_with(prefix) || !path.ends_with(suffix) {
        return None;
    }
    Some(
        path.strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .unwrap_or(""),
    )
}

pub(super) fn is_user_wave25_route(path: &str) -> bool {
    EXACT_ROUTES.iter().any(|spec| spec.path == path) || match_domain_route(path).is_some()
}

pub(super) fn map_user_error_response(err: &UserApiError) -> Response<BoxBody> {
    ConsoleErrorMapper::user_to_response(err)
}

impl RouterState {
    pub(super) async fn handle_user_wave25(
        &self,
        req: Request<Incoming>,
    ) -> ApiResult<Response<BoxBody>> {
        let auth = authorize_user_http(
            &self.authority,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;

        let method = UserRouteMethod::from_http(req.method());
        if !matches!(*req.method(), Method::GET | Method::HEAD)
            && self
                .authority
                .check_write_allowed(&auth.principal, None)
                .is_err()
        {
            return Err(UserApiError::Forbidden(
                contracts::QUARANTINED_PRINCIPAL_MESSAGE,
            ));
        }

        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let branch_hdr = req
            .headers()
            .get("x-gamja-branch")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if let Some(ref b) = branch_hdr {
            self.user_ops
                .validate_user_branch_selector(&auth, Some(b))
                .await?;
        }

        let body_bytes = if method.is_post() {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let ctx = UserRouteCtx {
            auth: &auth,
            method,
            path: &path,
            query: &query,
            body_bytes: &body_bytes,
        };
        let val = self.dispatch_user_wave25(ctx).await?;
        Ok(json_response(&val)?)
    }

    async fn dispatch_user_wave25(&self, ctx: UserRouteCtx<'_>) -> ApiResult<serde_json::Value> {
        if let Some(exact) = match_exact_route(ctx.method, ctx.path) {
            return self.dispatch_exact_user_route(ctx, exact).await;
        }
        let Some((domain, sub_path)) = match_domain_route(ctx.path) else {
            return Err(Error::NotFound.into());
        };
        match domain {
            UserDomain::Tables => self.dispatch_user_tables(ctx, sub_path).await,
            UserDomain::Volumes => self.dispatch_user_volumes(ctx, sub_path).await,
            UserDomain::Webhooks => self.dispatch_user_webhooks(ctx, sub_path).await,
            UserDomain::Branches => {
                self.handle_user_branches(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
            UserDomain::Projections => {
                self.handle_user_projections(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
            UserDomain::AutoRag => {
                self.handle_user_autorag(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
        }
    }

    async fn dispatch_exact_user_route(
        &self,
        ctx: UserRouteCtx<'_>,
        route: UserExactRoute,
    ) -> ApiResult<serde_json::Value> {
        match route {
            UserExactRoute::ObjectsCopy => {
                let req: CopyObjectRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.copy_object(ctx.auth, req).await
            }
            UserExactRoute::ObjectsPresign => {
                let req: PresignObjectRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.presign_object(ctx.auth, req).await?)?)
            }
            UserExactRoute::ObjectsSummary => {
                let params = parse_query(ctx.query);
                let bucket = query_param(&params, "bucket")
                    .ok_or(Error::InvalidArgument("bucket query parameter required"))?;
                Ok(to_val(
                    self.user_ops.bucket_summary(ctx.auth, bucket).await?,
                )?)
            }
            UserExactRoute::FilesRename => {
                let req: RenameFileRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.rename_file(ctx.auth, req).await
            }
            UserExactRoute::RegistryCreateRepo => {
                let req: CreateRepositoryRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.create_repository(ctx.auth, req).await
            }
            UserExactRoute::StsCredentials => {
                let req: StsCredentialsRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops.issue_sts_credentials(ctx.auth, req).await?,
                )?)
            }
            UserExactRoute::Endpoints => Ok(to_val(self.user_ops.endpoints())?),
        }
    }

    async fn dispatch_user_tables(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => Ok(to_val(self.user_ops.list_tables(ctx.auth).await?)?),
            (UserRouteMethod::Post, None) => {
                let req: CreateUserTableRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.create_table(ctx.auth, req).await
            }
            (UserRouteMethod::Post, Some(rest)) => {
                self.dispatch_user_table_subroute(ctx.auth, rest, ctx.body_bytes)
                    .await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_table_subroute(
        &self,
        auth: &UserHttpAuth,
        rest: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        let Some((name, subroute)) = match_suffix_route(rest, TABLE_POST_SUBROUTES) else {
            return Err(Error::NotFound.into());
        };
        validate_segment_id(name)?;
        match subroute {
            TablePostSubroute::ItemsQuery => {
                let req: TableItemsQueryRequest = parse_json(body_bytes)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                Ok(to_val(
                    self.user_ops.query_table_items(auth, name, req).await?,
                )?)
            }
            TablePostSubroute::ItemsPut => {
                let req: PutUserTableItemRequest = parse_json(body_bytes)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops.put_table_item(auth, name, req.item).await
            }
            TablePostSubroute::ItemsUpdate => {
                let req: UpdateUserTableItemRequest = parse_json(body_bytes)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops
                    .update_table_item(auth, name, req.key, req.updates)
                    .await
            }
            TablePostSubroute::ItemsDelete => {
                let req: DeleteUserTableItemRequest = parse_json(body_bytes)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                self.user_ops.delete_table_item(auth, name, req.key).await
            }
            TablePostSubroute::Delete => self.user_ops.delete_table(auth, name).await,
            TablePostSubroute::HybridSearch => {
                self.run_authorized_table_search::<ConsoleHybridSearchRequest, _, _>(
                    auth,
                    name,
                    body_bytes,
                    execute_hybrid_search,
                )
                .await
            }
            TablePostSubroute::MultiVecSearch => {
                self.run_authorized_table_search::<ConsoleMultiVecSearchRequest, _, _>(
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

    async fn dispatch_user_volumes(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => {
                Ok(to_val(self.user_ops.list_volumes(ctx.auth).await?)?)
            }
            (UserRouteMethod::Get, Some(rest)) => {
                let vol_id = rest.strip_suffix("/snapshots").ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                let snapshots = self
                    .user_ops
                    .list_volume_snapshots(ctx.auth, vol_id)
                    .await?;
                Ok(serde_json::json!({ "snapshots": snapshots }))
            }
            (UserRouteMethod::Post, Some(rest)) => {
                self.dispatch_user_volume_post(ctx.auth, rest, ctx.body_bytes)
                    .await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_volume_post(
        &self,
        auth: &UserHttpAuth,
        rest: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        if let Some(vol_id) = rest.strip_suffix("/snapshots") {
            validate_segment_id(vol_id)?;
            let req: CreateVolumeSnapshotRequest = parse_json(body_bytes)?;
            return Ok(to_val(
                self.user_ops
                    .create_volume_snapshot(auth, vol_id, req)
                    .await?,
            )?);
        }
        if let Some(prefix) = rest.strip_suffix("/restore")
            && let Some((vol_id, snap_id)) = prefix.split_once("/snapshots/")
        {
            validate_segment_id(vol_id)?;
            validate_segment_id(snap_id)?;
            return self
                .user_ops
                .restore_volume_snapshot(auth, vol_id, snap_id)
                .await;
        }
        Err(Error::NotFound.into())
    }

    async fn dispatch_user_webhooks(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => {
                let hooks = self.user_ops.list_webhooks(ctx.auth).await?;
                Ok(serde_json::json!({ "hooks": hooks }))
            }
            (UserRouteMethod::Post, None) => {
                let req: HookUpsertRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.upsert_webhook(ctx.auth, req).await?)?)
            }
            (UserRouteMethod::Post, Some("test")) => {
                let req: HookTestRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.test_webhook(ctx.auth, req).await
            }
            (UserRouteMethod::Get, Some("dlq")) => {
                let entries = self.user_ops.list_webhook_dlq(ctx.auth).await?;
                Ok(serde_json::json!({ "entries": entries }))
            }
            (UserRouteMethod::Post, Some(_)) => self.dispatch_user_webhook_item_post(ctx).await,
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_webhook_item_post(
        &self,
        ctx: UserRouteCtx<'_>,
    ) -> ApiResult<serde_json::Value> {
        if let Some(id) =
            extract_segment_between(ctx.path, "/console/api/user/webhooks/dlq/", "/replay")
        {
            validate_segment_id(id)?;
            return self.user_ops.replay_webhook_dlq(ctx.auth, id).await;
        }
        if let Some(id) =
            extract_segment_between(ctx.path, "/console/api/user/webhooks/", "/delete")
        {
            validate_segment_id(id)?;
            return self.user_ops.delete_webhook(ctx.auth, id).await;
        }
        Err(Error::NotFound.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave25_route_classifier_matches_exact_and_domain_paths() {
        for path in [
            "/console/api/user/objects/copy",
            "/console/api/user/objects/presign",
            "/console/api/user/objects/summary",
            "/console/api/user/files/rename",
            "/console/api/user/registry/repositories",
            "/console/api/user/sts/credentials",
            "/console/api/user/endpoints",
            "/console/api/user/tables",
            "/console/api/user/tables/orders/items/query",
            "/console/api/user/volumes",
            "/console/api/user/volumes/vol-1/snapshots",
            "/console/api/user/webhooks",
            "/console/api/user/webhooks/dlq",
            "/console/api/user/branches",
            "/console/api/user/branches/diff",
            "/console/api/user/projections",
            "/console/api/user/projections/p1/delete",
            "/console/api/user/autorag",
            "/console/api/user/autorag/pol-1/dlq",
        ] {
            assert!(is_user_wave25_route(path), "expected match for {path}");
        }

        for path in [
            "/console/api/user/unknown",
            "/console/api/user/tables_extra",
            "/console/api/admin/branches",
            "/console/api/user/objects/copy/extra",
        ] {
            assert!(!is_user_wave25_route(path), "unexpected match for {path}");
        }
    }

    #[test]
    fn exact_and_table_subroute_tables_preserve_precedence() {
        assert_eq!(
            match_exact_route(UserRouteMethod::Post, "/console/api/user/objects/copy"),
            Some(UserExactRoute::ObjectsCopy)
        );
        assert_eq!(
            match_exact_route(UserRouteMethod::Get, "/console/api/user/objects/copy"),
            None
        );
        assert_eq!(
            match_suffix_route("orders/items/delete", TABLE_POST_SUBROUTES),
            Some(("orders", TablePostSubroute::ItemsDelete))
        );
        assert_eq!(
            match_suffix_route("orders/delete", TABLE_POST_SUBROUTES),
            Some(("orders", TablePostSubroute::Delete))
        );
        assert_eq!(
            extract_segment_between(
                "/console/api/user/webhooks/dlq/entry-1/replay",
                "/console/api/user/webhooks/dlq/",
                "/replay",
            ),
            Some("entry-1")
        );
        assert_eq!(
            extract_segment_between(
                "/console/api/user/webhooks/dlq/replay",
                "/console/api/user/webhooks/dlq/",
                "/replay",
            ),
            Some("")
        );
    }
}
