#![forbid(unsafe_code)]
//! RBAC-scoped User Space Wave 2.5 HTTP router (`/console/api/user/*`).

use super::{
    RouterState,
    codec::{
        BoxBody, boxed_text, json_response, map_error_response, parse_json, parse_query,
        read_json_body, run_blocking, to_val, validate_segment_id,
    },
};
use crate::{
    admin::pipeline::{ct_eq, request_cookie},
    ops_proxy::HookTestRequest,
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
    let is_mutation = !matches!(*method, Method::GET | Method::HEAD);
    if is_mutation {
        let origin = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if origin != public_origin {
            return Err(Error::Unauthorized);
        }
    }

    let cookie = request_cookie(headers, "gamja_session").unwrap_or_default();
    let session = authority.user_session(&cookie).await?;

    if is_mutation {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(Error::Unauthorized);
        }
    }

    Ok(UserHttpAuth {
        principal: session.principal,
        is_admin: session.is_admin,
        cookie,
        csrf_token: session.csrf_token,
        viewer_range: session.viewer_range,
    })
}

pub(super) fn is_user_wave25_route(path: &str) -> bool {
    matches!(
        path,
        "/console/api/user/objects/copy"
            | "/console/api/user/objects/presign"
            | "/console/api/user/objects/summary"
            | "/console/api/user/files/rename"
            | "/console/api/user/registry/repositories"
            | "/console/api/user/tables"
            | "/console/api/user/volumes"
            | "/console/api/user/webhooks"
            | "/console/api/user/sts/credentials"
            | "/console/api/user/endpoints"
            | "/console/api/user/branches"
            | "/console/api/user/projections"
            | "/console/api/user/autorag"
    ) || path.starts_with("/console/api/user/branches/")
        || path.starts_with("/console/api/user/projections/")
        || path.starts_with("/console/api/user/autorag/")
        || path.starts_with("/console/api/user/tables/")
        || path.starts_with("/console/api/user/volumes/")
        || path.starts_with("/console/api/user/webhooks/")
}

pub(super) fn map_user_error_response(err: &UserApiError) -> Response<BoxBody> {
    match err {
        UserApiError::Forbidden(msg) => boxed_text(403, msg),
        UserApiError::Core(core) => map_error_response(core),
    }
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

        let is_get = *req.method() == Method::GET;
        let is_post = *req.method() == Method::POST;
        if !matches!(*req.method(), Method::GET | Method::HEAD)
            && let Err(_err) = self.authority.check_write_allowed(&auth.principal, None)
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
        let body_bytes = if is_post {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let val = self
            .dispatch_user_wave25(&auth, is_get, is_post, &path, &query, &body_bytes)
            .await?;
        Ok(json_response(&val)?)
    }

    async fn dispatch_user_wave25(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (false, true, "/console/api/user/objects/copy") => {
                let req: CopyObjectRequest = parse_json(body_bytes)?;
                self.user_ops.copy_object(auth, req).await
            }
            (false, true, "/console/api/user/objects/presign") => {
                let req: PresignObjectRequest = parse_json(body_bytes)?;
                Ok(to_val(self.user_ops.presign_object(auth, req).await?)?)
            }
            (true, false, "/console/api/user/objects/summary") => {
                let params = parse_query(query);
                let bucket = params
                    .get("bucket")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(Error::InvalidArgument("bucket query parameter required"))?;
                Ok(to_val(self.user_ops.bucket_summary(auth, bucket).await?)?)
            }
            (false, true, "/console/api/user/files/rename") => {
                let req: RenameFileRequest = parse_json(body_bytes)?;
                self.user_ops.rename_file(auth, req).await
            }
            (false, true, "/console/api/user/registry/repositories") => {
                let req: CreateRepositoryRequest = parse_json(body_bytes)?;
                self.user_ops.create_repository(auth, req).await
            }
            (true, false, "/console/api/user/tables") => {
                Ok(to_val(self.user_ops.list_tables(auth).await?)?)
            }
            (false, true, "/console/api/user/tables") => {
                let req: CreateUserTableRequest = parse_json(body_bytes)?;
                self.user_ops.create_table(auth, req).await
            }
            (false, true, p) if p.starts_with("/console/api/user/tables/") => {
                self.dispatch_user_table_subroute(auth, p, body_bytes).await
            }
            (true, false, "/console/api/user/volumes") => {
                Ok(to_val(self.user_ops.list_volumes(auth).await?)?)
            }
            (true, false, p) if p.starts_with("/console/api/user/volumes/") => {
                let rest = p.strip_prefix("/console/api/user/volumes/").unwrap_or("");
                let vol_id = rest.strip_suffix("/snapshots").ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                let snapshots = self.user_ops.list_volume_snapshots(auth, vol_id).await?;
                Ok(serde_json::json!({ "snapshots": snapshots }))
            }
            (false, true, p) if p.starts_with("/console/api/user/volumes/") => {
                self.dispatch_user_volume_post(auth, p, body_bytes).await
            }
            (true, false, "/console/api/user/webhooks") => {
                let hooks = self.user_ops.list_webhooks(auth).await?;
                Ok(serde_json::json!({ "hooks": hooks }))
            }
            (false, true, "/console/api/user/webhooks") => {
                let req: HookUpsertRequest = parse_json(body_bytes)?;
                Ok(to_val(self.user_ops.upsert_webhook(auth, req).await?)?)
            }
            (false, true, "/console/api/user/webhooks/test") => {
                let req: HookTestRequest = parse_json(body_bytes)?;
                self.user_ops.test_webhook(auth, req).await
            }
            (true, false, "/console/api/user/webhooks/dlq") => {
                let entries = self.user_ops.list_webhook_dlq(auth).await?;
                Ok(serde_json::json!({ "entries": entries }))
            }
            (false, true, p)
                if p.starts_with("/console/api/user/webhooks/dlq/") && p.ends_with("/replay") =>
            {
                let id = p
                    .strip_prefix("/console/api/user/webhooks/dlq/")
                    .and_then(|s| s.strip_suffix("/replay"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                self.user_ops.replay_webhook_dlq(auth, id).await
            }
            (false, true, p)
                if p.starts_with("/console/api/user/webhooks/") && p.ends_with("/delete") =>
            {
                let id = p
                    .strip_prefix("/console/api/user/webhooks/")
                    .and_then(|s| s.strip_suffix("/delete"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                self.user_ops.delete_webhook(auth, id).await
            }
            (false, true, "/console/api/user/sts/credentials") => {
                let req: StsCredentialsRequest = parse_json(body_bytes)?;
                Ok(to_val(
                    self.user_ops.issue_sts_credentials(auth, req).await?,
                )?)
            }
            (true, false, "/console/api/user/endpoints") => Ok(to_val(self.user_ops.endpoints())?),
            (_, _, p)
                if p == "/console/api/user/branches"
                    || p.starts_with("/console/api/user/branches/") =>
            {
                self.handle_user_branches(auth, is_get, is_post, p, query, body_bytes)
                    .await
            }
            (_, _, p)
                if p == "/console/api/user/projections"
                    || p.starts_with("/console/api/user/projections/") =>
            {
                self.handle_user_projections(auth, is_get, is_post, p, query, body_bytes)
                    .await
            }
            (_, _, p)
                if p == "/console/api/user/autorag"
                    || p.starts_with("/console/api/user/autorag/") =>
            {
                self.handle_user_autorag(auth, is_get, is_post, p, query, body_bytes)
                    .await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_table_subroute(
        &self,
        auth: &UserHttpAuth,
        path: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        let rest = path
            .strip_prefix("/console/api/user/tables/")
            .ok_or(Error::NotFound)?;
        if let Some(name) = rest.strip_suffix("/items/query") {
            validate_segment_id(name)?;
            let req: TableItemsQueryRequest = parse_json(body_bytes)?;
            self.user_ops
                .validate_user_branch_selector(auth, req.branch_name.as_deref())
                .await?;
            return Ok(to_val(
                self.user_ops.query_table_items(auth, name, req).await?,
            )?);
        }
        if let Some(name) = rest.strip_suffix("/items/put") {
            validate_segment_id(name)?;
            let req: PutUserTableItemRequest = parse_json(body_bytes)?;
            self.user_ops
                .validate_user_branch_selector(auth, req.branch_name.as_deref())
                .await?;
            return self.user_ops.put_table_item(auth, name, req.item).await;
        }
        if let Some(name) = rest.strip_suffix("/items/update") {
            validate_segment_id(name)?;
            let req: UpdateUserTableItemRequest = parse_json(body_bytes)?;
            self.user_ops
                .validate_user_branch_selector(auth, req.branch_name.as_deref())
                .await?;
            return self
                .user_ops
                .update_table_item(auth, name, req.key, req.updates)
                .await;
        }
        if let Some(name) = rest.strip_suffix("/items/delete") {
            validate_segment_id(name)?;
            let req: DeleteUserTableItemRequest = parse_json(body_bytes)?;
            self.user_ops
                .validate_user_branch_selector(auth, req.branch_name.as_deref())
                .await?;
            return self.user_ops.delete_table_item(auth, name, req.key).await;
        }
        if let Some(name) = rest.strip_suffix("/delete") {
            validate_segment_id(name)?;
            return self.user_ops.delete_table(auth, name).await;
        }
        if let Some(name) = rest.strip_suffix("/hybrid-search") {
            validate_segment_id(name)?;
            self.user_ops.authorize_table(auth, name, "query").await?;
            let provider = Arc::clone(self.ops.provider());
            let table = name.to_owned();
            let req: ConsoleHybridSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_hybrid_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return Ok(to_val(resp)?);
        }
        if let Some(name) = rest.strip_suffix("/multivec-search") {
            validate_segment_id(name)?;
            self.user_ops.authorize_table(auth, name, "query").await?;
            let provider = Arc::clone(self.ops.provider());
            let table = name.to_owned();
            let req: ConsoleMultiVecSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_multivec_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return Ok(to_val(resp)?);
        }
        Err(Error::NotFound.into())
    }

    async fn dispatch_user_volume_post(
        &self,
        auth: &UserHttpAuth,
        path: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        let rest = path
            .strip_prefix("/console/api/user/volumes/")
            .ok_or(Error::NotFound)?;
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
}
