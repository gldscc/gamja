#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space backend operations for `gamja-console` (Wave 2.5).

pub use crate::user_storage_ops::{
    BucketIlmRuleSummary, BucketQuotaIlmSummary, CopyObjectRequest, CreateRepositoryRequest,
    PresignObjectRequest, PresignObjectResponse, RenameFileRequest,
};
use crate::{
    autorag_ops::AutoRagCatalogService,
    branch_ops::BranchCatalogService,
    encode_hex,
    http_router::user_routes::UserHttpAuth,
    ops_proxy::OpsProxyService,
    projection_ops::ProjectionCatalogService,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_tables_ops::{
        CreateUserTableRequest, TableItemsQueryRequest, TableItemsResponse, TableOpError,
        UserTablesResponse, authorize_table_access, create_user_table, delete_table_item,
        delete_user_table, eval_effective_rules, list_scoped_tables, put_table_item,
        query_table_items, update_table_item,
    },
    user_volumes_hooks::{StoredVolumeRecord, VolumeSnapshot},
};
use auth::Authority;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use contracts::StateStore;
use hmac::{Hmac, Mac};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
use transport::PooledStateClient;
use zeroize::Zeroizing;

const MAX_AUTHORITY_REPLY_BYTES: usize = 512 * 1024;

#[derive(Debug)]
pub enum UserApiError {
    Forbidden(&'static str),
    Core(Error),
}

impl From<Error> for UserApiError {
    fn from(err: Error) -> Self {
        Self::Core(err)
    }
}

impl From<TableOpError> for UserApiError {
    fn from(err: TableOpError) -> Self {
        match err {
            TableOpError::Forbidden(msg) => Self::Forbidden(msg),
            TableOpError::Core(e) => Self::Core(e),
        }
    }
}

pub type ApiResult<T> = std::result::Result<T, UserApiError>;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StsCredentialsRequest {
    pub duration_secs: u64,
    pub scope: String,
    #[serde(default)]
    pub role_session_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StsCredentialsResponse {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: u64,
    pub scope: String,
    pub arn: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UserEndpointsResponse {
    pub s3: Option<String>,
    pub table: Option<String>,
    pub dynamodb: Option<String>,
    pub registry: Option<String>,
    pub webdav: Option<String>,
    pub nfs: Option<String>,
}

#[derive(Default)]
pub(crate) struct UserFallbackState {
    pub table_owners: BTreeMap<String, String>,
    pub volumes: BTreeMap<String, StoredVolumeRecord>,
    pub snapshots: BTreeMap<String, BTreeMap<String, VolumeSnapshot>>,
    pub next_snap_seq: u64,
}

pub struct UserOpsService {
    pub(crate) authority: Arc<Authority>,
    pub(crate) authority_addr: SocketAddr,
    pub(crate) ops: Arc<OpsProxyService>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<RemoteFileShareStorage>,
    pub(crate) state: Option<PooledStateClient>,
    pub(crate) branches: BranchCatalogService,
    pub(crate) projections: ProjectionCatalogService,
    pub(crate) autorag: AutoRagCatalogService,
    pub(crate) fallback: Mutex<UserFallbackState>,
    hmac_key: Zeroizing<[u8; 32]>,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) public_origin: String,
}

impl UserOpsService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authority: Arc<Authority>,
        authority_addr: SocketAddr,
        ops: Arc<OpsProxyService>,
        bucket_storage: Arc<RemoteBucketStorage>,
        file_share_storage: Arc<RemoteFileShareStorage>,
        public_origin: String,
        endpoints: UserEndpointsResponse,
    ) -> Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| Error::Backend(Box::new(e)))?;
        let state = ops
            .provider()
            .agent_pool()
            .pooled_state("web-multipart")
            .ok();
        let branch_state = ops.provider().agent_pool().pooled_state("branches").ok();
        let proj_state = ops.provider().agent_pool().pooled_state("projections").ok();
        let autorag_state = ops.provider().agent_pool().pooled_state("autorag").ok();
        Ok(Self {
            authority,
            authority_addr,
            ops,
            bucket_storage,
            file_share_storage,
            state,
            branches: BranchCatalogService::new(branch_state),
            projections: ProjectionCatalogService::new(proj_state),
            autorag: AutoRagCatalogService::new(autorag_state),
            fallback: Mutex::new(UserFallbackState::default()),
            hmac_key: Zeroizing::new(key),
            endpoints,
            public_origin,
        })
    }

    pub fn endpoints(&self) -> &UserEndpointsResponse {
        &self.endpoints
    }

    pub(crate) async fn is_rbac_configured(&self) -> Result<bool> {
        Ok(self.authority.status().await?.rbac_configured)
    }

    pub async fn list_tables(&self, auth: &UserHttpAuth) -> ApiResult<UserTablesResponse> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let principal = auth.principal.clone();
        let is_admin = auth.is_admin;
        let rules = auth.effective_rules().to_vec();
        Ok(tokio::task::spawn_blocking(move || {
            list_scoped_tables(
                &pool,
                ctrl.as_ref(),
                &principal,
                is_admin,
                rbac,
                &rules,
                &owners,
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("list tables failed".into()))?)
    }

    pub async fn create_table(
        &self,
        auth: &UserHttpAuth,
        req: CreateUserTableRequest,
    ) -> ApiResult<Value> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        authorize_table_access(
            &auth.principal,
            auth.is_admin,
            rbac,
            auth.effective_rules(),
            &req.name,
            "create",
            owners.get(&req.name).map(String::as_str),
        )?;
        let table_name = req.name.clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let view = tokio::task::spawn_blocking(move || create_user_table(ctrl.as_ref(), req))
            .await
            .map_err(|_| Error::ResourceExhausted("create table failed".into()))??;
        self.save_table_owner(&table_name, &auth.principal)?;
        Ok(serde_json::to_value(view).map_err(|e| Error::Backend(Box::new(e)))?)
    }

    pub async fn authorize_table(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        action: &str,
    ) -> ApiResult<()> {
        let rbac = self.is_rbac_configured().await?;
        let owners = self.load_table_owners()?;
        authorize_table_access(
            &auth.principal,
            auth.is_admin,
            rbac,
            auth.effective_rules(),
            table_name,
            action,
            owners.get(table_name).map(String::as_str),
        )?;
        Ok(())
    }

    pub async fn delete_table(&self, auth: &UserHttpAuth, table_name: &str) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete").await?;
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        tokio::task::spawn_blocking(move || delete_user_table(ctrl.as_ref(), &name))
            .await
            .map_err(|_| Error::ResourceExhausted("delete table failed".into()))??;
        self.remove_table_owner(table_name);
        Ok(serde_json::json!({ "deleted": true, "table_name": table_name }))
    }

    pub async fn query_table_items(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: TableItemsQueryRequest,
    ) -> ApiResult<TableItemsResponse> {
        self.authorize_table(auth, table_name, "query").await?;
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        Ok(
            tokio::task::spawn_blocking(move || {
                query_table_items(&pool, ctrl.as_ref(), &name, req)
            })
            .await
            .map_err(|_| Error::ResourceExhausted("table query failed".into()))??,
        )
    }

    pub async fn put_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        item: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "put").await?;
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        Ok(
            tokio::task::spawn_blocking(move || put_table_item(&pool, ctrl.as_ref(), &name, item))
                .await
                .map_err(|_| Error::ResourceExhausted("table put failed".into()))??,
        )
    }

    pub async fn update_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        key: Value,
        updates: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "update").await?;
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        Ok(tokio::task::spawn_blocking(move || {
            update_table_item(&pool, ctrl.as_ref(), &name, key, updates)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("table update failed".into()))??)
    }

    pub async fn delete_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        key: Value,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete").await?;
        let pool = self.ops.provider().agent_pool().clone();
        let ctrl = self.ops.provider().controller_client().cloned();
        let name = table_name.to_owned();
        Ok(
            tokio::task::spawn_blocking(move || {
                delete_table_item(&pool, ctrl.as_ref(), &name, key)
            })
            .await
            .map_err(|_| Error::ResourceExhausted("table delete failed".into()))??,
        )
    }

    pub async fn issue_sts_credentials(
        &self,
        auth: &UserHttpAuth,
        req: StsCredentialsRequest,
    ) -> ApiResult<StsCredentialsResponse> {
        if !(900..=43_200).contains(&req.duration_secs) {
            return Err(
                Error::InvalidArgument("STS duration_secs must be within 900..=43200").into(),
            );
        }
        let scope = req.scope.trim().to_ascii_lowercase();
        if !matches!(scope.as_str(), "all" | "s3" | "dynamodb") {
            return Err(Error::InvalidArgument("STS scope must be all, s3, or dynamodb").into());
        }
        let session_name = match req
            .role_session_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => {
                if !(2..=64).contains(&name.len())
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
                {
                    return Err(Error::InvalidArgument("invalid STS role_session_name").into());
                }
                name.to_owned()
            }
            None => auth
                .principal
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(*c))
                .take(64)
                .collect::<String>(),
        };
        if self.is_rbac_configured().await?
            && !auth.is_admin
            && auth
                .effective_rules()
                .iter()
                .any(|r| r.effect == "deny" && r.resource == "credentials")
            && !eval_effective_rules(auth.effective_rules(), "credentials", "create", "*")
        {
            return Err(UserApiError::Forbidden("STS issuance denied by RBAC"));
        }

        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|e| Error::Backend(Box::new(e)))?;
        let access_key_id = format!("GJAS{}", encode_hex(&rnd).to_ascii_uppercase());
        let expiration = now_secs().saturating_add(req.duration_secs);
        let secret_access_key = STANDARD.encode(self.hmac_sign(
            b"gamja-user-sts-secret-v1",
            format!("{access_key_id}:{}:{scope}:{expiration}", auth.principal).as_bytes(),
        )?);
        let claims = format!(
            "v1.{}.{scope}.{expiration}.{access_key_id}.{session_name}",
            auth.principal
        );
        let sig =
            URL_SAFE_NO_PAD.encode(self.hmac_sign(b"gamja-user-sts-token-v1", claims.as_bytes())?);
        let session_token = format!("{}.{sig}", URL_SAFE_NO_PAD.encode(claims.as_bytes()));
        let role_label = if session_name.is_empty() {
            "user"
        } else {
            &session_name
        };
        Ok(StsCredentialsResponse {
            access_key_id,
            secret_access_key,
            session_token,
            expiration,
            scope: scope.clone(),
            arn: Some(format!(
                "arn:aws:sts::000000000000:assumed-role/gamja-user-{scope}/{role_label}"
            )),
        })
    }

    pub(crate) fn hmac_sign(&self, domain: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_key.as_ref())
            .map_err(|_| Error::InvalidArgument("invalid runtime HMAC key"))?;
        mac.update(domain);
        mac.update(b"\0");
        mac.update(msg);
        Ok(mac.finalize().into_bytes().into())
    }

    pub(crate) async fn delegate_authority_post(
        &self,
        auth: &UserHttpAuth,
        path: &str,
        payload: &Value,
    ) -> ApiResult<Value> {
        let body = serde_json::to_vec(payload).map_err(|e| Error::Backend(Box::new(e)))?;
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(
                http::header::COOKIE,
                format!("gamja_session={}", auth.cookie),
            )
            .header("origin", self.public_origin.as_str())
            .header("x-csrf-token", auth.csrf_token.as_str())
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| Error::Backend(Box::new(e)))?;
        req.headers_mut()
            .insert(http::header::HOST, HeaderValue::from_static("127.0.0.1"));

        let stream = TcpStream::connect(self.authority_addr)
            .await
            .map_err(|_| Error::ResourceExhausted("authority unavailable".into()))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Error::ResourceExhausted("authority handshake failed".into()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .map_err(|_| Error::ResourceExhausted("authority request timed out".into()))?
            .map_err(|_| Error::ResourceExhausted("authority proxy error".into()))?;

        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_AUTHORITY_REPLY_BYTES)
            .collect()
            .await
            .map_err(|_| Error::ResourceExhausted("authority reply exceeds 512 KiB".into()))?
            .to_bytes();

        match status {
            StatusCode::OK | StatusCode::ACCEPTED | StatusCode::CREATED => {
                if bytes.is_empty() {
                    Ok(serde_json::json!({ "ok": true }))
                } else {
                    Ok(serde_json::from_slice(&bytes)
                        .unwrap_or_else(|_| serde_json::json!({ "ok": true })))
                }
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(UserApiError::Forbidden("operation denied by authority"))
            }
            StatusCode::BAD_REQUEST => {
                Err(Error::InvalidArgument("authority rejected invalid request").into())
            }
            StatusCode::NOT_FOUND => Err(Error::NotFound.into()),
            StatusCode::CONFLICT => Err(Error::Conflict("storage conflict".into()).into()),
            StatusCode::TOO_MANY_REQUESTS => {
                Err(Error::ResourceExhausted("authority rate limited".into()).into())
            }
            _ => Err(Error::Backend(Box::new(std::io::Error::other(format!(
                "authority returned HTTP {}",
                status.as_u16()
            ))))
            .into()),
        }
    }

    pub(crate) fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        let mut map = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("table owner lock poisoned".into()))?
            .table_owners
            .clone();
        if let Some(state) = &self.state {
            let mut after: Option<String> = None;
            for _ in 0..8 {
                let Ok(page) = state.list(
                    "cu/table-owner/",
                    after.as_deref(),
                    contracts::state::MAX_STATE_BATCH,
                ) else {
                    break;
                };
                for key in page.keys {
                    if let Some(name) = key.strip_prefix("cu/table-owner/")
                        && let Ok(Some(raw)) = state.load(&key)
                        && let Ok(owner) = String::from_utf8(raw.to_vec())
                    {
                        map.insert(name.to_owned(), owner);
                    }
                }
                if page.next_cursor.is_none() {
                    break;
                }
                after = page.next_cursor;
            }
        }
        Ok(map)
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        if let Some(state) = &self.state {
            let _ = state.save(&format!("cu/table-owner/{table}"), owner.as_bytes());
        }
        if let Ok(mut guard) = self.fallback.lock() {
            guard
                .table_owners
                .insert(table.to_owned(), owner.to_owned());
        }
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) {
        if let Some(state) = &self.state {
            let _ = state.remove(&format!("cu/table-owner/{table}"));
        }
        if let Ok(mut guard) = self.fallback.lock() {
            guard.table_owners.remove(table);
        }
    }
}

pub(crate) fn validate_segment(val: &str, msg: &'static str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(msg));
    }
    Ok(())
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
