#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space backend operations for `gamja-console` (Wave 2.5).

mod backend;
mod sts;
mod tables;

pub use crate::shared::error_mapper::{ApiResult, UserApiError};
pub(crate) use crate::shared::{now_ms, now_secs};
pub use crate::user::storage_ops::{
    CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest, RenameFileRequest,
};
#[cfg(test)]
pub(crate) use backend::InMemoryUserStateBackend;
pub(crate) use backend::{
    StateStoreUserStateBackend, UnavailableUserStateBackend, UserStateBackend,
};
pub use sts::StsCredentialsRequest;

use crate::{
    autorag_ops::AutoRagCatalogService,
    branch_ops::BranchCatalogService,
    ops_proxy::OpsProxyService,
    projection_ops::ProjectionCatalogService,
    shared::error_mapper::ConsoleErrorMapper,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_volumes_hooks::block_client::BlockVolumeCatalog,
};
use auth::Authority;
use bytes::Bytes;
use contracts::StateStore;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

const MAX_AUTHORITY_REPLY_BYTES: usize = 512 * 1024;
const AUTHORITY_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize)]
pub struct UserEndpointsResponse {
    pub s3: Option<String>,
    pub table: Option<String>,
    pub dynamodb: Option<String>,
    pub registry: Option<String>,
    pub webdav: Option<String>,
    pub nfs: Option<String>,
}

pub struct UserOpsService {
    pub(crate) authority: Arc<Authority>,
    pub(crate) ops: Arc<OpsProxyService>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<RemoteFileShareStorage>,
    pub(crate) user_state: Arc<dyn UserStateBackend>,
    pub(crate) branches: BranchCatalogService,
    pub(crate) block_volumes: BlockVolumeCatalog,
    pub(crate) projections: ProjectionCatalogService,
    pub(crate) autorag: AutoRagCatalogService,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) public_origin: String,
}

pub struct UserOpsParams {
    pub authority: Arc<Authority>,
    pub ops: Arc<OpsProxyService>,
    pub bucket_storage: Arc<RemoteBucketStorage>,
    pub file_share_storage: Arc<RemoteFileShareStorage>,
    pub public_origin: String,
    pub endpoints: UserEndpointsResponse,
}

impl UserOpsService {
    pub fn new(params: UserOpsParams) -> Result<Self> {
        let UserOpsParams {
            authority,
            ops,
            bucket_storage,
            file_share_storage,
            public_origin,
            endpoints,
        } = params;
        let pool = ops.provider().agent_pool();
        let user_state: Arc<dyn UserStateBackend> = match pool.pooled_state("web-multipart").ok() {
            Some(store) => Arc::new(StateStoreUserStateBackend::new(
                Arc::new(store) as Arc<dyn StateStore>
            )),
            None => Arc::new(UnavailableUserStateBackend),
        };
        let branch_state: Option<Arc<dyn StateStore>> = pool
            .pooled_state(contracts::branch::BRANCH_STATE_NS)
            .ok()
            .map(|s| Arc::new(s) as Arc<dyn StateStore>);
        let proj_state = pool
            .pooled_state(contracts::projection::PROJECTION_STATE_NS)
            .ok();
        let autorag_state = pool
            .pooled_state(contracts::auto_rag::AUTO_RAG_STATE_NS)
            .ok();
        Ok(Self {
            authority,
            ops,
            bucket_storage,
            file_share_storage,
            user_state,
            branches: BranchCatalogService::with_store(branch_state.clone()),
            block_volumes: BlockVolumeCatalog::with_store(branch_state),
            projections: ProjectionCatalogService::new(proj_state),
            autorag: AutoRagCatalogService::new(autorag_state),
            endpoints,
            public_origin,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_state_store(mut self, state: Option<Arc<dyn StateStore>>) -> Self {
        self.user_state = match state {
            Some(store) => Arc::new(StateStoreUserStateBackend::new(store)),
            None => Arc::new(UnavailableUserStateBackend),
        };
        self
    }

    #[cfg(test)]
    pub(crate) fn with_branch_store(mut self, state: Option<Arc<dyn StateStore>>) -> Self {
        self.branches = BranchCatalogService::with_store(state.clone());
        self.block_volumes = BlockVolumeCatalog::with_store(state);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_user_state_backend(mut self, backend: Arc<dyn UserStateBackend>) -> Self {
        self.user_state = backend;
        self
    }

    pub fn endpoints(&self) -> &UserEndpointsResponse {
        &self.endpoints
    }

    pub(crate) async fn authorize_authz(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        action: &str,
        resource: &str,
    ) -> ApiResult<bool> {
        crate::shared::auth_gate::authorize_action(&self.authority, auth, action, resource).await
    }

    pub(crate) async fn require_authz(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        action: &str,
        resource: &str,
        denied_msg: &'static str,
    ) -> ApiResult<()> {
        crate::shared::auth_gate::require_authorized(
            &self.authority,
            auth,
            action,
            resource,
            denied_msg,
        )
        .await
    }

    pub(crate) async fn authorize_authz_batch(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        checks: &[(String, String)],
    ) -> ApiResult<Vec<bool>> {
        crate::shared::auth_gate::authorize_batch(&self.authority, auth, checks).await
    }

    pub(crate) async fn delegate_authority_post(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        path: &str,
        payload: &Value,
    ) -> ApiResult<Value> {
        let body = serde_json::to_vec(payload).map_err(Error::backend)?;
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
            .map_err(Error::backend)?;
        req.headers_mut()
            .insert(http::header::HOST, HeaderValue::from_static("127.0.0.1"));
        if self.public_origin.starts_with("https://") {
            req.headers_mut()
                .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        }

        let resp = tokio::time::timeout(
            AUTHORITY_REQUEST_TIMEOUT,
            self.authority
                .handle_buffered_http_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )
        .await
        // The in-process authority may already have applied the command when
        // the deadline drops it, so a timeout is an unknown outcome, not a
        // retryable capacity error.
        .map_err(|_| Error::OutcomeUnknown("authority request timed out".into()))?;
        let status = resp.status();
        let body =
            streaming::http::collect_limited_body(resp.into_body(), MAX_AUTHORITY_REPLY_BYTES)
                .await;
        authority_command_reply(status, body)
    }
}

/// Decide the result of a delegated authority command from its reply.
///
/// A rejection status is final whatever its body. Once the authority accepted
/// and acted on the command, a reply that cannot be read leaves the caller
/// without its result, so the outcome is reported as unknown rather than as a
/// retryable or definite failure.
fn authority_command_reply(
    status: StatusCode,
    body: std::result::Result<Bytes, streaming::http::BodyReadError>,
) -> ApiResult<Value> {
    ConsoleErrorMapper::map_authority_status(status)?;
    let bytes = body.map_err(|err| Error::OutcomeUnknown(err.message().into()))?;
    if bytes.is_empty() {
        Ok(serde_json::json!({ "ok": true }))
    } else {
        Ok(serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({ "ok": true })))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn authority_command_reply_never_turns_a_lost_reply_into_a_definite_failure() {
        use streaming::http::BodyReadError;
        for lost in [BodyReadError::TooLarge, BodyReadError::StreamFailed] {
            assert!(matches!(
                authority_command_reply(StatusCode::OK, Err(lost)),
                Err(UserApiError::Core(Error::OutcomeUnknown(_)))
            ));
        }
        assert!(matches!(
            authority_command_reply(StatusCode::CONFLICT, Err(BodyReadError::TooLarge)),
            Err(UserApiError::Core(Error::Conflict(_)))
        ));
        assert!(matches!(
            authority_command_reply(StatusCode::FORBIDDEN, Ok(Bytes::new())),
            Err(UserApiError::Forbidden(_))
        ));
        assert_eq!(
            authority_command_reply(StatusCode::OK, Ok(Bytes::from_static(br#"{"id":7}"#)))
                .unwrap(),
            serde_json::json!({ "id": 7 })
        );
        assert_eq!(
            authority_command_reply(StatusCode::CREATED, Ok(Bytes::new())).unwrap(),
            serde_json::json!({ "ok": true })
        );
    }
    use crate::{
        provider::ClusterProvider, shared::tests::TestStateStore,
        user_volumes_hooks::VolumeOwnerMeta,
    };
    use std::net::SocketAddr;
    use transport::{AgentEndpoint, AgentPool, AgentPoolConfig};

    pub(crate) async fn test_user_ops(state: Option<Arc<dyn StateStore>>) -> UserOpsService {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(Arc::new(TestStateStore::mem()), cfg)
            .await
            .unwrap();
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool =
            AgentPool::direct(AgentEndpoint::direct(lo), AgentPoolConfig::loopback("tok")).unwrap();
        let cat = Arc::new(pool.pooled_catalog());
        let p2 = pool.clone();
        UserOpsService::new(UserOpsParams {
            authority,
            ops: Arc::new(
                OpsProxyService::new(
                    Arc::new(ClusterProvider::new(pool.clone(), None, false)),
                    None,
                    true,
                )
                .unwrap(),
            ),
            bucket_storage: Arc::new(RemoteBucketStorage::new(
                cat.clone() as _,
                Arc::new(pool.pooled_objects(None, Some("user")).unwrap()),
            )),
            file_share_storage: Arc::new(RemoteFileShareStorage::new(
                cat as _,
                Arc::new(move |ds| Arc::new(p2.pooled_files(Some(ds)))),
                "127.0.0.1".into(),
                2049,
            )),
            public_origin: "http://127.0.0.1:8080".into(),
            endpoints: UserEndpointsResponse {
                s3: None,
                table: None,
                dynamodb: None,
                registry: None,
                webdav: None,
                nfs: None,
            },
        })
        .unwrap()
        .with_state_store(state)
    }

    #[tokio::test]
    async fn state_save_failures_propagate_and_backends_roundtrip_cleanly() -> Result<()> {
        let failing = test_user_ops(Some(Arc::new(TestStateStore::failing())))
            .await
            .with_branch_store(Some(Arc::new(TestStateStore::failing())));
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let vol_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let meta = VolumeOwnerMeta {
            owner: Some("alice".into()),
            namespace: Some("alice".into()),
            tier: Some("nvme".into()),
            ..Default::default()
        };
        assert!(
            is_503(failing.save_table_owner("orders", "alice").unwrap_err())
                && is_503(failing.remove_table_owner("seeded").unwrap_err())
                && is_503(
                    failing
                        .user_state
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && failing.load_table_owners()?.is_empty()
                && failing.user_state.find_volume_meta(vol_id)?.is_none()
                && is_503(failing.block_volumes.list_volumes().unwrap_err())
        );

        let unavail = test_user_ops(None).await.with_branch_store(None);
        assert!(
            is_503(unavail.load_table_owners().unwrap_err())
                && is_503(unavail.save_table_owner("orders", "alice").unwrap_err())
                && is_503(unavail.remove_table_owner("orders").unwrap_err())
                && is_503(unavail.user_state.load_volume_meta().unwrap_err())
                && is_503(unavail.user_state.find_volume_meta(vol_id).unwrap_err())
                && is_503(
                    unavail
                        .user_state
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && is_503(unavail.block_volumes.list_volumes().unwrap_err())
                && is_503(unavail.block_volumes.get_volume(vol_id).unwrap_err())
        );

        for svc in [
            test_user_ops(Some(Arc::new(TestStateStore::mem()))).await,
            test_user_ops(None)
                .await
                .with_user_state_backend(Arc::new(InMemoryUserStateBackend::default())),
        ] {
            svc.save_table_owner("orders", "alice")?;
            assert_eq!(
                svc.load_table_owners()?.get("orders").map(String::as_str),
                Some("alice")
            );
            svc.remove_table_owner("orders")?;
            assert!(svc.load_table_owners()?.is_empty());

            svc.user_state.save_volume_meta(vol_id, &meta)?;
            assert_eq!(
                svc.user_state
                    .find_volume_meta(vol_id)?
                    .and_then(|m| m.owner),
                Some("alice".into())
            );
        }
        Ok(())
    }
}
