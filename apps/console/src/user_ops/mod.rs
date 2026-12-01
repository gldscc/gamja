#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space backend operations for `gamja-console` (Wave 2.5).

mod backend;
mod sts;
mod tables;

pub use crate::shared::error_mapper::{ApiResult, UserApiError};
pub(crate) use crate::shared::{now_ms, now_secs, validate_segment};
pub use crate::user_storage_ops::{
    BucketIlmRuleSummary, BucketQuotaIlmSummary, CopyObjectRequest, CreateRepositoryRequest,
    PresignObjectRequest, PresignObjectResponse, RenameFileRequest,
};
pub(crate) use backend::{InMemoryUserStateBackend, StateStoreUserStateBackend, UserStateBackend};
pub use sts::{StsCredentialsRequest, StsCredentialsResponse};

use crate::{
    autorag_ops::AutoRagCatalogService,
    branch_ops::BranchCatalogService,
    ops_proxy::OpsProxyService,
    projection_ops::ProjectionCatalogService,
    shared::{error_mapper::ConsoleErrorMapper, proxy_transport::ProxyTransport},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use auth::Authority;
use bytes::Bytes;
use contracts::StateStore;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderValue, Method, Request};
use http_body_util::Full;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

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
    pub(crate) authority_addr: SocketAddr,
    pub(crate) ops: Arc<OpsProxyService>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<RemoteFileShareStorage>,
    pub(crate) user_state: Arc<dyn UserStateBackend>,
    pub(crate) branches: BranchCatalogService,
    pub(crate) projections: ProjectionCatalogService,
    pub(crate) autorag: AutoRagCatalogService,
    hmac_key: Zeroizing<[u8; 32]>,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) public_origin: String,
}

pub struct UserOpsParams {
    pub authority: Arc<Authority>,
    pub authority_addr: SocketAddr,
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
            authority_addr,
            ops,
            bucket_storage,
            file_share_storage,
            public_origin,
            endpoints,
        } = params;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| Error::Backend(Box::new(e)))?;
        let pool = ops.provider().agent_pool();
        let user_state: Arc<dyn UserStateBackend> = match pool.pooled_state("web-multipart").ok() {
            Some(store) => Arc::new(StateStoreUserStateBackend::new(
                Arc::new(store) as Arc<dyn StateStore>
            )),
            None => Arc::new(InMemoryUserStateBackend::default()),
        };
        let branch_state = pool.pooled_state("branches").ok();
        let proj_state = pool.pooled_state("projections").ok();
        let autorag_state = pool.pooled_state("autorag").ok();
        Ok(Self {
            authority,
            authority_addr,
            ops,
            bucket_storage,
            file_share_storage,
            user_state,
            branches: BranchCatalogService::new(branch_state),
            projections: ProjectionCatalogService::new(proj_state),
            autorag: AutoRagCatalogService::new(autorag_state),
            hmac_key: Zeroizing::new(key),
            endpoints,
            public_origin,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_state_store(mut self, state: Option<Arc<dyn StateStore>>) -> Self {
        self.user_state = match state {
            Some(store) => Arc::new(StateStoreUserStateBackend::new(store)),
            None => Arc::new(InMemoryUserStateBackend::default()),
        };
        self
    }

    pub fn endpoints(&self) -> &UserEndpointsResponse {
        &self.endpoints
    }

    pub(crate) async fn is_rbac_configured(&self) -> Result<bool> {
        Ok(self.authority.status().await?.rbac_configured)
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
        auth: &crate::http_router::user_routes::UserHttpAuth,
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

        let (status, _, bytes) = ProxyTransport::send_buffered_tcp(
            self.authority_addr,
            None,
            AUTHORITY_REQUEST_TIMEOUT,
            req,
            MAX_AUTHORITY_REPLY_BYTES,
        )
        .await
        .map_err(|e| e.into_core_error())?;

        ConsoleErrorMapper::map_authority_status(status)?;
        if bytes.is_empty() {
            Ok(serde_json::json!({ "ok": true }))
        } else {
            Ok(
                serde_json::from_slice(&bytes)
                    .unwrap_or_else(|_| serde_json::json!({ "ok": true })),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        provider::ClusterProvider,
        shared::tests::TestStateStore,
        user_volumes_hooks::{StoredVolumeRecord, VolumeSnapshot},
    };
    use http::StatusCode;
    use std::net::Ipv4Addr;
    use transport::{AgentEndpoint, AgentPool, AgentPoolConfig};

    async fn test_user_ops(state: Option<Arc<dyn StateStore>>) -> UserOpsService {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.allow_insecure_loopback = true;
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
            authority_addr: lo,
            ops: Arc::new(
                OpsProxyService::new(
                    Arc::new(ClusterProvider::new(pool.clone(), None, false)),
                    None,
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
        let failing = test_user_ops(Some(Arc::new(TestStateStore::failing()))).await;
        let is_503 =
            |e: Error| ConsoleErrorMapper::status_code(&e) == StatusCode::SERVICE_UNAVAILABLE;
        let vol: StoredVolumeRecord = serde_json::from_str(r#"{"id":"vol-fail-1","namespace":"alice","capacity_bytes":1024,"used_bytes":0,"tier":"nvme","mount_state":"Detached","owner":"alice","generation":1}"#).unwrap();
        let snap: VolumeSnapshot = serde_json::from_str(r#"{"snap_id":"snap-fail-1","volume_id":"vol-fail-1","name":"s1","size_bytes":1024,"state":"ready","created_at_ms":2}"#).unwrap();
        assert!(
            is_503(failing.save_table_owner("orders", "alice").unwrap_err())
                && is_503(failing.remove_table_owner("seeded").unwrap_err())
                && is_503(failing.save_volume(&vol).unwrap_err())
                && is_503(failing.save_snapshot(&snap).unwrap_err())
                && failing.load_table_owners()?.is_empty()
                && failing.find_volume("vol-fail-1")?.is_none()
        );

        for svc in [
            test_user_ops(Some(Arc::new(TestStateStore::mem()))).await,
            test_user_ops(None).await,
        ] {
            svc.save_table_owner("orders", "alice")?;
            assert_eq!(
                svc.load_table_owners()?.get("orders").map(String::as_str),
                Some("alice")
            );
            svc.remove_table_owner("orders")?;
            assert!(svc.load_table_owners()?.is_empty());

            svc.save_volume(&vol)?;
            assert!(svc.find_volume("vol-fail-1")?.is_some());
            svc.save_snapshot(&snap)?;
            assert_eq!(svc.user_state.load_snapshots("vol-fail-1")?.len(), 1);
        }
        Ok(())
    }
}
