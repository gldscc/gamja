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
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_volumes_hooks::block_client::BlockVolumeCatalog,
};
use auth::Authority;
use contracts::StateStore;
use model::Result;
use serde::Serialize;
use std::sync::Arc;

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
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        provider::ClusterProvider, shared::error_mapper::ConsoleErrorMapper,
        shared::tests::TestStateStore, user_volumes_hooks::VolumeOwnerMeta,
    };
    use http::StatusCode;
    use model::Error;
    use std::net::{Ipv4Addr, SocketAddr};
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
