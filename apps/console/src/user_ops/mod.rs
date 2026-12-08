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
#[cfg(test)]
pub(crate) use backend::UnavailableUserStateBackend;
pub(crate) use backend::{TableUserStateBackend, UserStateBackend};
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
#[cfg(test)]
use contracts::table::PlatformTableClient;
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
    pub(crate) user_registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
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
        let user_state: Arc<dyn UserStateBackend> =
            Arc::new(TableUserStateBackend::new(pool.platform_tables()));
        let branch_client = pool.branch_client().ok();
        let proj_client = pool.projection_client().ok();
        let autorag_client = pool.autorag_client().ok();
        Ok(Self {
            authority,
            ops,
            bucket_storage,
            file_share_storage,
            user_registry: None,
            user_state,
            branches: BranchCatalogService::new(branch_client.clone()),
            block_volumes: BlockVolumeCatalog::new(branch_client),
            projections: ProjectionCatalogService::new(proj_client),
            autorag: AutoRagCatalogService::new(autorag_client),
            endpoints,
            public_origin,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_platform_tables(mut self, tables: Option<PlatformTableClient>) -> Self {
        self.user_state = match tables {
            Some(t) => Arc::new(TableUserStateBackend::new(t)),
            None => Arc::new(UnavailableUserStateBackend),
        };
        self
    }

    #[cfg(test)]
    pub(crate) fn with_branch_backend(
        mut self,
        backend: Option<Arc<dyn crate::user_volumes_hooks::block_client::BlockVolumePort>>,
    ) -> Self {
        match backend {
            Some(b) => self.block_volumes = BlockVolumeCatalog::with_backend(b),
            None => {
                self.branches = BranchCatalogService::new(None);
                self.block_volumes = BlockVolumeCatalog::new(None);
            }
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn with_user_state_backend(mut self, backend: Arc<dyn UserStateBackend>) -> Self {
        self.user_state = backend;
        self
    }

    pub fn with_registry(
        mut self,
        registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
    ) -> Self {
        self.user_registry = registry;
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
        provider::ClusterProvider,
        shared::error_mapper::ConsoleErrorMapper,
        shared::tests::{test_failing_write_tables, test_tables},
        user_volumes_hooks::VolumeOwnerMeta,
    };
    use http::StatusCode;
    use model::Error;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    pub(crate) async fn test_user_ops(tables: Option<PlatformTableClient>) -> UserOpsService {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(test_tables(), cfg).await.unwrap();
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        let cat = Arc::new(pool.pooled_catalog());
        let p2 = pool.clone();
        UserOpsService::new(UserOpsParams {
            authority,
            ops: Arc::new(
                OpsProxyService::new(
                    Arc::new(ClusterProvider::new(pool.clone(), None)),
                    None,
                    true,
                )
                .unwrap(),
            ),
            bucket_storage: Arc::new(RemoteBucketStorage::new(
                cat.clone() as _,
                Arc::new(pool.pooled_objects(None, Some("user")).unwrap()),
            )),
            file_share_storage: Arc::new(crate::user_storage::new_file_share_storage(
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
        .with_platform_tables(tables)
    }

    #[tokio::test]
    async fn state_save_failures_propagate_and_backends_roundtrip_cleanly() -> Result<()> {
        let failing = test_user_ops(Some(test_failing_write_tables()))
            .await
            .with_branch_backend(None);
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

        let unavail = test_user_ops(None).await.with_branch_backend(None);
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
            test_user_ops(Some(test_tables())).await,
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

    #[tokio::test]
    async fn branch_and_autorag_ownership_checks_fail_closed_when_owner_scan_exceeds_page_cap() {
        use crate::{
            autorag_ops::InMemoryAutoRagBackend, branch_ops::InMemoryBranchBackend,
            router::user::UserHttpAuth,
        };
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            auto_rag::CreateAutoRagPolicyReq,
            branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        };
        use std::collections::BTreeMap;

        let (truncated_tables, _) = backend::tests::test_paginated_owner_tables(32, true);
        let mut ops = test_user_ops(Some(truncated_tables)).await;
        ops.branches =
            BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));
        ops.autorag =
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));

        let branch_id = BranchId::parse("tenant-a/secret-branch").unwrap();
        ops.branches
            .create_branch(&CreateBranchReq {
                branch_id: branch_id.clone(),
                parent_branch: None,
                scope: BranchScope::Namespace("shared".into()),
                as_of: None,
            })
            .unwrap();
        let policy_req: CreateAutoRagPolicyReq = serde_json::from_slice(
            br#"{"policy_id":"tenant-a-rag","source_bucket":"bucket-a","target_table":"docs_tbl"}"#,
        )
        .unwrap();
        ops.autorag.upsert_policy(&policy_req).unwrap();

        // Grant tenant-b broad non-admin IAM permissions that would allow access if the
        // owner map silently omitted tenant-a's records past the 32-page cap.
        let actor = auth::authz::ActorAuthority::root();
        ops.authority
            .authorizer()
            .store()
            .upsert_namespace(
                &actor,
                auth::authz::UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        ops.authority
            .authorizer()
            .store()
            .upsert_role(
                &actor,
                auth::authz::UpsertRoleInput {
                namespace: "root".into(),
                name: "broad-tenant-b".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["storage:BranchManage","storage:AutoRagList","storage:AutoRagManage","s3:ListBucket","s3:GetObject","dynamodb:*"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            })
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:iam::root:role/broad-tenant-b".into(),
            namespace: "root".into(),
            userid: "tenant-b".into(),
            role_name: Some("broad-tenant-b".into()),
            role_session_name: Some("tenant-b".into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some("tenant-b".into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        let tenant_b = UserHttpAuth {
            principal: "tenant-b".into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        };

        let assert_page_cap_err = |label: &str, err: UserApiError| {
            assert!(
                matches!(err, UserApiError::Core(Error::ResourceExhausted(ref msg)) if msg.contains("page cap")),
                "{label}: expected fail-closed page-cap ResourceExhausted, got {err:?}"
            );
        };

        assert_page_cap_err(
            "user_list_branches",
            ops.user_list_branches(&tenant_b, None).await.unwrap_err(),
        );
        assert_page_cap_err(
            "validate_user_branch_selector",
            ops.validate_user_branch_selector(&tenant_b, Some(branch_id.as_str()))
                .await
                .unwrap_err(),
        );
        assert_page_cap_err(
            "user_delete_branch",
            ops.user_delete_branch(&tenant_b, &DeleteBranchReq { branch_id })
                .await
                .unwrap_err(),
        );
        assert_page_cap_err(
            "user_list_autorag",
            ops.user_list_autorag(&tenant_b, None).await.unwrap_err(),
        );
        assert_page_cap_err(
            "user_get_autorag_status",
            ops.user_get_autorag_status(&tenant_b, "tenant-a-rag")
                .await
                .unwrap_err(),
        );
        assert_page_cap_err(
            "user_delete_autorag",
            ops.user_delete_autorag(&tenant_b, "tenant-a-rag")
                .await
                .unwrap_err(),
        );
    }
}
