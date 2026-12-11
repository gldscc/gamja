#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space backend operations for `gamja-console` (Wave 2.5).

mod sts;
mod tables;

pub use crate::shared::error_mapper::{ApiResult, UserApiError};
pub(crate) use crate::shared::{now_ms, now_secs};
pub use crate::user::storage_ops::{
    CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest, RenameFileRequest,
};
pub use sts::StsCredentialsRequest;

#[cfg(test)]
use crate::shared::owner_state::{
    OwnerStateBackend, TableOwnerStateBackend, UnavailableOwnerStateBackend,
};
use crate::{
    shared::{hooks_client::HooksClient, resource_catalogs::ResourceCatalogs},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_volumes_hooks::block_client::BlockVolumeCatalog,
};
use auth::Authority;
#[cfg(test)]
use contracts::table::PlatformTableClient;
use model::Result;
use serde::Serialize;
use std::sync::Arc;
use transport::{AgentPool, ControllerClient};

#[derive(Clone, Debug, Serialize)]
pub struct UserEndpointsResponse {
    pub s3: Option<String>,
    pub table: Option<String>,
    pub dynamodb: Option<String>,
    pub registry: Option<String>,
    pub webdav: Option<String>,
    pub nfs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdb: Option<String>,
}

pub struct UserOpsService {
    pub(crate) authority: Arc<Authority>,
    pub(crate) pool: AgentPool,
    pub(crate) controller: Option<ControllerClient>,
    pub(crate) hooks: Arc<HooksClient>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<RemoteFileShareStorage>,
    pub(crate) user_registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
    pub(crate) catalogs: ResourceCatalogs,
    pub(crate) block_volumes: BlockVolumeCatalog,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) rdb_region: String,
    pub(crate) rdb_allow_insecure_http: bool,
    pub(crate) public_origin: String,
}

pub struct UserOpsParams {
    pub authority: Arc<Authority>,
    pub pool: AgentPool,
    pub controller: Option<ControllerClient>,
    pub hooks: Arc<HooksClient>,
    pub bucket_storage: Arc<RemoteBucketStorage>,
    pub file_share_storage: Arc<RemoteFileShareStorage>,
    pub public_origin: String,
    pub endpoints: UserEndpointsResponse,
}

impl UserOpsService {
    pub fn new(params: UserOpsParams) -> Result<Self> {
        let UserOpsParams {
            authority,
            pool,
            controller,
            hooks,
            bucket_storage,
            file_share_storage,
            public_origin,
            endpoints,
        } = params;
        let catalogs = ResourceCatalogs::new(&pool);
        let block_volumes = BlockVolumeCatalog::new(pool.branch_client().ok());
        Ok(Self {
            authority,
            pool,
            controller,
            hooks,
            bucket_storage,
            file_share_storage,
            user_registry: None,
            catalogs,
            block_volumes,
            endpoints,
            rdb_region: "us-east-1".to_owned(),
            rdb_allow_insecure_http: false,
            public_origin,
        })
    }

    pub fn with_rdb_config(
        mut self,
        endpoint: Option<String>,
        region: impl Into<String>,
        allow_insecure_http: bool,
    ) -> Self {
        if endpoint.is_some() {
            self.endpoints.rdb = endpoint;
        }
        let r = region.into();
        if !r.trim().is_empty() {
            self.rdb_region = r;
        }
        self.rdb_allow_insecure_http = allow_insecure_http;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_platform_tables(mut self, tables: Option<PlatformTableClient>) -> Self {
        self.catalogs.owners = match tables {
            Some(t) => Arc::new(TableOwnerStateBackend::new(t)),
            None => Arc::new(UnavailableOwnerStateBackend),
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
                self.catalogs.branches = crate::branch_ops::BranchCatalogService::new(None);
                self.block_volumes = BlockVolumeCatalog::new(None);
            }
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn with_owner_state_backend(mut self, backend: Arc<dyn OwnerStateBackend>) -> Self {
        self.catalogs.owners = backend;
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
        shared::error_mapper::ConsoleErrorMapper,
        shared::tests::{test_failing_write_tables, test_tables},
        user_volumes_hooks::VolumeOwnerMeta,
    };
    use http::StatusCode;
    use model::Error;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::AgentEndpoint;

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
            pool: pool.clone(),
            controller: None,
            hooks: Arc::new(HooksClient::new(None, true).unwrap()),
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
                rdb: None,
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
                        .catalogs
                        .owners
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && failing.load_table_owners()?.is_empty()
                && failing.catalogs.owners.find_volume_meta(vol_id)?.is_none()
                && is_503(failing.block_volumes.list_volumes().unwrap_err())
        );

        let unavail = test_user_ops(None).await.with_branch_backend(None);
        assert!(
            is_503(unavail.load_table_owners().unwrap_err())
                && is_503(unavail.save_table_owner("orders", "alice").unwrap_err())
                && is_503(unavail.remove_table_owner("orders").unwrap_err())
                && is_503(unavail.catalogs.owners.load_volume_meta().unwrap_err())
                && is_503(
                    unavail
                        .catalogs
                        .owners
                        .find_volume_meta(vol_id)
                        .unwrap_err()
                )
                && is_503(
                    unavail
                        .catalogs
                        .owners
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && is_503(unavail.block_volumes.list_volumes().unwrap_err())
                && is_503(unavail.block_volumes.get_volume(vol_id).unwrap_err())
        );

        for svc in [
            test_user_ops(Some(test_tables())).await,
            test_user_ops(None).await.with_owner_state_backend(Arc::new(
                crate::shared::owner_state::InMemoryOwnerStateBackend::default(),
            )),
        ] {
            svc.save_table_owner("orders", "alice")?;
            assert_eq!(
                svc.load_table_owners()?.get("orders").map(String::as_str),
                Some("alice")
            );
            svc.remove_table_owner("orders")?;
            assert!(svc.load_table_owners()?.is_empty());

            svc.catalogs.owners.save_volume_meta(vol_id, &meta)?;
            assert_eq!(
                svc.catalogs
                    .owners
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
            autorag_ops::{AutoRagCatalogService, InMemoryAutoRagBackend},
            router::user::UserHttpAuth,
        };
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            auto_rag::CreateAutoRagPolicyReq,
        };
        use std::collections::BTreeMap;

        let (truncated_tables, _) =
            crate::shared::owner_state::tests::test_paginated_owner_tables(32, true);
        let mut ops = test_user_ops(Some(truncated_tables)).await;
        ops.catalogs.autorag =
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));

        let policy_req: CreateAutoRagPolicyReq = serde_json::from_slice(
            br#"{"policy_id":"tenant-a-rag","source_bucket":"bucket-a","target_table":"docs_tbl"}"#,
        )
        .unwrap();
        ops.catalogs.autorag.upsert_policy(&policy_req).unwrap();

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
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["branch:*","storage:AutoRagList","storage:AutoRagManage","s3:ListBucket","s3:GetObject","dynamodb:*"],"Resource":"*"}]}"#.into()),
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

    #[tokio::test]
    async fn stack_branch_iam_authorizer_enforces_branch_and_member_read_permissions() {
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Decision, Principal, PrincipalKind},
            branch::AsOfPoint,
            branch_stack::{
                CreateStackReq, MemberService, MemberSpec, StackAuthContext, StackBranchAuthorizer,
                StackBranchError, authorize_all, required_create_permissions,
            },
        };
        use std::collections::BTreeMap;

        struct AuthzStackAdapter {
            authorizer: Arc<auth::authz::Authorizer>,
            principal: Principal,
        }

        impl StackBranchAuthorizer for AuthzStackAdapter {
            fn authorize(&self, _ctx: &StackAuthContext, action: &str, resource_arn: &str) -> bool {
                let req = auth::authz::AuthzRequest::new(action, resource_arn);
                self.authorizer
                    .authorize(&self.principal, &req)
                    .is_ok_and(|d| matches!(d, Decision::Allow))
            }
        }

        let ops = test_user_ops(None).await;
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

        let make_role = |name: &str, policy: &str| {
            ops.authority
                .authorizer()
                .store()
                .upsert_role(
                    &actor,
                    auth::authz::UpsertRoleInput {
                        namespace: "root".into(),
                        name: name.into(),
                        description: None,
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                        attached_policies: vec![],
                        inline_policy_json: Some(policy.into()),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: false,
                        enabled: true,
                    },
                )
        };

        // Legacy action must fail policy validation (AC #5).
        let legacy_action = format!("{}:{}", "storage", "BranchManage");
        let legacy_policy = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{legacy_action}","Resource":"*"}}]}}"#
        );
        assert!(
            make_role("legacy-rejected", &legacy_policy).is_err(),
            "legacy {legacy_action} must be rejected by IAM compiler"
        );

        make_role(
            "full-stack-role",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":["branch:CreateBranch","branch:GetBranch","branch:ListBranches","branch:DeleteBranch"],"Resource":"arn:gamja:branch:us-east-1:root:stack/*"},
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:gamja:s3:::photos/*"},
                {"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:gamja:table:us-east-1:root:table/orders"},
                {"Effect":"Allow","Action":"gamjavector:Query","Resource":"arn:gamja:table:us-east-1:root:table/embeddings"}
            ]}"#,
        )
        .unwrap();
        make_role(
            "no-branch-create",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:gamja:s3:::photos/*"},
                {"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:gamja:table:us-east-1:root:table/orders"},
                {"Effect":"Allow","Action":"gamjavector:Query","Resource":"arn:gamja:table:us-east-1:root:table/embeddings"}
            ]}"#,
        )
        .unwrap();
        make_role(
            "no-s3-read",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:CreateBranch","Resource":"arn:gamja:branch:us-east-1:root:stack/*"},
                {"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:gamja:table:us-east-1:root:table/orders"},
                {"Effect":"Allow","Action":"gamjavector:Query","Resource":"arn:gamja:table:us-east-1:root:table/embeddings"}
            ]}"#,
        )
        .unwrap();

        let mk_principal = |role: &str| {
            Principal::authenticated(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:iam::root:role/{role}"),
                namespace: "root".into(),
                userid: role.into(),
                role_name: Some(role.into()),
                role_session_name: Some(role.into()),
                source_identity: None,
                issuer: Some("https://idp".into()),
                sub: Some(role.into()),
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
            .unwrap()
        };

        let ctx = StackAuthContext::new("alice", "root", "us-east-1");
        let req = CreateStackReq {
            name: "release-1".into(),
            members: vec![
                MemberSpec::new(MemberService::S3, "photos"),
                MemberSpec::new(MemberService::Table, "orders"),
                MemberSpec::new(MemberService::Vector, "embeddings"),
            ],
            as_of: AsOfPoint::Latest,
        };
        let perms = required_create_permissions(&ctx, &req);

        let full = AuthzStackAdapter {
            authorizer: ops.authority.authorizer().clone(),
            principal: mk_principal("full-stack-role"),
        };
        authorize_all(&full, &ctx, &perms).expect("full role must be allowed");

        let no_branch = AuthzStackAdapter {
            authorizer: ops.authority.authorizer().clone(),
            principal: mk_principal("no-branch-create"),
        };
        assert!(matches!(
            authorize_all(&no_branch, &ctx, &perms),
            Err(StackBranchError::Unauthorized(_))
        ));

        let no_s3 = AuthzStackAdapter {
            authorizer: ops.authority.authorizer().clone(),
            principal: mk_principal("no-s3-read"),
        };
        assert!(matches!(
            authorize_all(&no_s3, &ctx, &perms),
            Err(StackBranchError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn user_branch_routes_enforce_identity_derived_cross_tenant_iam_isolation() {
        use crate::{
            branch_ops::{BranchCatalogService, InMemoryBranchBackend},
            router::user::UserHttpAuth,
        };
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            branch::{
                AsOfPoint, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
                MergeBranchReq, MergeStrategy,
            },
        };
        use std::collections::BTreeMap;

        let mut ops = test_user_ops(None).await;
        ops.catalogs.branches =
            BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));

        let actor = auth::authz::ActorAuthority::root();
        let store = ops.authority.authorizer().store();
        for ns in ["tenant-a", "tenant-b"] {
            store
                .upsert_namespace(
                    &actor,
                    auth::authz::UpsertNamespaceInput {
                        namespace: ns.into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }

        // Tenant A and Tenant B share access to `shared-bucket` so branch-specific IAM
        // (and NOT bucket access) must enforce per-branch and namespace isolation!
        let make_tenant_role = |ns: &str, name: &str, policy: &str| {
            store
                .upsert_role(
                    &actor,
                    auth::authz::UpsertRoleInput {
                        namespace: ns.into(),
                        name: name.into(),
                        description: None,
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                        attached_policies: vec![],
                        inline_policy_json: Some(policy.into()),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: false,
                        enabled: true,
                    },
                )
                .unwrap();
        };
        make_tenant_role(
            "tenant-a",
            "dev-a",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:ListBranches","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-a:stack/tenant-a/*"},
                {"Effect":"Allow","Action":"branch:GetBranch","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"branch:CreateBranch","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );
        // Tenant B is strictly scoped to `tenant-b` namespace and `tenant-b/*` branch names.
        make_tenant_role(
            "tenant-b",
            "dev-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:ListBranches","Resource":"arn:gamja:branch:*:tenant-b:stack/*"},
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-b:stack/tenant-b/*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );
        make_tenant_role(
            "tenant-b",
            "no-branch-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );

        let mk_auth = |ns: &str, role: &str, user: &str| {
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:iam::{ns}:role/{role}"),
                namespace: ns.into(),
                userid: user.into(),
                role_name: Some(role.into()),
                role_session_name: Some(user.into()),
                source_identity: None,
                issuer: Some("https://idp".into()),
                sub: Some(user.into()),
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
            UserHttpAuth {
                principal: user.into(),
                cookie: String::new(),
                csrf_token: String::new(),
                signing_access_key: None,
                signing_credential: None,
                authz_principal: Some(principal),
            }
        };

        let tenant_a = mk_auth("tenant-a", "dev-a", "alice");
        let tenant_b = mk_auth("tenant-b", "dev-b", "bob");
        let no_branch_b = mk_auth("tenant-b", "no-branch-b", "bob-limited");
        let unauthed = UserHttpAuth {
            principal: "ghost".into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        };

        // Tenant A creates a bucket branch on `shared-bucket` AND a namespace branch on `tenant-a`.
        let a_bucket_id = BranchId::parse("tenant-a/b1").unwrap();
        ops.user_create_branch(
            &tenant_a,
            CreateBranchReq {
                branch_id: a_bucket_id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
            },
        )
        .await
        .expect("tenant-a must create its own bucket branch");

        let a_ns_id = BranchId::parse("tenant-a/ns-b").unwrap();
        ops.user_create_branch(
            &tenant_a,
            CreateBranchReq {
                branch_id: a_ns_id.clone(),
                parent_branch: None,
                scope: BranchScope::Namespace("tenant-a".into()),
                as_of: None,
            },
        )
        .await
        .expect("tenant-a must create its own namespace branch");

        // Tenant B creates its own branch on `shared-bucket`.
        let b_bucket_id = BranchId::parse("tenant-b/b2").unwrap();
        ops.user_create_branch(
            &tenant_b,
            CreateBranchReq {
                branch_id: b_bucket_id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
            },
        )
        .await
        .expect("tenant-b must create its own branch");

        // 1. Selector validation: Tenant B MUST be denied on Tenant A's branch even though both can access `shared-bucket`.
        assert!(matches!(
            ops.validate_user_branch_selector(&tenant_b, Some(a_bucket_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        ops.validate_user_branch_selector(&tenant_b, Some(b_bucket_id.as_str()))
            .await
            .expect("tenant-b must be allowed to select its own branch");

        // 2. List branches: Tenant B sees ONLY `tenant-b/b2`, never Tenant A's branches!
        let b_listed = ops.user_list_branches(&tenant_b, None).await.unwrap();
        assert_eq!(b_listed.len(), 1);
        assert_eq!(b_listed[0].branch_id, b_bucket_id);

        // Tenant B without `branch:ListBranches` fails closed with 403.
        assert!(matches!(
            ops.user_list_branches(&no_branch_b, None).await,
            Err(UserApiError::Forbidden(_))
        ));

        // 3. Cross-tenant namespace scope check fails closed.
        assert!(matches!(
            ops.user_list_branches(&tenant_b, Some(&BranchScope::Namespace("tenant-a".into())))
                .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 4. Create with cross-tenant `parent_branch` is denied.
        assert!(matches!(
            ops.user_create_branch(
                &tenant_b,
                CreateBranchReq {
                    branch_id: BranchId::parse("tenant-b/child").unwrap(),
                    parent_branch: Some(a_bucket_id.clone()),
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 5. Diff against Tenant A's branch is denied.
        assert!(matches!(
            ops.user_diff_branches(
                &tenant_b,
                &DiffBranchReq {
                    source_branch: a_bucket_id.clone(),
                    target_branch: BranchId::main(),
                    prefix_hex: None,
                    limit: Some(16),
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 6. Merge as source OR as target against Tenant A's branch is denied.
        assert!(matches!(
            ops.user_merge_branch(
                &tenant_b,
                MergeBranchReq {
                    source_branch: a_bucket_id.clone(),
                    target_branch: BranchId::main(),
                    strategy: MergeStrategy::FastForward,
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_merge_branch(
                &tenant_b,
                MergeBranchReq {
                    source_branch: b_bucket_id.clone(),
                    target_branch: a_bucket_id.clone(),
                    strategy: MergeStrategy::FastForward,
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 7. Delete Tenant A's branch is denied.
        assert!(matches!(
            ops.user_delete_branch(
                &tenant_b,
                &DeleteBranchReq {
                    branch_id: a_bucket_id.clone(),
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 8. `user_resolve_as_of` enforces `branch:GetBranch` and missing identity fails closed.
        assert!(matches!(
            ops.user_resolve_as_of(&no_branch_b, AsOfPoint::Latest)
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.validate_user_branch_selector(&unauthed, Some(a_bucket_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_list_branches(&unauthed, None).await,
            Err(UserApiError::Forbidden(_))
        ));
    }
}
