use super::*;
use crate::{
    Config, ScimConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    session::Principal,
    static_key::{CreateStaticKeyRequest, UpdateStaticKeyRequest},
    test_support::MockOidcIdp,
};
use contracts::{
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, KeyScalar, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use http::Method;
use http_body_util::BodyExt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const ROLE: &str = "arn:aws:iam::123456789012:role/revocation-tester";
const SCIM_BEARER: &str = "scim-test-static-bearer-token-0123456789";

fn seed_revocation_role(auth: &Authority) {
    let actor = ActorAuthority::root();
    if auth
        .authz_store()
        .get_namespace("123456789012")
        .unwrap()
        .is_none()
    {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "123456789012".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "123456789012".into(),
                name: "revocation-tester".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice","bob"]}}}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","iam:CreateAccessKey","iam:PassRole"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
}

async fn build_authority(store: PlatformTableClient, idp: &MockOidcIdp) -> Arc<Authority> {
    let mut cfg = Config::new("https://auth.example.test").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.oidc = Some(idp.oidc_config());
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(SCIM_BEARER.into())),
        ..ScimConfig::new()
    };
    Authority::new(store, cfg).await.unwrap()
}

async fn scim_call(
    auth: &Authority,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let header = format!("Bearer {SCIM_BEARER}");
    let resp = auth
        .handle_scim(&method, path, "", Some(&header), &bytes)
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if raw.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&raw).unwrap()
    };
    (status, json)
}

#[tokio::test]
async fn multi_instance_scim_sa_and_sts_revocation_propagates_via_epoch() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let store = Arc::new(crate::test_support::CountingMemTable::default());
    let client = store.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    assert_eq!(console.local_revocation_epoch(), 0);
    assert_eq!(gateway.local_revocation_epoch(), 0);
    assert!(!gateway.sync_revocation_epoch()?);

    // 1. Provision SCIM user "alice" and issue real STS + Service Account credentials.
    let (status, created_user) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Users",
        Some(serde_json::json!({
            "userName": "alice",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, 201);
    let user_id = created_user["id"].as_str().unwrap().to_owned();

    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "sess-alice",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    let admin = console.create_session(Principal::LocalAdmin).await?;
    let alice_session = console
        .create_session(Principal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: idp.issuer.clone(),
                subject: "alice".into(),
                groups: vec!["devs".into()],
                ..Default::default()
            }),
            role_arn: ROLE.into(),
        })
        .await?;
    let sa = console
        .create_static_key(
            &alice_session.cookie,
            &alice_session.csrf_token,
            CreateStaticKeyRequest {
                name: "alice-sa".into(),
                description: "workload".into(),
                namespace: None,
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
        )
        .await?;

    // Warm Gateway's STS session cache for both STS & SA credentials and verify cache hits.
    assert!(gateway.signing_session(&sts_ak).await?.is_some());
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());
    let reads_after_warm = store.read_calls();
    assert!(gateway.signing_session(&sts_ak).await?.is_some());
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());
    assert_eq!(store.read_calls(), reads_after_warm);

    // 2. Console deactivates SCIM user "alice" -> bumps shared revocation epoch.
    console
        .set_scim_user_active(&admin.cookie, &admin.csrf_token, &user_id, false)
        .await?;
    assert!(console.local_revocation_epoch() >= 1);

    // Gateway detects epoch advance in O(1), invalidates its cache, and immediately rejects both credentials!
    assert!(gateway.sync_revocation_epoch()?);
    assert_eq!(
        gateway.local_revocation_epoch(),
        console.local_revocation_epoch()
    );
    assert!(!gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sts_ak).await?.is_none());
    assert!(gateway.signing_session(&sa.access_key).await?.is_none());

    // 3. Re-activate "alice", re-warm Gateway cache, then revoke SA on Console.
    console
        .set_scim_user_active(&admin.cookie, &admin.csrf_token, &user_id, true)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());

    console
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &sa.access_key)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(!gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa.access_key).await?.is_none());

    // 4. Create a second static key, warm Gateway cache, then disable it via update_static_key.
    let sa2 = console
        .create_static_key(
            &alice_session.cookie,
            &alice_session.csrf_token,
            CreateStaticKeyRequest {
                name: "alice-sa-2".into(),
                description: "workload-2".into(),
                namespace: None,
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
        )
        .await?;
    assert!(gateway.signing_session(&sa2.access_key).await?.is_some());
    console
        .update_static_key(
            &admin.cookie,
            &admin.csrf_token,
            &sa2.access_key,
            UpdateStaticKeyRequest {
                name: None,
                description: None,
                policy_json: None,
                expires_at: None,
                disabled: Some(true),
            },
        )
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa2.access_key).await?.is_none());

    // 5. Warm Gateway cache for STS session, then revoke via Console STS revoke().
    assert!(gateway.signing_session(&sts_ak).await?.is_some());
    console
        .revoke(&admin.cookie, &admin.csrf_token, &sts_ak)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sts_ak).await?.is_none());

    // 6. SCIM user deletion and SCIM group deletion both bump the revocation epoch.
    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("bob", &[]))
        .await?;
    let sts_bob = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "sess-bob",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    let (g_status, created_grp) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Groups",
        Some(serde_json::json!({
            "displayName": "finance",
            "members": [{ "value": user_id }]
        })),
    )
    .await;
    assert_eq!(g_status, 201);
    let group_id = created_grp["id"].as_str().unwrap().to_owned();
    let (del_g_status, _) = scim_call(
        &console,
        Method::DELETE,
        &format!("/scim/v2/Groups/{group_id}"),
        None,
    )
    .await;
    assert_eq!(del_g_status, 204);
    assert!(gateway.sync_revocation_epoch()?);

    assert!(gateway.signing_session(&sts_bob).await?.is_some());
    let (del_u_status, _) = scim_call(
        &console,
        Method::DELETE,
        &format!("/scim/v2/Users/{user_id}"),
        None,
    )
    .await;
    assert_eq!(del_u_status, 204);
    assert!(gateway.sync_revocation_epoch()?);

    // 7. Console session logout bumps the revocation epoch.
    console
        .logout(&alice_session.cookie, &alice_session.csrf_token)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);

    // 8. Fresh Authority initialized on the same store starts synced to the current epoch.
    let fresh_gateway = build_authority(client, &idp).await;
    assert_eq!(
        fresh_gateway.local_revocation_epoch(),
        console.local_revocation_epoch()
    );
    assert!(!fresh_gateway.sync_revocation_epoch()?);

    Ok(())
}

struct ConflictInjectingTable {
    inner: MemTable,
    conflicts_remaining: AtomicUsize,
}

impl ConflictInjectingTable {
    fn new(conflicts: usize) -> Self {
        Self {
            inner: MemTable::new(),
            conflicts_remaining: AtomicUsize::new(conflicts),
        }
    }
}

impl TablePort for ConflictInjectingTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let touches_epoch = req.items.iter().any(|action| match action {
            TransactWriteAction::Put { item, .. } => {
                matches!(item.get("sk"), Some(contracts::table::AttributeValue::S(s)) if s == "revocation_epoch")
            }
            TransactWriteAction::Delete { key, .. } => {
                matches!(key.sk, Some(KeyScalar::String(ref s)) if s == "revocation_epoch")
            }
            _ => false,
        });
        if touches_epoch {
            let prev = self.conflicts_remaining.load(Ordering::Acquire);
            if prev > 0
                && self
                    .conflicts_remaining
                    .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Err(Error::Conflict("injected epoch CAS conflict".into()));
            }
        }
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for ConflictInjectingTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
}

impl PlatformTableEnsurePort for ConflictInjectingTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[test]
fn bump_revocation_epoch_fails_closed_on_cas_exhaustion_without_regressing_epoch() -> Result<()> {
    use crate::table_store::AuthTableKind;
    // Bounded CAS retry succeeds when conflicts < DEFAULT_CAS_RETRIES.
    let raw_retry = Arc::new(ConflictInjectingTable::new(3));
    let store_retry = AuthTable::new(
        PlatformTableClient::from_unified(Arc::clone(&raw_retry)),
        AuthTableKind::Sessions,
    );
    let next = bump_revocation_epoch_in_store(&store_retry, 0)?;
    assert_eq!(next, 1);
    assert_eq!(raw_retry.conflicts_remaining.load(Ordering::Acquire), 0);

    // When CAS conflicts exhaust DEFAULT_CAS_RETRIES, fail closed with ResourceExhausted
    // and never overwrite or regress an already-higher remote epoch.
    let raw_exhausted = Arc::new(ConflictInjectingTable::new(DEFAULT_CAS_RETRIES + 2));
    let store_exhausted = AuthTable::new(
        PlatformTableClient::from_unified(raw_exhausted),
        AuthTableKind::Sessions,
    );
    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &20u64.to_be_bytes())?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 12),
        Err(Error::ResourceExhausted(_))
    ));
    let stored = store_exhausted.load(AUTH_REVOCATION_EPOCH_KEY)?.unwrap();
    assert_eq!(decode_epoch(&stored)?, 20);

    // Corrupted epoch bytes fail closed with Error::Corruption.
    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &[1, 2, 3, 4])?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 20),
        Err(Error::Corruption(_))
    ));

    Ok(())
}

/// Toggleable failing `TablePort` wrapper for deterministic fail-closed tests.
struct ToggleFailTable {
    inner: MemTable,
    fail_reads: std::sync::atomic::AtomicBool,
}

impl ToggleFailTable {
    fn new() -> Self {
        Self {
            inner: MemTable::new(),
            fail_reads: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn set_fail_reads(&self, fail: bool) {
        self.fail_reads.store(fail, Ordering::Release);
    }
}

impl TablePort for ToggleFailTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected live read outage"));
        }
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected live query outage"));
        }
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for ToggleFailTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
}

impl PlatformTableEnsurePort for ToggleFailTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[tokio::test]
async fn live_control_plane_rejects_revoked_static_key_sts_and_quarantine_at_t0() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mem = Arc::new(MemTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&mem));
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    // Issue an STS session and a static key for alice.
    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "live-test",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    let admin = console.create_session(Principal::LocalAdmin).await?;
    let static_ak = console
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            CreateStaticKeyRequest {
                name: "live-static".into(),
                description: "live test".into(),
                namespace: Some("123456789012".into()),
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
        )
        .await?
        .access_key;

    // Warm gateway caches via CachedDataPlane.
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    assert!(
        gateway
            .signing_session_with_freshness(&static_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );

    // Revoke both on console WITHOUT syncing gateway's revocation epoch.
    console
        .revoke(&admin.cookie, &admin.csrf_token, &sts_ak)
        .await?;
    console
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &static_ak)
        .await?;

    // LiveControlPlane must reject both immediately at t = 0ms (within cache TTL).
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none(),
        "LiveControlPlane must immediately reject revoked STS session"
    );
    assert!(
        gateway
            .signing_session_with_freshness(&static_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none(),
        "LiveControlPlane must immediately reject revoked static key"
    );

    // Insert a live quarantine record into `_gamja.shield.quarantine` WITHOUT syncing gateway.
    let spec = contracts::table::platform_specs::shield_quarantine_spec();
    let tid = mem
        .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![spec] })?
        .tables[0]
        .table_id;
    let rec: contracts::QuarantinedPrincipal = serde_json::from_value(serde_json::json!({
        "principal_id": "alice",
        "reason": "incident",
        "worm_lock_id": null,
        "incident_id": "inc-live-1",
        "quarantined_at_ms": 1000,
        "quarantined_by": "controller",
    }))
    .expect("valid quarantine record");
    mem.transact_write(&contracts::shield::put_quarantine_record_transact(
        tid, &rec, None,
    )?)?;
    assert!(
        !gateway.is_quarantined("alice"),
        "cached QuarantineSet should not yet know about alice"
    );
    assert!(
        gateway.check_quarantine_live(&["alice"], model::time::now_secs())?,
        "LiveControlPlane quarantine check must see new quarantine record at t = 0ms"
    );
    Ok(())
}

#[tokio::test]
async fn live_control_plane_fails_closed_on_store_error() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));
    let auth = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&auth);

    let (identity, token_exp) = auth
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "fail-closed",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    // Ensure `_gamja.shield.quarantine` exists so `check_quarantine_live` reaches `get_item`.
    raw.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![contracts::table::platform_specs::shield_quarantine_spec()],
    })?;

    // Warm cache, then inject read failure.
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    raw.set_fail_reads(true);

    // LiveControlPlane must fail closed rather than falling back to the warm cache.
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err(),
        "LiveControlPlane must fail closed on store read error"
    );
    assert!(
        auth.check_quarantine_live(&["alice"], model::time::now_secs())
            .is_err(),
        "LiveControlPlane quarantine check must fail closed on store read error"
    );
    Ok(())
}

#[tokio::test]
async fn cached_data_plane_zero_live_rpcs_and_capabilities_batch_epoch_read() -> Result<()> {
    use crate::authz::AuthzRequest;

    let idp = MockOidcIdp::start().await;
    let store = Arc::new(crate::test_support::CountingMemTable::default());
    let client = store.into_client();
    let auth = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&auth);
    auth.sync_authz_epoch()?;

    let (identity, token_exp) = auth
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "dp-zero-rpc",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    // Warm caches (including the 3 capability queries' EffectiveSet entries).
    let session = auth
        .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
        .await?
        .expect("session");
    let principal = session.authz_principal().expect("principal").clone();
    let req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::bucket/key");
    let queries = vec![
        AuthzRequest::new("s3:GetObject", "arn:aws:s3:::b/1"),
        AuthzRequest::new("iam:CreateAccessKey", "*"),
        AuthzRequest::new("iam:PassRole", "*"),
    ];
    assert!(
        auth.authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );
    let _ = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::CachedDataPlane,
    )?;

    // Steady-state CachedDataPlane calls must perform ZERO table reads.
    store.reset_read_counts();
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    assert!(
        auth.authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );
    let caps = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::CachedDataPlane,
    )?;
    assert_eq!(caps.len(), 3);
    assert_eq!(
        store.get_calls(),
        0,
        "CachedDataPlane must perform 0 live get_item RPCs"
    );
    assert_eq!(
        store.read_calls(),
        0,
        "CachedDataPlane must perform 0 live table read RPCs"
    );

    // LiveControlPlane capabilities batch must read authz epoch ONCE for the whole batch
    // (policy epoch + resource epoch = 2 get_item calls), not 3 * 2 = 6.
    store.reset_read_counts();
    let live_caps = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::LiveControlPlane,
    )?;
    assert_eq!(live_caps.len(), 3);
    assert_eq!(
        store.get_calls(),
        2,
        "LiveControlPlane capabilities_with_freshness must read authz epoch once per batch"
    );
    Ok(())
}

#[tokio::test]
async fn revoke_service_sts_credential_bumps_revocation_epoch_across_instances() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mem = Arc::new(MemTable::new());
    let client = PlatformTableClient::from_unified(mem);
    let console = build_authority(client.clone(), &idp).await;
    let actor = ActorAuthority::root();
    console.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "123456789012".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    console.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "123456789012".into(),
            name: "svc-rev-role".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    let gateway = build_authority(client.clone(), &idp).await;

    let creds = console
        .assume_role_as_service(
            "lambda.amazonaws.com",
            crate::sts::assume::AssumeRoleRequest {
                role_arn: "arn:aws:iam::123456789012:role/svc-rev-role",
                role_session_name: "svc-sess",
                duration_seconds: Some(900),
                policy_json: None,
                external_id: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
        )
        .await?
        .credentials;
    let ak = creds.access_key_id;

    // Warm gateway cache.
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    let epoch_before = console.local_revocation_epoch();

    // Revoke service STS credential on console.
    console
        .revoke_service_sts_credential("lambda.amazonaws.com", &ak)
        .await?;
    assert!(
        console.local_revocation_epoch() > epoch_before,
        "revoke_service_sts_credential must bump auth/revocation_epoch"
    );

    // Gateway LiveControlPlane rejects immediately at t = 0ms.
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );

    // After sync_revocation_epoch(), gateway CachedDataPlane also rejects without waiting for TTL.
    assert!(gateway.sync_revocation_epoch()?);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none()
    );
    Ok(())
}
