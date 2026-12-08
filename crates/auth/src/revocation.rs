//! Monotonic cross-gateway auth revocation epoch persisted in the shared `identity` [`StateStore`].
//!
//! When Console (or any authority instance) deactivates/deletes a SCIM user/group, revokes or
//! disables a service account, revokes an STS/console session, or mutates RBAC/role mappings, it
//! bumps [`AUTH_REVOCATION_EPOCH_KEY`]. Remote stateless gateways periodically call
//! [`Authority::sync_revocation_epoch`] to detect epoch advances in O(1) and immediately invalidate
//! their local [`StsSessionCache`](crate::sts::StsSessionCache) and
//! [`ScimDirectoryCache`](crate::scim::ScimDirectoryCache).

use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use model::{ChunkId, Error, Result};
use std::sync::atomic::Ordering;

/// Canonical 8-byte big-endian `u64` revocation epoch key in the shared `identity` `StateStore`.
pub const AUTH_REVOCATION_EPOCH_KEY: &str = "auth/revocation_epoch";

pub(crate) fn decode_epoch(bytes: &[u8]) -> Result<u64> {
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        Error::Corruption("auth revocation epoch record must be exactly 8 bytes".into())
    })?;
    Ok(u64::from_be_bytes(arr))
}

fn load_remote_epoch_raw(store: &AuthTable) -> Result<(u64, Option<Vec<u8>>)> {
    match store.load(AUTH_REVOCATION_EPOCH_KEY)? {
        Some(raw) => Ok((decode_epoch(&raw)?, Some(raw))),
        None => Ok((0, None)),
    }
}

fn bump_revocation_epoch_in_store(store: &AuthTable, local_epoch: u64) -> Result<u64> {
    match cas_mutate(
        store,
        DEFAULT_CAS_RETRIES,
        "auth revocation epoch CAS contention",
        || {
            let (remote, raw) = load_remote_epoch_raw(store)?;
            let next = remote.max(local_epoch).saturating_add(1);
            let condition = match raw {
                Some(bytes) => RecordCondition::Revision(ChunkId::from_bytes(&bytes)),
                None => RecordCondition::Missing,
            };
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        AUTH_REVOCATION_EPOCH_KEY,
                        condition,
                        next.to_be_bytes().to_vec(),
                    )
                    .with_epoch(next),
                ],
                output: next,
            })
        },
    ) {
        Ok(next) => Ok(next),
        Err(Error::ResourceExhausted(_)) => {
            // Bounded CAS retries exhausted under contention: fall back to a monotonic overwrite strictly
            // higher than both the latest observed remote epoch and local epoch.
            let (remote, _) = load_remote_epoch_raw(store)?;
            let next = remote.max(local_epoch).saturating_add(1);
            store.save(AUTH_REVOCATION_EPOCH_KEY, &next.to_be_bytes())?;
            Ok(next)
        }
        Err(err) => Err(err),
    }
}

enum LocalInvalidation<'a> {
    All,
    Access(&'a str),
}

impl Authority {
    fn apply_local_invalidation(&self, scope: LocalInvalidation<'_>) {
        match scope {
            LocalInvalidation::All => {
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
                self.idp_oidc.invalidate();
            }
            LocalInvalidation::Access(access) => self.sts_cache.invalidate_access(access),
        }
    }

    /// Current locally observed revocation epoch.
    pub fn local_revocation_epoch(&self) -> u64 {
        self.local_revocation_epoch.load(Ordering::Acquire)
    }

    /// Monotonically advance [`AUTH_REVOCATION_EPOCH_KEY`] in the shared `identity` `StateStore`
    /// and immediately invalidate this instance's local STS session cache.
    pub fn bump_revocation_epoch(&self) -> Result<u64> {
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let result = bump_revocation_epoch_in_store(&self.records, local);
        match result {
            Ok(next) => {
                self.local_revocation_epoch
                    .fetch_max(next, Ordering::AcqRel);
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
                self.idp_oidc.invalidate();
                Ok(next)
            }
            Err(err) => {
                // Fail closed locally even if remote epoch propagation encounters a transient error.
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
                self.idp_oidc.invalidate();
                Err(err)
            }
        }
    }

    async fn bump_revocation_epoch_with_invalidation(
        &self,
        scope: LocalInvalidation<'_>,
    ) -> Result<u64> {
        let Ok(permit) = self.state_slots.clone().try_acquire_owned() else {
            self.apply_local_invalidation(scope);
            return Err(Error::ResourceExhausted(
                "authority state workers busy".into(),
            ));
        };
        let store = self.records.clone();
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            bump_revocation_epoch_in_store(&store, local)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))
        .and_then(|inner| inner);

        match result {
            Ok(next) => {
                self.local_revocation_epoch
                    .fetch_max(next, Ordering::AcqRel);
                self.apply_local_invalidation(scope);
                Ok(next)
            }
            Err(err) => {
                self.apply_local_invalidation(scope);
                Err(err)
            }
        }
    }

    /// Offload a full-cache revocation epoch bump onto Tokio's blocking pool under `state_slots`.
    pub(crate) async fn bump_revocation_epoch_async(&self) -> Result<u64> {
        self.bump_revocation_epoch_with_invalidation(LocalInvalidation::All)
            .await
    }

    /// Bump the shared revocation epoch for remote gateways while surgically evicting one access
    /// key from the originating instance's local cache.
    pub(crate) async fn bump_revocation_epoch_for_access(&self, access: &str) -> Result<u64> {
        self.bump_revocation_epoch_with_invalidation(LocalInvalidation::Access(access))
            .await
    }

    /// Poll [`AUTH_REVOCATION_EPOCH_KEY`] and invalidate the local STS session cache if another
    /// instance has bumped the cluster revocation epoch.
    ///
    /// Returns `Ok(true)` when the local epoch advanced and cache entries were invalidated, or
    /// `Ok(false)` on the O(1) no-change hot path (zero lock contention).
    pub fn sync_revocation_epoch(&self) -> Result<bool> {
        let (remote_epoch, _) = load_remote_epoch_raw(&self.records)?;
        self.authorizer.record_security_sync();
        let mut local = self.local_revocation_epoch.load(Ordering::Acquire);
        while remote_epoch > local {
            match self.local_revocation_epoch.compare_exchange_weak(
                local,
                remote_epoch,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.sts_cache.invalidate_all();
                    self.invalidate_scim_cache();
                    self.idp_oidc.invalidate();
                    self.authorizer.invalidate_cache();
                    return Ok(true);
                }
                Err(actual) => local = actual,
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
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
            EnsurePlatformTablesRequest, GetItemReq, GetItemResp, KeyScalar,
            PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableId,
            TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction,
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
        fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
            self.inner.scan(req)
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
    fn bump_revocation_epoch_handles_cas_retries_fallback_and_corruption() -> Result<()> {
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

        // Monotonic fallback overwrite succeeds when CAS conflicts exceed DEFAULT_CAS_RETRIES.
        let raw_fallback = Arc::new(ConflictInjectingTable::new(DEFAULT_CAS_RETRIES + 2));
        let store_fallback = AuthTable::new(
            PlatformTableClient::from_unified(raw_fallback),
            AuthTableKind::Sessions,
        );
        store_fallback.save(AUTH_REVOCATION_EPOCH_KEY, &10u64.to_be_bytes())?;
        let next = bump_revocation_epoch_in_store(&store_fallback, 12)?;
        assert_eq!(next, 13);
        let stored = store_fallback.load(AUTH_REVOCATION_EPOCH_KEY)?.unwrap();
        assert_eq!(decode_epoch(&stored)?, 13);

        // Corrupted epoch bytes fail closed with Error::Corruption.
        store_fallback.save(AUTH_REVOCATION_EPOCH_KEY, &[1, 2, 3, 4])?;
        assert!(matches!(
            bump_revocation_epoch_in_store(&store_fallback, 13),
            Err(Error::Corruption(_))
        ));

        Ok(())
    }
}
