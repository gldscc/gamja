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
};
use contracts::{StateCondition, StateMutation, StateStore, StateValue};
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

fn load_remote_epoch_raw(store: &dyn StateStore) -> Result<(u64, Option<StateValue>)> {
    match store.load(AUTH_REVOCATION_EPOCH_KEY)? {
        Some(raw) => Ok((decode_epoch(&raw)?, Some(raw))),
        None => Ok((0, None)),
    }
}

fn bump_revocation_epoch_in_store(store: &dyn StateStore, local_epoch: u64) -> Result<u64> {
    match cas_mutate(
        store,
        DEFAULT_CAS_RETRIES,
        "auth revocation epoch CAS contention",
        || {
            let (remote, raw) = load_remote_epoch_raw(store)?;
            let next = remote.max(local_epoch).saturating_add(1);
            let condition = match raw {
                Some(bytes) => StateCondition::Revision(ChunkId::from_bytes(&bytes)),
                None => StateCondition::Missing,
            };
            Ok(CasStep::Apply {
                changes: vec![StateMutation {
                    key: AUTH_REVOCATION_EPOCH_KEY.to_owned(),
                    condition,
                    value: Some(next.to_be_bytes().to_vec()),
                }],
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
        let result = bump_revocation_epoch_in_store(self.records.as_ref(), local);
        match result {
            Ok(next) => {
                self.local_revocation_epoch
                    .fetch_max(next, Ordering::AcqRel);
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
                Ok(next)
            }
            Err(err) => {
                // Fail closed locally even if remote epoch propagation encounters a transient error.
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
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
            bump_revocation_epoch_in_store(store.as_ref(), local)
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
        let (remote_epoch, _) = load_remote_epoch_raw(self.records.as_ref())?;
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
        service_account::{CreateServiceAccountRequest, UpdateServiceAccountRequest},
        session::Principal,
        test_support::{MemState, MockOidcIdp},
    };
    use contracts::StatePage;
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
                    inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","iam:CreateServiceAccount","iam:PassRole"],"Resource":"*"}]}"#.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
    }

    async fn build_authority(store: Arc<dyn StateStore>, idp: &MockOidcIdp) -> Arc<Authority> {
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
        let store = Arc::new(MemState::default());
        let console = build_authority(Arc::clone(&store) as Arc<dyn StateStore>, &idp).await;
        seed_revocation_role(&console);
        let gateway = build_authority(Arc::clone(&store) as Arc<dyn StateStore>, &idp).await;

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

        let sts_ak = console
            .assume_role_with_web_identity(
                &idp.sign_jwt("alice", &["devs"]),
                ROLE,
                "sess-alice",
                900,
            )
            .await?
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
            .create_service_account(
                &alice_session.cookie,
                &alice_session.csrf_token,
                CreateServiceAccountRequest {
                    name: "alice-sa".into(),
                    description: "workload".into(),
                    role_arn: Some(ROLE.into()),
                    policy_json: None,
                    expires_at: None,
                },
            )
            .await?;

        // Warm Gateway's STS session cache for both STS & SA credentials and verify cache hits.
        assert!(gateway.signing_session(&sts_ak).await?.is_some());
        assert!(gateway.signing_session(&sa.access_key).await?.is_some());
        let reads_after_warm = store.inline_calls();
        assert!(gateway.signing_session(&sts_ak).await?.is_some());
        assert!(gateway.signing_session(&sa.access_key).await?.is_some());
        assert_eq!(store.inline_calls(), reads_after_warm);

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
            .revoke_service_account(&admin.cookie, &admin.csrf_token, &sa.access_key)
            .await?;
        assert!(gateway.sync_revocation_epoch()?);
        assert!(!gateway.sync_revocation_epoch()?);
        assert!(gateway.signing_session(&sa.access_key).await?.is_none());

        // 4. Create a second SA, warm Gateway cache, then disable it via update_service_account.
        let sa2 = console
            .create_service_account(
                &alice_session.cookie,
                &alice_session.csrf_token,
                CreateServiceAccountRequest {
                    name: "alice-sa-2".into(),
                    description: "workload-2".into(),
                    role_arn: Some(ROLE.into()),
                    policy_json: None,
                    expires_at: None,
                },
            )
            .await?;
        assert!(gateway.signing_session(&sa2.access_key).await?.is_some());
        console
            .update_service_account(
                &admin.cookie,
                &admin.csrf_token,
                &sa2.access_key,
                UpdateServiceAccountRequest {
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
        let sts_bob = console
            .assume_role_with_web_identity(&idp.sign_jwt("bob", &[]), ROLE, "sess-bob", 900)
            .await?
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
        let fresh_gateway = build_authority(Arc::clone(&store) as Arc<dyn StateStore>, &idp).await;
        assert_eq!(
            fresh_gateway.local_revocation_epoch(),
            console.local_revocation_epoch()
        );
        assert!(!fresh_gateway.sync_revocation_epoch()?);

        Ok(())
    }

    struct ConflictInjectingStore {
        inner: MemState,
        conflicts_remaining: AtomicUsize,
    }

    impl ConflictInjectingStore {
        fn new(conflicts: usize) -> Self {
            Self {
                inner: MemState::default(),
                conflicts_remaining: AtomicUsize::new(conflicts),
            }
        }
    }

    impl StateStore for ConflictInjectingStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            self.inner.load(key)
        }
        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.inner.save(key, bytes)
        }
        fn remove(&self, key: &str) -> Result<()> {
            self.inner.remove(key)
        }
        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            self.inner.list(prefix, after, limit)
        }
        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            if changes.iter().any(|c| c.key == AUTH_REVOCATION_EPOCH_KEY) {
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
            self.inner.apply(changes)
        }
    }

    #[test]
    fn bump_revocation_epoch_handles_cas_retries_fallback_and_corruption() -> Result<()> {
        // Bounded CAS retry succeeds when conflicts < DEFAULT_CAS_RETRIES.
        let store_retry = ConflictInjectingStore::new(3);
        let next = bump_revocation_epoch_in_store(&store_retry, 0)?;
        assert_eq!(next, 1);
        assert_eq!(store_retry.conflicts_remaining.load(Ordering::Acquire), 0);

        // Monotonic fallback overwrite succeeds when CAS conflicts exceed DEFAULT_CAS_RETRIES.
        let store_fallback = ConflictInjectingStore::new(DEFAULT_CAS_RETRIES + 2);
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
