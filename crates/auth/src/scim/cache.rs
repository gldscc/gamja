//! Epoch-synced, wait-free `ArcSwapOption` cache for SCIM directory lookups and bearer tokens.
//!
//! Eliminates O(N) serial `StateStore` scans on `scim_enrichment()`, `scim_enrichment_by_id()`,
//! and `verify_scim_bearer()` hot paths while guaranteeing immediate local invalidation on every
//! SCIM mutation and sub-second cross-gateway invalidation via `Authority::sync_revocation_epoch()`.

use super::types::{ScimEnrichment, ScimUserRecord};
use crate::{Authority, identity::Identity};
use arc_swap::ArcSwapOption;
use model::Result;
use parking_lot::RwLock;
use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Safety TTL for cached SCIM directory snapshots (matches `STS_SESSION_CACHE_TTL`).
/// Local SCIM mutations and remote `sync_revocation_epoch()` bumps invalidate immediately.
pub(crate) const SCIM_DIRECTORY_CACHE_TTL: Duration = Duration::from_secs(5);

#[cfg(test)]
const USE_DEFAULT_TTL: u64 = u64::MAX;

/// Immutable point-in-time snapshot of SCIM users and active
/// bearer token hashes for O(1) wait-free lookups on authentication hot paths.
pub(crate) struct CachedScimDirectory {
    epoch: u64,
    loaded_at: Instant,
    users: Vec<Arc<ScimUserRecord>>,
    by_external_id: HashMap<String, usize>,
    by_user_name: HashMap<String, usize>,
    by_email: HashMap<String, usize>,
    active_token_hashes: Vec<String>,
}

impl fmt::Debug for CachedScimDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedScimDirectory")
            .field("epoch", &self.epoch)
            .field("loaded_at", &self.loaded_at)
            .field("users", &self.users.len())
            .field("active_tokens", &self.active_token_hashes.len())
            .finish()
    }
}

impl CachedScimDirectory {
    pub(crate) fn build(
        epoch: u64,
        users: Vec<ScimUserRecord>,
        active_token_hashes: Vec<String>,
    ) -> Self {
        let len = users.len();
        let mut arc_users = Vec::with_capacity(len);
        let mut by_external_id = HashMap::with_capacity(len);
        let mut by_user_name = HashMap::with_capacity(len);
        let mut by_email = HashMap::with_capacity(len);

        for (idx, user) in users.into_iter().enumerate() {
            if let Some(ext) = &user.external_id {
                by_external_id.entry(ext.clone()).or_insert(idx);
            }
            by_user_name.entry(user.user_name.clone()).or_insert(idx);
            if let Some(email) = &user.email {
                by_email.entry(email.clone()).or_insert(idx);
            }
            arc_users.push(Arc::new(user));
        }

        Self {
            epoch,
            loaded_at: Instant::now(),
            users: arc_users,
            by_external_id,
            by_user_name,
            by_email,
            active_token_hashes,
        }
    }

    pub(crate) fn is_fresh(&self, current_epoch: u64, ttl: Duration) -> bool {
        self.is_fresh_at(current_epoch, ttl, Instant::now())
    }

    fn is_fresh_at(&self, current_epoch: u64, ttl: Duration, now: Instant) -> bool {
        self.epoch == current_epoch && now.saturating_duration_since(self.loaded_at) < ttl
    }

    /// O(1) lookup by `external_id` -> `user_name` -> `email`, preserving exact matching and
    /// active-status semantics of [`super::matches_scim_user`], failing closed if any matching
    /// record is inactive and preserving the highest `revocation_gen` across matches.
    pub(crate) fn enrichment(&self, identity: &Identity) -> Option<ScimEnrichment> {
        let candidates = [
            self.by_external_id.get(identity.subject.as_str()).copied(),
            self.by_user_name.get(identity.subject.as_str()).copied(),
            identity
                .email
                .as_deref()
                .and_then(|email| self.by_email.get(email).copied()),
        ];
        let mut best: Option<ScimEnrichment> = None;
        for idx in candidates.into_iter().flatten() {
            let enrichment = self.enrichment_at(idx);
            if !enrichment.active {
                return Some(enrichment);
            }
            match &mut best {
                Some(current) => {
                    if enrichment.revocation_gen > current.revocation_gen {
                        current.revocation_gen = enrichment.revocation_gen;
                    }
                }
                None => best = Some(enrichment),
            }
        }
        best
    }

    fn enrichment_at(&self, idx: usize) -> ScimEnrichment {
        let user = &self.users[idx];
        // WP2 role-only model: SCIM provisioning is strictly an active/inactive kill-switch
        // and user metadata record; SCIM groups/roles never enrich RBAC permissions.
        ScimEnrichment {
            user_id: user.id.clone(),
            active: user.active,
            revocation_gen: user.revocation_gen,
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            groups: Vec::new(),
            roles: Vec::new(),
        }
    }

    /// Constant-time membership check across all non-revoked SCIM bearer token hashes.
    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn verify_token_hash(&self, candidate_hash: &str) -> bool {
        let mut matched = false;
        for hash in &self.active_token_hashes {
            if model::crypto::ct_eq(hash.as_bytes(), candidate_hash.as_bytes()) {
                matched = true;
            }
        }
        matched
    }
}

/// Wait-free `ArcSwapOption` SCIM directory cache with single-flight coalesced refresh and
/// race-free epoch/generation invalidation.
pub(crate) struct ScimDirectoryCache {
    snapshot: ArcSwapOption<CachedScimDirectory>,
    refresh_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
    /// Coordinates `store_if_current` (shared read) against `invalidate` (exclusive write) so an
    /// in-flight directory load cannot publish stale data after an invalidation completes; never
    /// touched on wait-free `get_fresh` hot-path reads.
    invalidation_gate: RwLock<()>,
    #[cfg(test)]
    ttl_override_ns: AtomicU64,
}

impl ScimDirectoryCache {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: ArcSwapOption::empty(),
            refresh_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            invalidation_gate: RwLock::new(()),
            #[cfg(test)]
            ttl_override_ns: AtomicU64::new(USE_DEFAULT_TTL),
        }
    }

    fn effective_ttl(&self) -> Duration {
        #[cfg(test)]
        {
            let ns = self.ttl_override_ns.load(Ordering::Acquire);
            if ns != USE_DEFAULT_TTL {
                return Duration::from_nanos(ns);
            }
        }
        SCIM_DIRECTORY_CACHE_TTL
    }

    #[cfg(test)]
    pub(crate) fn set_ttl_for_test(&self, ttl: Duration) {
        let ns = u64::try_from(ttl.as_nanos()).unwrap_or(USE_DEFAULT_TTL - 1);
        self.ttl_override_ns
            .store(ns.min(USE_DEFAULT_TTL - 1), Ordering::Release);
    }

    pub(crate) fn get_fresh(&self, current_epoch: u64) -> Option<Arc<CachedScimDirectory>> {
        let guard = self.snapshot.load();
        let dir = guard.as_ref()?;
        if dir.is_fresh(current_epoch, self.effective_ttl()) {
            Some(Arc::clone(dir))
        } else {
            None
        }
    }

    pub(crate) async fn lock_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.refresh_lock.lock().await
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn store_if_current(
        &self,
        snapshot: Arc<CachedScimDirectory>,
        expected_gen: u64,
        expected_epoch: u64,
        current_epoch: impl FnOnce() -> u64,
    ) {
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let _gate = self.invalidation_gate.read();
        if self.generation.load(Ordering::Acquire) == expected_gen
            && current_epoch() == expected_epoch
        {
            self.snapshot.store(Some(snapshot));
        }
    }

    pub(crate) fn invalidate(&self) {
        let _gate = self.invalidation_gate.write();
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.snapshot.store(None);
    }
}

impl Authority {
    /// Immediately drop the local cached SCIM directory snapshot so the next lookup reloads.
    pub(crate) fn invalidate_scim_cache(&self) {
        self.scim_cache.invalidate();
    }

    /// Return a fresh `CachedScimDirectory` snapshot in O(1) on hit, or coalesce concurrent misses
    /// behind a single-flight `StateStore` load.
    pub(crate) async fn scim_directory(&self) -> Result<Arc<CachedScimDirectory>> {
        let current_epoch = self.local_revocation_epoch();
        if let Some(cached) = self.scim_cache.get_fresh(current_epoch) {
            return Ok(cached);
        }
        let _refresh = self.scim_cache.lock_refresh().await;
        let current_epoch = self.local_revocation_epoch();
        if let Some(cached) = self.scim_cache.get_fresh(current_epoch) {
            return Ok(cached);
        }
        let expected_gen = self.scim_cache.generation();
        let expected_epoch = current_epoch;

        let users = self.load_all_scim_users().await?;
        let active_token_hashes = self.load_active_scim_token_hashes().await?;

        let snapshot = Arc::new(CachedScimDirectory::build(
            expected_epoch,
            users,
            active_token_hashes,
        ));
        self.scim_cache.store_if_current(
            Arc::clone(&snapshot),
            expected_gen,
            expected_epoch,
            || self.local_revocation_epoch(),
        );
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, ScimConfig,
        identity::{Identity, IdentityProvider},
        session::Principal,
    };
    use contracts::{
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyScalar, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TableName,
            TablePort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
            UpdateItemResp,
        },
        test_support::MemTable,
    };
    use http::Method;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Default)]
    struct CountingStore {
        inner: MemTable,
        scim_list_calls: AtomicUsize,
        scim_load_calls: AtomicUsize,
        group_list_calls: AtomicUsize,
        reject_group_queries: AtomicBool,
    }

    impl CountingStore {
        fn scim_list_count(&self) -> usize {
            self.scim_list_calls.load(Ordering::Acquire)
        }

        fn scim_load_count(&self) -> usize {
            self.scim_load_calls.load(Ordering::Acquire)
        }

        fn group_list_count(&self) -> usize {
            self.group_list_calls.load(Ordering::Acquire)
        }

        fn reset_counts(&self) {
            self.scim_list_calls.store(0, Ordering::Release);
            self.scim_load_calls.store(0, Ordering::Release);
            self.group_list_calls.store(0, Ordering::Release);
        }
    }

    fn is_scim_query(req: &QueryReq) -> bool {
        req.index_name.as_deref() == Some("gsi_kind")
            || matches!(
                req.key_condition.expr_attr_values.get(":pk"),
                Some(AttributeValue::S(pk)) if pk == "SCIM_TOKEN"
            )
    }

    impl TablePort for CountingStore {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            if let KeyScalar::String(pk) = &req.key.pk
                && (pk.starts_with("USER#") || pk.starts_with("GROUP#") || pk == "SCIM_TOKEN")
            {
                self.scim_load_calls.fetch_add(1, Ordering::AcqRel);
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
            if is_scim_query(req) {
                self.scim_list_calls.fetch_add(1, Ordering::AcqRel);
            }
            if req.index_name.as_deref() == Some("gsi_kind")
                && matches!(
                    req.key_condition.expr_attr_values.get(":v"),
                    Some(AttributeValue::S(kind)) if kind == "GROUP"
                )
            {
                self.group_list_calls.fetch_add(1, Ordering::AcqRel);
                if self.reject_group_queries.load(Ordering::Acquire) {
                    return Err(model::Error::ResourceExhausted(
                        "test group query unavailable".into(),
                    ));
                }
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

    impl PartitionDirectoryPort for CountingStore {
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

    impl PlatformTableEnsurePort for CountingStore {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    async fn build_authority(store: PlatformTableClient) -> Arc<Authority> {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        cfg.providers.scim = ScimConfig {
            enabled: true,
            static_bearer_token: None,
            ..ScimConfig::new()
        };
        Authority::new(store, cfg).await.unwrap()
    }

    async fn scim_call(
        auth: &Authority,
        bearer: &str,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let bytes = body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default();
        let header = format!("Bearer {bearer}");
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

    fn identity_for(subject: &str, email: Option<&str>) -> Identity {
        Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example.test".into(),
            subject: subject.into(),
            email: email.map(str::to_owned),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn fifty_enrichment_and_bearer_calls_issue_one_directory_load_and_invalidate_immediately()
    -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let client = PlatformTableClient::from_unified(Arc::clone(&store));
        let console = build_authority(client.clone()).await;
        let gateway = build_authority(client).await;

        let admin = console.create_session(Principal::LocalAdmin).await?;
        let token = console
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "okta-prod")
            .await?;
        let bearer_header = format!("Bearer {}", token.token);

        let (status, alice_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "externalId": "ext-alice",
                "userName": "alice",
                "displayName": "Alice",
                "active": true,
                "emails": [{"value": "alice@corp.test", "primary": true}],
                "groups": [{"value": "direct-grp"}],
                "roles": [{"value": "analyst"}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let alice_id = alice_json["id"].as_str().unwrap().to_owned();

        let (status, bob_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "bob",
                "active": false,
                "emails": [{"value": "bob@corp.test", "primary": true}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let _bob_id = bob_json["id"].as_str().unwrap().to_owned();

        let (status, grp_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Groups",
            Some(serde_json::json!({
                "displayName": "engineering",
                "members": [{"value": alice_id}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let grp_id = grp_json["id"].as_str().unwrap().to_owned();

        // Sync gateway to the post-provisioning epoch before measuring its cache hits.
        assert!(gateway.sync_revocation_epoch()?);
        assert!(!gateway.sync_revocation_epoch()?);

        // 1. Prove 50 consecutive scim_enrichment() + 50 verify_scim_bearer() calls issue ONE load total.
        store.reset_counts();
        for i in 0..50usize {
            let id = match i % 3 {
                0 => identity_for("ext-alice", None),
                1 => identity_for("alice", None),
                _ => identity_for("unmatched-sub", Some("alice@corp.test")),
            };
            let enriched = console.scim_enrichment(&id).await?.unwrap();
            assert!(enriched.active);
            assert_eq!(enriched.user_id, alice_id);
            assert!(enriched.groups.is_empty());
            assert!(enriched.roles.is_empty());

            console.verify_scim_bearer(Some(&bearer_header)).await?;
        }
        // Inactive user lookup still returns Some(active == false) from the same snapshot.
        let bob_enriched = console
            .scim_enrichment(&identity_for("bob", None))
            .await?
            .unwrap();
        assert!(!bob_enriched.active);
        // One load queries users via gsi_kind and tokens via PK, never groups or point reads.
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 0);

        // Warm gateway cache once and verify zero RPCs on subsequent hits.
        store.reset_counts();
        for _ in 0..10 {
            let enriched = gateway
                .scim_enrichment(&identity_for("ext-alice", None))
                .await?
                .unwrap();
            assert!(enriched.active);
            assert!(enriched.groups.is_empty());
            gateway.verify_scim_bearer(Some(&bearer_header)).await?;
        }
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 0);

        // 2. Group update on console immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        let (status, _) = scim_call(
            &console,
            &token.token,
            Method::PATCH,
            &format!("/scim/v2/Groups/{grp_id}"),
            Some(serde_json::json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "displayName", "value": "platform-eng" }]
            })),
        )
        .await;
        assert_eq!(status, 200);

        let local_after_grp = console
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(local_after_grp.groups.is_empty());

        assert!(gateway.sync_revocation_epoch()?);
        let remote_after_grp = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(remote_after_grp.groups.is_empty());

        // 3. User deactivation immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        console
            .set_scim_user_active(&admin.cookie, &admin.csrf_token, &alice_id, false)
            .await?;

        let local_deactivated = console
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!local_deactivated.active);

        assert!(gateway.sync_revocation_epoch()?);
        let remote_deactivated = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!remote_deactivated.active);

        // 4. Token revocation immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        console
            .revoke_scim_token(&admin.cookie, &admin.csrf_token, &token.id)
            .await?;

        assert!(
            console
                .verify_scim_bearer(Some(&bearer_header))
                .await
                .is_err()
        );
        assert!(gateway.sync_revocation_epoch()?);
        assert!(
            gateway
                .verify_scim_bearer(Some(&bearer_header))
                .await
                .is_err()
        );

        // 5. Safety TTL expiry triggers a fresh reload even without an epoch bump.
        store.reset_counts();
        gateway.scim_cache.set_ttl_for_test(Duration::ZERO);
        let reloaded = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!reloaded.active);
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 0);
        gateway
            .scim_cache
            .set_ttl_for_test(SCIM_DIRECTORY_CACHE_TTL);

        Ok(())
    }

    #[tokio::test]
    async fn group_query_failure_does_not_block_cold_or_expired_role_only_directory() -> Result<()>
    {
        let store = Arc::new(CountingStore::default());
        let auth = build_authority(PlatformTableClient::from_unified(Arc::clone(&store))).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let token = auth
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "group-query-failure")
            .await?;
        let (status, user) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "alice",
                "displayName": "Alice",
                "active": true,
                "emails": [{"value": "alice@corp.test", "primary": true}],
                "groups": [{"value": "direct-grp"}],
                "roles": [{"value": "analyst"}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let user_id = user["id"].as_str().unwrap();
        let (status, group) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Groups",
            Some(serde_json::json!({
                "displayName": "engineering",
                "members": [{"value": user_id}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let group_id = group["id"].as_str().unwrap();

        auth.invalidate_scim_cache();
        auth.scim_cache.set_ttl_for_test(Duration::from_secs(3600));
        store.reject_group_queries.store(true, Ordering::Release);
        let identity = identity_for("alice", None);
        let bearer = format!("Bearer {}", token.token);

        // Both a cold load and a forced expiry succeed while group queries fail.
        for expired in [false, true] {
            store.reset_counts();
            if expired {
                auth.scim_cache.set_ttl_for_test(Duration::ZERO);
            }
            let enriched = auth.scim_enrichment(&identity).await?.unwrap();
            assert_eq!(enriched.user_id, user_id);
            assert!(enriched.active);
            assert_eq!(enriched.display_name.as_deref(), Some("Alice"));
            assert_eq!(enriched.email.as_deref(), Some("alice@corp.test"));
            assert!(enriched.groups.is_empty());
            assert!(enriched.roles.is_empty());
            assert_eq!(store.scim_list_count(), 2);
            assert_eq!(store.group_list_count(), 0);
            assert_eq!(store.scim_load_count(), 0);

            // Restore the TTL so the newly loaded snapshot is hot for both callers.
            auth.scim_cache.set_ttl_for_test(Duration::from_secs(3600));
            store.reset_counts();
            assert!(auth.scim_enrichment(&identity).await?.unwrap().active);
            auth.verify_scim_bearer(Some(&bearer)).await?;
            assert_eq!(store.scim_list_count(), 0);
            assert_eq!(store.group_list_count(), 0);
            assert_eq!(store.scim_load_count(), 0);
        }

        // The provisioning endpoint still queries the canonical group directory and
        // propagates the storage error rather than silently dropping group records.
        assert!(matches!(
            auth.handle_scim(&Method::GET, "/scim/v2/Groups", "", Some(&bearer), &[])
                .await,
            Err(model::Error::ResourceExhausted(_))
        ));
        assert_eq!(store.group_list_count(), 1);
        store.reject_group_queries.store(false, Ordering::Release);
        let (status, groups) =
            scim_call(&auth, &token.token, Method::GET, "/scim/v2/Groups", None).await;
        assert_eq!(status, 200);
        assert_eq!(groups["Resources"][0]["id"], group_id);
        assert_eq!(groups["Resources"][0]["members"][0]["value"], user_id);
        assert_eq!(store.group_list_count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_cold_cache_misses() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = build_authority(PlatformTableClient::from_unified(Arc::clone(&store))).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let token = auth
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "concurrent-test")
            .await?;
        let (status, _) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "carol",
                "active": true
            })),
        )
        .await;
        assert_eq!(status, 201);

        store.reset_counts();
        let bearer = format!("Bearer {}", token.token);
        let mut tasks = Vec::new();
        let start = Arc::new(tokio::sync::Barrier::new(16));
        for i in 0..16usize {
            let auth = Arc::clone(&auth);
            let bearer = bearer.clone();
            let start = Arc::clone(&start);
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                if i % 2 == 0 {
                    let enriched = auth
                        .scim_enrichment(&identity_for("carol", None))
                        .await?
                        .unwrap();
                    assert!(enriched.active);
                } else {
                    auth.verify_scim_bearer(Some(&bearer)).await?;
                }
                Ok::<(), model::Error>(())
            }));
        }
        for task in tasks {
            task.await.unwrap()?;
        }
        // All 16 concurrent callers share one two-query refresh.
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 0);
        Ok(())
    }

    #[test]
    fn cached_directory_preserves_lookup_precedence_role_only_enrichment_and_ttl_bounds() {
        let u1 = ScimUserRecord {
            id: "usr_1".into(),
            external_id: Some("sub-ext".into()),
            user_name: "u1-name".into(),
            display_name: Some("User One".into()),
            email: Some("shared@corp.test".into()),
            active: true,
            groups: vec!["direct".into()],
            roles: vec!["r1".into()],
            revocation_gen: 0,
            updated_at: 1,
        };
        let u2 = ScimUserRecord {
            id: "usr_2".into(),
            external_id: None,
            user_name: "sub-ext".into(),
            display_name: Some("User Two".into()),
            email: Some("u2@corp.test".into()),
            active: true,
            groups: vec![],
            roles: vec![],
            revocation_gen: 0,
            updated_at: 1,
        };
        let dir = CachedScimDirectory::build(7, vec![u1, u2], vec!["hash-a".into()]);
        // external_id takes precedence over user_name.
        let by_ext = dir.enrichment(&identity_for("sub-ext", None)).unwrap();
        assert_eq!(by_ext.user_id, "usr_1");
        // SCIM group enrichment is disabled in the role-only authz model.
        assert!(by_ext.groups.is_empty());
        assert!(by_ext.roles.is_empty());
        // Falls back to user_name and email.
        assert_eq!(
            dir.enrichment(&identity_for("u1-name", None))
                .unwrap()
                .user_id,
            "usr_1"
        );
        assert_eq!(
            dir.enrichment(&identity_for("other", Some("u2@corp.test")))
                .unwrap()
                .user_id,
            "usr_2"
        );
        // Exact email matching (case-sensitive, matching matches_scim_user).
        assert!(
            dir.enrichment(&identity_for("other", Some("U2@CORP.TEST")))
                .is_none()
        );
        // Active token hash verification + Debug redaction.
        assert!(dir.verify_token_hash("hash-a"));
        assert!(!dir.verify_token_hash("hash-b"));
        assert!(!format!("{dir:?}").contains("hash-a"));

        // Deterministic TTL and epoch checks without sleeping.
        let t0 = dir.loaded_at;
        assert!(dir.is_fresh_at(7, SCIM_DIRECTORY_CACHE_TTL, t0 + Duration::from_secs(4)));
        assert!(!dir.is_fresh_at(7, SCIM_DIRECTORY_CACHE_TTL, t0 + Duration::from_secs(5)));
        assert!(!dir.is_fresh_at(8, SCIM_DIRECTORY_CACHE_TTL, t0));
    }
}
