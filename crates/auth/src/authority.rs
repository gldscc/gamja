//! Runtime identity [`Authority`], sharded login rate-limiter, quarantine checks, and crypto helpers.

use crate::{Config, ExternalAuthState, authz, cache, oidc, rbac, records, revocation, scim, sts};
use arc_swap::{ArcSwap, ArcSwapOption};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::StateStore;
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const ATTEMPT_SHARDS: usize = 16;
const TOTAL_ATTEMPTS_CAPACITY: usize = 1024;
const POLICY_CACHE_CAPACITY: usize = 256;

pub(crate) fn attempt_shard_index(ip: IpAddr) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    match ip {
        IpAddr::V4(v4) => {
            hash ^= 4;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
            for byte in v4.octets() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            hash ^= 6;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
            for byte in v6.octets() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    ((hash ^ (hash >> 16)) as usize) & (ATTEMPT_SHARDS - 1)
}

pub struct Authority {
    pub(crate) records: Arc<dyn StateStore>,
    pub(crate) config: Config,
    pub(crate) rbac_runtime: ArcSwapOption<rbac::Policy>,
    pub(crate) external_auth: Arc<ArcSwap<ExternalAuthState>>,
    pub(crate) quarantine: Arc<contracts::QuarantineSet>,
    pub(crate) authz_store: Arc<authz::AuthzStore>,
    pub(crate) authorizer: Arc<authz::Authorizer>,
    pub(crate) last_security_sync_ms: Arc<AtomicU64>,
    pub(crate) master: Zeroizing<[u8; 32]>,
    pub(crate) requests: Arc<Semaphore>,
    pub(crate) argon: Arc<Semaphore>,
    pub(crate) attempts: [CachePadded<Mutex<cache::Attempts>>; ATTEMPT_SHARDS],
    pub(crate) oidc_client: oidc::Client,
    pub(crate) http_slots: Arc<Semaphore>,
    pub(crate) state_slots: Arc<Semaphore>,
    pub(crate) file_slots: Arc<Semaphore>,
    pub(crate) catalog_slots: Arc<Semaphore>,
    pub(crate) jwt_slots: Arc<Semaphore>,
    pub(crate) sts_cache: sts::StsSessionCache,
    pub(crate) scim_cache: scim::ScimDirectoryCache,
    pub(crate) policy_cache: model::cache::ShardedCache<[u8; 32], Arc<crate::policy::Policy>>,
    pub(crate) local_revocation_epoch: Arc<AtomicU64>,
    pub(crate) local_authz_epoch: AtomicU64,
    closing: AtomicBool,
}

impl Authority {
    pub async fn new(records: Arc<dyn StateStore>, mut config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        let master = records::initialize(records.clone()).await?;
        let password = config.providers.bootstrap_admin_password.take();
        let initial = std::mem::take(&mut config.providers.initial_mappings);
        let bootstrap_file = config.authz.bootstrap_file.take();
        let oidc_client = oidc::Client::new(config.network.allow_insecure_loopback)?;
        let initial_rbac = config.providers.rbac.clone();
        let max_credentials = config.limits.max_credentials;
        let initial_external_auth = Arc::new(ArcSwap::from_pointee(
            config.providers.to_external_auth_state(),
        ));
        let authz_state = config
            .ports
            .authz_state
            .clone()
            .unwrap_or_else(|| records.clone());
        let authz_resource_state = config
            .ports
            .authz_resource_state
            .clone()
            .unwrap_or_else(|| records.clone());
        let authz_store = Arc::new(authz::AuthzStore::new(
            authz_state,
            authz_resource_state,
            config.authz.quotas,
        )?);
        let quarantine = Arc::new(contracts::QuarantineSet::new());
        let denials = Arc::new(authz::DenialEmitter::new(
            Duration::from_secs(authz::DEFAULT_DENIAL_EVENT_TTL_SECS),
            config.ports.authz_denial_sink.clone(),
        ));
        let last_security_sync_ms = Arc::new(AtomicU64::new(model::time::now_ms()));
        let local_revocation_epoch = Arc::new(AtomicU64::new(0));
        let issuer_ext = initial_external_auth.clone();
        let authorizer = Arc::new(
            authz::Authorizer::new(
                authz_store.clone(),
                quarantine.clone(),
                denials,
                config
                    .authz
                    .security_max_staleness_secs
                    .saturating_mul(1_000),
                config.authz.effective_cache_bytes,
            )
            .with_shared_epochs(
                last_security_sync_ms.clone(),
                local_revocation_epoch.clone(),
            )
            .with_issuer_check(Arc::new(move |issuer| {
                let norm = issuer.trim_end_matches('/');
                if matches!(norm, "" | "local" | "scim://directory" | "sts") {
                    return true;
                }
                let ext = issuer_ext.load();
                if ext.oidc.is_none() && ext.workload_oidc.is_empty() && ext.saml.is_none() {
                    return true;
                }
                let matches_oidc = ext
                    .oidc
                    .as_ref()
                    .is_some_and(|o| o.issuer.trim_end_matches('/') == norm);
                let matches_workload = ext
                    .workload_oidc
                    .iter()
                    .any(|w| w.enabled && w.issuer.trim_end_matches('/') == norm);
                let matches_saml = ext
                    .saml
                    .as_ref()
                    .is_some_and(|s| s.core.entity_id.trim_end_matches('/') == norm);
                matches_oidc || matches_workload || matches_saml
            })),
        );
        let this = Arc::new(Self {
            records,
            config,
            rbac_runtime: ArcSwapOption::new(initial_rbac.clone()),
            external_auth: initial_external_auth,
            quarantine,
            authz_store,
            authorizer,
            last_security_sync_ms,
            master: Zeroizing::new(master),
            requests: Arc::new(Semaphore::new(8)),
            argon: Arc::new(Semaphore::new(1)),
            attempts: std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(cache::Attempts::with_capacity(
                    TOTAL_ATTEMPTS_CAPACITY / ATTEMPT_SHARDS,
                )))
            }),
            oidc_client,
            http_slots: Arc::new(Semaphore::new(8)),
            state_slots: Arc::new(Semaphore::new(8)),
            catalog_slots: Arc::new(Semaphore::new(2)),
            file_slots: Arc::new(Semaphore::new(2)),
            jwt_slots: Arc::new(Semaphore::new(8)),
            sts_cache: sts::StsSessionCache::new(max_credentials),
            scim_cache: scim::ScimDirectoryCache::new(),
            policy_cache: model::cache::ShardedCache::new(POLICY_CACHE_CAPACITY),
            local_revocation_epoch,
            local_authz_epoch: AtomicU64::new(0),
            closing: AtomicBool::new(false),
        });
        let cur_authz_epoch = this.authz_store.epoch()?;
        this.local_authz_epoch
            .store(cur_authz_epoch, Ordering::Release);
        if initial_rbac.is_none() && initial.is_empty() {
            authz::verify_no_legacy_rbac_keys(this.records.as_ref())?;
        }
        if let Some(raw) = this
            .load(revocation::AUTH_REVOCATION_EPOCH_KEY.into(), 8)
            .await?
        {
            let epoch = revocation::decode_epoch(&raw)?;
            this.local_revocation_epoch.store(epoch, Ordering::Release);
        }
        if let Some((settings, _)) = this
            .json::<rbac::Settings>("auth/v1/rbac/policy".into())
            .await?
        {
            let policy = Arc::new(rbac::Policy::new(settings)?);
            this.rbac_runtime.store(Some(policy));
        }
        if let Some(password) = password {
            this.bootstrap_admin(password).await?;
        }
        for mapping in initial {
            this.save_mapping_inner(mapping, true).await?;
        }
        if let Some(path) = bootstrap_file {
            authz::bootstrap_from_file(&this.authz_store, &path)?;
        }
        Ok(this)
    }

    pub(crate) fn enter(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("authority is draining".into()));
        }
        let permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority request limit reached".into()))?;
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("authority is draining".into()));
        }
        Ok(permit)
    }

    /// Permanently close API admission and wait for real blocking work, including canceled HTTP jobs.
    /// Stop the HTTP listener and maintenance callers before invoking this method.
    pub async fn quiesce(&self, timeout: Duration) -> Result<()> {
        self.closing.store(true, Ordering::Release);
        tokio::time::timeout(timeout, async {
            if let Some(dav) = &self.config.ports.webdav {
                dav.quiesce(timeout).await?;
            }
            if let Some(console) = &self.config.ports.console {
                console.quiesce(timeout).await?;
            }
            let _requests = self.requests.clone().acquire_many_owned(8).await;
            let _catalog = self.catalog_slots.clone().acquire_many_owned(2).await;
            let _files = self.file_slots.clone().acquire_many_owned(2).await;
            let _state = self.state_slots.clone().acquire_many_owned(8).await;
            let _jwt = self.jwt_slots.clone().acquire_many_owned(8).await;
            let _argon = self.argon.clone().acquire_owned().await;
            Ok::<(), Error>(())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("authority workers did not drain before deadline".into())
        })?
    }

    pub(crate) fn signature(&self, domain: &str, message: &[u8]) -> [u8; 32] {
        hmac_sha256_parts(self.master.as_ref(), &[domain.as_bytes(), &[0], message])
    }

    pub(crate) fn verify_signature(&self, domain: &str, message: &[u8], tag: &[u8]) -> bool {
        let expected = self.signature(domain, message);
        model::crypto::ct_eq(&expected, tag)
    }

    pub(crate) async fn load(
        &self,
        key: String,
        max: usize,
    ) -> Result<Option<contracts::StateValue>> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            // Local declaration order drops the backend Arc before releasing actual-work admission.
            let records = store;
            let bytes = records.load(&key)?;
            if bytes.as_ref().is_some_and(|b| b.len() > max) {
                return Err(Error::Corruption(
                    "authority record exceeds type bound".into(),
                ));
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    pub(crate) fn check_login_attempt(&self, ip: IpAddr) -> Result<()> {
        self.attempts[attempt_shard_index(ip)].lock().check(ip)
    }

    pub(crate) fn has_rbac(&self) -> bool {
        self.rbac_runtime.load().is_some()
    }

    pub(crate) fn with_rbac<R>(&self, f: impl FnOnce(Option<&Arc<rbac::Policy>>) -> R) -> R {
        let guard = self.rbac_runtime.load();
        f(guard.as_ref())
    }

    pub(crate) fn active_rbac(&self) -> Option<Arc<rbac::Policy>> {
        self.rbac_runtime.load_full()
    }

    /// Returns a cached compiled IAM [`crate::policy::Policy`] keyed by the SHA-256 digest of `policy_json`.
    pub(crate) fn compiled_policy(&self, policy_json: &str) -> Result<Arc<crate::policy::Policy>> {
        self.compiled_policy_with(policy_json, crate::policy::Policy::parse)
    }

    pub(crate) fn compiled_policy_with(
        &self,
        policy_json: &str,
        parse: impl FnOnce(&str) -> Result<crate::policy::Policy>,
    ) -> Result<Arc<crate::policy::Policy>> {
        let key = digest(policy_json.as_bytes());
        self.policy_cache
            .get_or_try_insert_with(&key, || parse(policy_json).map(Arc::new))
    }

    /// Quarantine a principal in the wait-free `ArcSwap` quarantine set.
    pub fn quarantine_principal(
        &self,
        record: contracts::security_shield::QuarantinedPrincipal,
    ) -> Result<()> {
        self.quarantine.quarantine(record)
    }

    /// Remove a principal from quarantine, returning the prior record if present.
    pub fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<contracts::security_shield::QuarantinedPrincipal> {
        self.quarantine.unquarantine(principal_id)
    }

    /// Atomically replace the active quarantine list.
    pub fn replace_quarantine_list(
        &self,
        records: Vec<contracts::security_shield::QuarantinedPrincipal>,
    ) -> Result<()> {
        self.quarantine.replace_list(records)
    }

    /// Return the pure role-only [`authz::AuthzStore`].
    pub fn authz_store(&self) -> &Arc<authz::AuthzStore> {
        &self.authz_store
    }

    /// Return the unified 4-stage [`authz::Authorizer`].
    pub fn authorizer(&self) -> &Arc<authz::Authorizer> {
        &self.authorizer
    }

    /// Return the last security sync timestamp (epoch milliseconds) observed by this authority.
    pub fn last_security_sync_ms(&self) -> u64 {
        self.last_security_sync_ms.load(Ordering::Acquire)
    }

    /// Poll `authz/v1/epoch` and invalidate compiled `EffectiveSet` cache if changed.
    pub fn sync_authz_epoch(&self) -> Result<bool> {
        let remote = self.authz_store.epoch()?;
        self.authorizer.record_security_sync();
        let prev = self.local_authz_epoch.swap(remote, Ordering::AcqRel);
        if remote > prev {
            self.authorizer.invalidate_cache();
            self.sts_cache.invalidate_all();
            return Ok(true);
        }
        Ok(false)
    }

    /// Wait-free check whether `principal_id` is currently quarantined.
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id)
    }

    /// Snapshot all currently quarantined principals.
    pub fn list_quarantined(&self) -> Vec<contracts::security_shield::QuarantinedPrincipal> {
        self.quarantine.list()
    }

    /// Control whether quarantined principals are also blocked from read inspection.
    pub fn set_quarantine_block_reads(&self, block: bool) {
        self.quarantine.set_block_reads(block);
    }

    /// Returns `true` when quarantined principals are also blocked from read inspection.
    pub fn quarantine_blocks_reads(&self) -> bool {
        self.quarantine.block_reads()
    }

    /// Enforce that neither `principal_id` nor optional `subject` is quarantined for write/mutation/STS ops.
    pub fn check_write_allowed(&self, principal_id: &str, subject: Option<&str>) -> Result<()> {
        if self.quarantine.is_quarantined(principal_id)
            || subject.is_some_and(|s| self.quarantine.is_quarantined(s))
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    /// Enforce read inspection policy when a principal is quarantined.
    pub fn check_read_allowed(&self, principal_id: &str, subject: Option<&str>) -> Result<()> {
        if self.quarantine.block_reads()
            && (self.quarantine.is_quarantined(principal_id)
                || subject.is_some_and(|s| self.quarantine.is_quarantined(s)))
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    /// Enforce wait-free quarantine on a SigV4-authenticated S3/service action.
    pub fn check_sigv4_allowed(&self, principal_id: &str, action: &str) -> Result<()> {
        if contracts::iam_actions::is_read_only_s3_action(action) {
            self.check_read_allowed(principal_id, None)
        } else {
            self.check_write_allowed(principal_id, None)
        }
    }

    pub async fn status(&self) -> Result<Status> {
        let _permit = self.enter()?;
        let admin = self.admin_record().await?;
        let rbac = self.rbac_runtime.load();
        let ext = self.external_auth.load();
        Ok(Status {
            oidc_configured: ext.oidc.is_some(),
            oidc_issuer: ext.oidc.as_ref().map(|o| o.issuer.clone()),
            saml_configured: ext.saml.is_some(),
            saml_label: ext.saml.as_ref().and_then(|s| s.core.label.clone()),
            saml_entity_id: ext.saml.as_ref().map(|s| s.core.entity_id.clone()),
            scim_configured: ext.scim.enabled,
            rbac_configured: rbac.is_some(),
            rbac_scopes: rbac
                .as_deref()
                .map_or_else(Vec::new, |p| p.scopes().to_vec()),
            rbac_revision: rbac.as_deref().map(|p| p.revision().to_owned()),
            local_admin_initialized: admin.is_some(),
            local_admin_disabled: admin.is_some_and(|a| a.disabled),
        })
    }
}

#[derive(Serialize)]
pub struct Status {
    pub rbac_configured: bool,
    pub rbac_scopes: Vec<String>,
    pub rbac_revision: Option<String>,
    pub oidc_configured: bool,
    pub oidc_issuer: Option<String>,
    pub saml_configured: bool,
    pub saml_label: Option<String>,
    pub saml_entity_id: Option<String>,
    pub scim_configured: bool,
    pub local_admin_initialized: bool,
    pub local_admin_disabled: bool,
}

pub(crate) fn now() -> Result<u64> {
    Ok(model::time::now_secs())
}

pub(crate) fn random(bytes: usize) -> Result<String> {
    let mut value = vec![0; bytes];
    getrandom::fill(&mut value).map_err(Error::backend)?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_pad = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        k_pad[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn sharded_attempts_rate_limit_padding_and_isolation() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<cache::Attempts>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(
            std::mem::size_of::<CachePadded<Mutex<cache::Attempts>>>() >= model::CACHE_LINE_ALIGN
        );

        let shards: [CachePadded<Mutex<cache::Attempts>>; ATTEMPT_SHARDS] =
            std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(cache::Attempts::with_capacity(
                    TOTAL_ATTEMPTS_CAPACITY / ATTEMPT_SHARDS,
                )))
            });

        let mut seen_shards = HashSet::new();
        for host in 1..=64u8 {
            let ip: IpAddr = format!("10.0.0.{host}").parse().unwrap();
            seen_shards.insert(attempt_shard_index(ip));
        }
        assert!(seen_shards.len() >= 10);

        let ip_a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
        for _ in 0..5 {
            shards[attempt_shard_index(ip_a)]
                .lock()
                .check(ip_a)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_a)].lock().check(ip_a),
            Err(Error::ResourceExhausted(_))
        ));
        // Distinct IP keeps full allowance even across shards.
        for _ in 0..5 {
            shards[attempt_shard_index(ip_b)]
                .lock()
                .check(ip_b)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_b)].lock().check(ip_b),
            Err(Error::ResourceExhausted(_))
        ));
    }
}
