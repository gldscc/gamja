#![forbid(unsafe_code)]
//! External OIDC identities, explicit resource mappings and one recovery-only local admin.
pub mod cache;
pub mod external_auth;
pub mod file_settings;
pub mod http;
pub mod identity;
pub mod local;
pub mod oidc;
pub mod policy;
pub mod quarantine;
pub mod rbac;
mod records;
pub mod saml;
pub mod scim;
pub mod service_account;
pub mod session;
pub mod sigv4;
pub mod sts;
#[cfg(test)]
pub(crate) mod test_support;
pub mod user;
pub mod webdav;

use arc_swap::{ArcSwap, ArcSwapOption};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::StateStore;
use model::{CachePadded, Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub use external_auth::{ExternalAuthState, parse_saml_idp_metadata_xml};
pub use file_settings::{
    AuthFileSettings, AuthOriginContext, OidcFileSettings, OidcVerifierSettings,
    OriginAuthFileSettings, RegistryAuthFileSettings, SamlFileSettings, ScimFileSettings,
    WebdavAuthFileSettings,
};
pub use oidc::{OidcConfig, WorkloadOidcConfig};
pub use policy::Mapping;
pub use quarantine::QuarantineSet;
pub use saml::SamlConfig;
pub use scim::ScimConfig;
pub use session::{ConsoleSession, LoginStart};
pub use sigv4::{SigV4Credentials, SigV4Error, SigV4Request, SigV4Verifier};
pub use sts::{SigningCredential, TemporaryCredentials};
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

const ATTEMPT_SHARDS: usize = 16;
const TOTAL_ATTEMPTS_CAPACITY: usize = 1024;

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

/// Network origin, loopback override, and reverse-proxy trust configuration for [`Config`].
#[derive(Clone, Debug)]
pub struct AuthNetworkConfig {
    pub public_origin: url::Url,
    pub s3_endpoint: Option<String>,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Explicit proxy networks for dynamic ingress Pod addresses; pair with network policy.
    pub trusted_proxy_cidrs: Vec<ipnet::IpNet>,
}

impl AuthNetworkConfig {
    pub fn new(public_origin: &str) -> Result<Self> {
        let origin = url::Url::parse(public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public origin"))?;
        Ok(Self {
            public_origin: origin,
            s3_endpoint: None,
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_auth_network(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
        )
    }

    pub fn trusts_proxy(&self, peer: IpAddr) -> bool {
        trusts_proxy_peer(&self.trusted_proxy_ips, &self.trusted_proxy_cidrs, peer)
    }

    pub fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        if self.trusts_proxy(peer) {
            forwarded_proto == Some("https")
        } else {
            peer.is_loopback()
        }
    }
}

/// Session, temporary credential, login flow, and service-account capacity and TTL bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthSessionLimits {
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_service_accounts: u64,
}

impl Default for AuthSessionLimits {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_secs(3600),
            credential_max_ttl: Duration::from_secs(3600),
            max_sessions: 4096,
            max_credentials: 4096,
            max_flows: 1024,
            max_service_accounts: 2048,
        }
    }
}

impl AuthSessionLimits {
    pub fn validate(&self) -> Result<()> {
        if self.session_ttl < Duration::from_secs(1)
            || self.session_ttl > Duration::from_secs(86400)
            || self.credential_max_ttl < Duration::from_secs(900)
            || self.credential_max_ttl > Duration::from_secs(3600)
            || self.max_sessions == 0
            || self.max_sessions > 65536
            || self.max_credentials == 0
            || self.max_credentials > 65536
            || self.max_flows == 0
            || self.max_flows > 8192
            || self.max_service_accounts == 0
            || self.max_service_accounts > 65536
        {
            return Err(Error::InvalidArgument(
                "invalid authority configuration or TLS origin",
            ));
        }
        Ok(())
    }
}

/// External identity providers (OIDC, workload OIDC, SAML, SCIM), RBAC, and bootstrap admin settings.
pub struct AuthIdentityProviders {
    pub rbac: Option<Arc<rbac::Policy>>,
    pub console_group: Option<String>,
    pub oidc: Option<OidcConfig>,
    pub workload_oidc: Vec<WorkloadOidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub initial_mappings: Vec<Mapping>,
}

impl Default for AuthIdentityProviders {
    fn default() -> Self {
        Self {
            rbac: None,
            console_group: None,
            oidc: None,
            workload_oidc: Vec::new(),
            saml: None,
            scim: ScimConfig::new(),
            bootstrap_admin_password: None,
            initial_mappings: Vec::new(),
        }
    }
}

impl AuthIdentityProviders {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        validate_auth_identity_providers(
            self.oidc.as_ref(),
            &self.workload_oidc,
            self.saml.as_ref(),
            &self.scim,
            self.initial_mappings.len(),
            allow_insecure_loopback,
        )
    }

    pub fn to_external_auth_state(&self) -> ExternalAuthState {
        ExternalAuthState {
            oidc: self.oidc.clone(),
            saml: self.saml.clone(),
            scim: self.scim.clone(),
            admin_claim: None,
            workload_oidc: self.workload_oidc.clone(),
        }
    }
}

/// Optional storage, console UI, WebDAV, container, and memory-reservation ports wired into [`Authority`].
#[derive(Default)]
pub struct AuthBackendPorts {
    pub user_registry: Option<Arc<dyn user::registry::Registry>>,
    pub user_objects: Option<Arc<dyn user::storage::Storage>>,
    pub user_files: Option<Arc<dyn user::storage::Storage>>,
    pub user_catalog: Option<Arc<dyn user::Catalog>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    /// Optional static console and read-only telemetry, served by the same authenticated listener.
    pub console: Option<Arc<dyn http::console::ConsoleUi>>,
    pub uploads: Option<Arc<dyn user::uploads::Uploads>>,
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
}

fn validate_auth_network(
    url: &url::Url,
    allow_insecure_loopback: bool,
    trusted_proxy_ips: &[IpAddr],
    trusted_proxy_cidrs: &[ipnet::IpNet],
) -> Result<()> {
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !secure_url(url, allow_insecure_loopback)
        || trusted_proxy_ips.len() > 16
        || trusted_proxy_cidrs.len() > 16
    {
        return Err(Error::InvalidArgument(
            "invalid authority configuration or TLS origin",
        ));
    }
    Ok(())
}

fn validate_auth_identity_providers(
    oidc: Option<&OidcConfig>,
    workload_oidc: &[WorkloadOidcConfig],
    saml: Option<&SamlConfig>,
    scim: &ScimConfig,
    initial_mappings_len: usize,
    allow_insecure_loopback: bool,
) -> Result<()> {
    if initial_mappings_len > 64 {
        return Err(Error::InvalidArgument(
            "invalid authority configuration or TLS origin",
        ));
    }
    if let Some(oidc) = oidc {
        oidc.validate(allow_insecure_loopback)?;
    }
    oidc::WorkloadOidcConfig::validate_workload_list(workload_oidc, allow_insecure_loopback)?;
    if let Some(saml) = saml {
        saml.validate(allow_insecure_loopback)?;
    }
    scim.validate()?;
    Ok(())
}

fn trusts_proxy_peer(
    trusted_proxy_ips: &[IpAddr],
    trusted_proxy_cidrs: &[ipnet::IpNet],
    peer: IpAddr,
) -> bool {
    trusted_proxy_ips.contains(&peer)
        || trusted_proxy_cidrs
            .iter()
            .any(|network| network.contains(&peer))
}

pub struct Config {
    pub rbac: Option<Arc<rbac::Policy>>,
    pub console_group: Option<String>,
    pub user_registry: Option<Arc<dyn user::registry::Registry>>,
    pub user_objects: Option<Arc<dyn user::storage::Storage>>,
    pub user_files: Option<Arc<dyn user::storage::Storage>>,
    pub user_catalog: Option<Arc<dyn user::Catalog>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    /// Optional static console and read-only telemetry, served by the same authenticated listener.
    pub console: Option<Arc<dyn http::console::ConsoleUi>>,
    pub public_origin: url::Url,
    pub s3_endpoint: Option<String>,
    pub uploads: Option<Arc<dyn user::uploads::Uploads>>,
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub oidc: Option<OidcConfig>,
    pub workload_oidc: Vec<WorkloadOidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Explicit proxy networks for dynamic ingress Pod addresses; pair with network policy.
    pub trusted_proxy_cidrs: Vec<ipnet::IpNet>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub initial_mappings: Vec<Mapping>,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_service_accounts: u64,
}
impl Config {
    pub fn new(public_origin: &str) -> Result<Self> {
        let network = AuthNetworkConfig::new(public_origin)?;
        let limits = AuthSessionLimits::default();
        let providers = AuthIdentityProviders::default();
        let ports = AuthBackendPorts::default();
        Ok(Self {
            console: ports.console,
            rbac: providers.rbac,
            console_group: providers.console_group,
            user_catalog: ports.user_catalog,
            user_files: ports.user_files,
            user_objects: ports.user_objects,
            user_registry: ports.user_registry,
            user_usage: ports.user_usage,
            public_origin: network.public_origin,
            s3_endpoint: network.s3_endpoint,
            uploads: ports.uploads,
            containers: ports.containers,
            webdav: ports.webdav,
            oidc: providers.oidc,
            workload_oidc: providers.workload_oidc,
            saml: providers.saml,
            scim: providers.scim,
            bootstrap_admin_password: providers.bootstrap_admin_password,
            allow_insecure_loopback: network.allow_insecure_loopback,
            trusted_proxy_ips: network.trusted_proxy_ips,
            trusted_proxy_cidrs: network.trusted_proxy_cidrs,
            memory_reserve: ports.memory_reserve,
            session_ttl: limits.session_ttl,
            credential_max_ttl: limits.credential_max_ttl,
            initial_mappings: providers.initial_mappings,
            max_sessions: limits.max_sessions,
            max_credentials: limits.max_credentials,
            max_flows: limits.max_flows,
            max_service_accounts: limits.max_service_accounts,
        })
    }

    /// Snapshot the network/origin and proxy trust domain settings.
    pub fn network(&self) -> AuthNetworkConfig {
        AuthNetworkConfig {
            public_origin: self.public_origin.clone(),
            s3_endpoint: self.s3_endpoint.clone(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.clone(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.clone(),
        }
    }

    /// Apply a cohesive [`AuthNetworkConfig`] to this authority configuration.
    pub fn with_network(mut self, network: AuthNetworkConfig) -> Self {
        self.public_origin = network.public_origin;
        self.s3_endpoint = network.s3_endpoint;
        self.allow_insecure_loopback = network.allow_insecure_loopback;
        self.trusted_proxy_ips = network.trusted_proxy_ips;
        self.trusted_proxy_cidrs = network.trusted_proxy_cidrs;
        self
    }

    /// Snapshot the session, credential, flow, and service-account limits.
    pub const fn limits(&self) -> AuthSessionLimits {
        AuthSessionLimits {
            session_ttl: self.session_ttl,
            credential_max_ttl: self.credential_max_ttl,
            max_sessions: self.max_sessions,
            max_credentials: self.max_credentials,
            max_flows: self.max_flows,
            max_service_accounts: self.max_service_accounts,
        }
    }

    /// Apply a cohesive [`AuthSessionLimits`] block to this authority configuration.
    pub const fn with_limits(mut self, limits: AuthSessionLimits) -> Self {
        self.session_ttl = limits.session_ttl;
        self.credential_max_ttl = limits.credential_max_ttl;
        self.max_sessions = limits.max_sessions;
        self.max_credentials = limits.max_credentials;
        self.max_flows = limits.max_flows;
        self.max_service_accounts = limits.max_service_accounts;
        self
    }

    /// Snapshot the external identity provider, RBAC, and bootstrap settings.
    pub fn identity_providers(&self) -> AuthIdentityProviders {
        AuthIdentityProviders {
            rbac: self.rbac.clone(),
            console_group: self.console_group.clone(),
            oidc: self.oidc.clone(),
            workload_oidc: self.workload_oidc.clone(),
            saml: self.saml.clone(),
            scim: self.scim.clone(),
            bootstrap_admin_password: self.bootstrap_admin_password.clone(),
            initial_mappings: self.initial_mappings.clone(),
        }
    }

    /// Apply a cohesive [`AuthIdentityProviders`] block to this authority configuration.
    pub fn with_identity_providers(mut self, providers: AuthIdentityProviders) -> Self {
        self.rbac = providers.rbac;
        self.console_group = providers.console_group;
        self.oidc = providers.oidc;
        self.workload_oidc = providers.workload_oidc;
        self.saml = providers.saml;
        self.scim = providers.scim;
        self.bootstrap_admin_password = providers.bootstrap_admin_password;
        self.initial_mappings = providers.initial_mappings;
        self
    }

    /// Snapshot the optional storage, console, WebDAV, and container backend ports.
    pub fn backend_ports(&self) -> AuthBackendPorts {
        AuthBackendPorts {
            user_registry: self.user_registry.clone(),
            user_objects: self.user_objects.clone(),
            user_files: self.user_files.clone(),
            user_catalog: self.user_catalog.clone(),
            user_usage: self.user_usage.clone(),
            console: self.console.clone(),
            uploads: self.uploads.clone(),
            webdav: self.webdav.clone(),
            containers: self.containers.clone(),
            memory_reserve: self.memory_reserve.clone(),
        }
    }

    /// Apply a cohesive [`AuthBackendPorts`] block to this authority configuration.
    pub fn with_backend_ports(mut self, ports: AuthBackendPorts) -> Self {
        self.user_registry = ports.user_registry;
        self.user_objects = ports.user_objects;
        self.user_files = ports.user_files;
        self.user_catalog = ports.user_catalog;
        self.user_usage = ports.user_usage;
        self.console = ports.console;
        self.uploads = ports.uploads;
        self.webdav = ports.webdav;
        self.containers = ports.containers;
        self.memory_reserve = ports.memory_reserve;
        self
    }

    pub fn validate(&self) -> Result<()> {
        validate_auth_network(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
        )?;
        self.limits().validate()?;
        validate_auth_identity_providers(
            self.oidc.as_ref(),
            &self.workload_oidc,
            self.saml.as_ref(),
            &self.scim,
            self.initial_mappings.len(),
            self.allow_insecure_loopback,
        )
    }

    pub(crate) fn trusts_proxy(&self, peer: IpAddr) -> bool {
        trusts_proxy_peer(&self.trusted_proxy_ips, &self.trusted_proxy_cidrs, peer)
    }

    pub(crate) fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        if self.trusts_proxy(peer) {
            forwarded_proto == Some("https")
        } else {
            peer.is_loopback()
        }
    }
}
pub struct Authority {
    pub(crate) records: Arc<dyn StateStore>,
    pub(crate) config: Config,
    pub(crate) rbac_runtime: ArcSwapOption<rbac::Policy>,
    pub(crate) external_auth: ArcSwap<ExternalAuthState>,
    pub(crate) quarantine: Arc<quarantine::QuarantineSet>,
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
    closing: AtomicBool,
}

impl Authority {
    pub async fn new(records: Arc<dyn StateStore>, mut config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        let master = records::initialize(records.clone()).await?;
        let password = config.bootstrap_admin_password.take();
        let initial = std::mem::take(&mut config.initial_mappings);
        let oidc_client = oidc::Client::new()?;
        let initial_rbac = config.rbac.clone();
        let max_credentials = config.max_credentials;
        let initial_external_auth = Arc::new(ExternalAuthState {
            oidc: config.oidc.clone(),
            saml: config.saml.clone(),
            scim: config.scim.clone(),
            admin_claim: None,
            workload_oidc: config.workload_oidc.clone(),
        });
        let this = Arc::new(Self {
            records,
            config,
            rbac_runtime: ArcSwapOption::new(initial_rbac),
            external_auth: ArcSwap::new(initial_external_auth),
            quarantine: Arc::new(quarantine::QuarantineSet::new()),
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
            closing: AtomicBool::new(false),
        });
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
            if let Some(dav) = &self.config.webdav {
                dav.quiesce(timeout).await?;
            }
            if let Some(console) = &self.config.console {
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
        self.attempts[attempt_shard_index(ip)]
            .lock()
            .map_err(|_| Error::ResourceExhausted("login limiter poisoned".into()))?
            .check(ip)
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
            return Err(quarantine::QuarantineSet::denied_error());
        }
        Ok(())
    }

    /// Enforce read inspection policy when a principal is quarantined.
    pub fn check_read_allowed(&self, principal_id: &str, subject: Option<&str>) -> Result<()> {
        if self.quarantine.block_reads()
            && (self.quarantine.is_quarantined(principal_id)
                || subject.is_some_and(|s| self.quarantine.is_quarantined(s)))
        {
            return Err(quarantine::QuarantineSet::denied_error());
        }
        Ok(())
    }

    /// Enforce wait-free quarantine on a SigV4-authenticated S3/service action.
    pub fn check_sigv4_allowed(&self, principal_id: &str, action: &str) -> Result<()> {
        if quarantine::is_read_only_s3_action(action) {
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
            saml_label: ext.saml.as_ref().and_then(|s| s.label.clone()),
            saml_entity_id: ext.saml.as_ref().map(|s| s.entity_id.clone()),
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Unauthorized)
}
pub(crate) fn random(bytes: usize) -> Result<String> {
    let mut value = vec![0; bytes];
    getrandom::fill(&mut value).map_err(|e| Error::Backend(Box::new(e)))?;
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
pub(crate) fn secure_url(url: &url::Url, allow_loopback: bool) -> bool {
    url.scheme() == "https"
        || (allow_loopback
            && url.scheme() == "http"
            && url.host_str().is_some_and(|host| {
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            }))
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
                .unwrap()
                .check(ip_a)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_a)]
                .lock()
                .unwrap()
                .check(ip_a),
            Err(Error::ResourceExhausted(_))
        ));
        // Distinct IP keeps full allowance even across shards.
        for _ in 0..5 {
            shards[attempt_shard_index(ip_b)]
                .lock()
                .unwrap()
                .check(ip_b)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_b)]
                .lock()
                .unwrap()
                .check(ip_b),
            Err(Error::ResourceExhausted(_))
        ));
    }

    #[test]
    fn auth_config_domain_sub_configs_validate_and_compose() {
        let mut net = AuthNetworkConfig::new("https://console.example.com").unwrap();
        net.trusted_proxy_ips
            .push("10.0.0.1".parse::<IpAddr>().unwrap());
        net.validate().unwrap();
        assert!(net.trusts_proxy("10.0.0.1".parse().unwrap()));
        assert!(net.accepts_transport("10.0.0.1".parse().unwrap(), Some("https")));
        assert!(!net.accepts_transport("10.0.0.1".parse().unwrap(), Some("http")));

        let mut limits = AuthSessionLimits::default();
        limits.validate().unwrap();
        limits.max_sessions = 0;
        assert!(limits.validate().is_err());

        let valid_limits = AuthSessionLimits {
            session_ttl: Duration::from_secs(1800),
            max_sessions: 256,
            ..AuthSessionLimits::default()
        };
        let cfg = Config::new("https://initial.example.com")
            .unwrap()
            .with_network(net)
            .with_limits(valid_limits);
        assert_eq!(cfg.public_origin.as_str(), "https://console.example.com/");
        assert_eq!(cfg.limits(), valid_limits);
        cfg.validate().unwrap();
    }
}
