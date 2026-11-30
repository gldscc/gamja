//! OIDC code/PKCE flow and public-key JWT verification with bounded discovery/JWKS.

mod discovery;
mod keys;
mod verify;

use arc_swap::ArcSwap;
use contracts::ops::{MAX_WORKLOAD_OIDC_ISSUERS, WorkloadOidcIssuerConfig};
use discovery::DiscoveryCache;
pub use jsonwebtoken::Algorithm as JwtAlgorithm;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, MutexExt, Result};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Maximum number of issuers cached simultaneously (1 Primary OIDC + 16 Workload OIDC).
pub(crate) const MAX_CACHED_ISSUERS: usize = 1 + MAX_WORKLOAD_OIDC_ISSUERS;

const MAX_WORKLOAD_OIDC_AUDIENCES: usize = 16;

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub client_secret_post: bool,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<Algorithm>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl: Duration,
    pub refresh_cooldown: Duration,
}

impl OidcConfig {
    pub fn new(issuer: &str, client_id: &str) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: None,
            client_secret_post: false,
            scopes: vec!["openid".into()],
            allowed_algorithms: vec![Algorithm::RS256],
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
        }
    }

    pub(crate) fn validate(&self, allow_http: bool) -> Result<()> {
        validate_issuer_url(&self.issuer, allow_http, "invalid OIDC issuer")?;
        if self.client_id.is_empty()
            || self.client_id.len() > 256
            || self.client_secret.as_ref().is_some_and(|s| s.len() > 1024)
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || !self.scopes.iter().any(|s| s == "openid")
            || self
                .scopes
                .iter()
                .any(|s| s.is_empty() || s.len() > 64 || s.chars().any(char::is_whitespace))
            || self.allowed_algorithms.is_empty()
            || self.allowed_algorithms.len() > 3
            || self
                .allowed_algorithms
                .iter()
                .any(|a| !matches!(a, Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA))
        {
            return Err(Error::InvalidArgument(
                "invalid OIDC limits or algorithm allowlist",
            ));
        }
        validate_cache_and_origins(
            self.cache_ttl,
            self.refresh_cooldown,
            &self.approved_endpoint_origins,
            allow_http,
        )
    }
}

/// Federated Workload OIDC / Kubernetes ServiceAccount issuer configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadOidcConfig {
    pub name: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub allowed_algorithms: Vec<Algorithm>,
    pub jwks_uri_override: Option<String>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl: Duration,
    pub refresh_cooldown: Duration,
    pub enabled: bool,
}

impl WorkloadOidcConfig {
    /// Default asymmetric JWT signature algorithms accepted for workload OIDC tokens.
    pub fn default_algorithms() -> Vec<Algorithm> {
        vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA]
    }

    /// Build an enabled workload OIDC configuration with default RS256/ES256/EdDSA algorithms.
    pub fn new(name: impl Into<String>, issuer: impl Into<String>, audiences: Vec<String>) -> Self {
        Self {
            name: name.into(),
            issuer: issuer.into(),
            audiences,
            allowed_algorithms: Self::default_algorithms(),
            jwks_uri_override: None,
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
            enabled: true,
        }
    }

    /// Convert back to the canonical `contracts::ops::WorkloadOidcIssuerConfig` DTO.
    pub fn to_contract(&self) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            name: self.name.clone(),
            issuer_url: self.issuer.clone(),
            audiences: self.audiences.clone(),
            allowed_algorithms: self
                .allowed_algorithms
                .iter()
                .filter_map(|alg| algorithm_name(*alg).map(str::to_owned))
                .collect(),
            jwks_uri_override: self.jwks_uri_override.clone(),
            enabled: self.enabled,
        }
    }

    pub(crate) fn validate(&self, allow_http: bool) -> Result<()> {
        let trimmed_name = self.name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.len() > 64
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument("invalid workload OIDC issuer name"));
        }
        validate_issuer_url(&self.issuer, allow_http, "invalid workload OIDC issuer")?;
        if self.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (self.enabled && self.audiences.is_empty())
            || self.audiences.iter().any(|aud| {
                let trimmed = aud.trim();
                trimmed.is_empty()
                    || trimmed != aud
                    || aud.len() > 256
                    || aud.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences",
            ));
        }
        if self.allowed_algorithms.is_empty()
            || self.allowed_algorithms.len() > 6
            || self
                .allowed_algorithms
                .iter()
                .any(|alg| !is_supported_workload_algorithm(*alg))
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC allowed_algorithms",
            ));
        }
        if let Some(uri) = &self.jwks_uri_override {
            let parsed = url::Url::parse(uri)
                .map_err(|_| Error::InvalidArgument("invalid workload OIDC jwks_uri_override"))?;
            if uri.is_empty()
                || uri.len() > 2048
                || uri.chars().any(|c| c.is_whitespace() || c.is_control())
                || !crate::secure_url(&parsed, allow_http)
                || parsed.username() != ""
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC jwks_uri_override",
                ));
            }
        }
        validate_cache_and_origins(
            self.cache_ttl,
            self.refresh_cooldown,
            &self.approved_endpoint_origins,
            allow_http,
        )
    }

    pub(crate) fn validate_workload_list(configs: &[Self], allow_http: bool) -> Result<()> {
        if configs.len() > MAX_WORKLOAD_OIDC_ISSUERS {
            return Err(Error::InvalidArgument(
                "workload OIDC issuers exceed maximum count",
            ));
        }
        let mut seen_names = HashSet::with_capacity(configs.len());
        let mut seen_issuers = HashSet::with_capacity(configs.len());
        for config in configs {
            config.validate(allow_http)?;
            if !seen_names.insert(config.name.trim().to_lowercase()) {
                return Err(Error::InvalidArgument(
                    "duplicate workload OIDC issuer name",
                ));
            }
            if !seen_issuers.insert(config.issuer.trim().to_owned()) {
                return Err(Error::InvalidArgument("duplicate workload OIDC issuer URL"));
            }
        }
        Ok(())
    }
}

impl TryFrom<&WorkloadOidcIssuerConfig> for WorkloadOidcConfig {
    type Error = Error;

    fn try_from(value: &WorkloadOidcIssuerConfig) -> Result<Self> {
        let norm = value.normalized();
        let allowed_algorithms = if norm.allowed_algorithms.is_empty() {
            Self::default_algorithms()
        } else {
            let mut algs = Vec::with_capacity(norm.allowed_algorithms.len().min(6));
            for raw in &norm.allowed_algorithms {
                let alg = parse_workload_algorithm(raw)?;
                if !algs.contains(&alg) {
                    algs.push(alg);
                }
            }
            algs
        };
        Ok(Self {
            name: norm.name,
            issuer: norm.issuer_url,
            audiences: norm.audiences,
            allowed_algorithms,
            jwks_uri_override: norm.jwks_uri_override,
            approved_endpoint_origins: Vec::new(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(30),
            enabled: norm.enabled,
        })
    }
}

pub(crate) fn parse_oidc_algorithm(raw: &str) -> Result<Algorithm> {
    match raw {
        "RS256" => Ok(Algorithm::RS256),
        "ES256" => Ok(Algorithm::ES256),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => Err(Error::InvalidArgument("unsupported OIDC algorithm")),
    }
}

fn parse_workload_algorithm(raw: &str) -> Result<Algorithm> {
    match raw {
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => Err(Error::InvalidArgument(
            "unsupported workload OIDC algorithm",
        )),
    }
}

fn is_supported_workload_algorithm(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn algorithm_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::RS256 => Some("RS256"),
        Algorithm::RS384 => Some("RS384"),
        Algorithm::RS512 => Some("RS512"),
        Algorithm::ES256 => Some("ES256"),
        Algorithm::ES384 => Some("ES384"),
        Algorithm::EdDSA => Some("EdDSA"),
        _ => None,
    }
}

fn validate_issuer_url(raw: &str, allow_http: bool, label: &'static str) -> Result<()> {
    let parsed = url::Url::parse(raw).map_err(|_| Error::InvalidArgument(label))?;
    if raw.len() > 2048
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || !crate::secure_url(&parsed, allow_http)
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.username() != ""
        || parsed.password().is_some()
    {
        return Err(Error::InvalidArgument(label));
    }
    Ok(())
}

fn validate_cache_and_origins(
    cache_ttl: Duration,
    refresh_cooldown: Duration,
    approved_endpoint_origins: &[String],
    allow_http: bool,
) -> Result<()> {
    if approved_endpoint_origins.len() > 8
        || cache_ttl.is_zero()
        || cache_ttl > Duration::from_secs(3600)
        || refresh_cooldown.is_zero()
        || refresh_cooldown > cache_ttl
    {
        return Err(Error::InvalidArgument(
            "invalid OIDC limits or algorithm allowlist",
        ));
    }
    for origin in approved_endpoint_origins {
        let parsed = url::Url::parse(origin)
            .map_err(|_| Error::InvalidArgument("invalid OIDC endpoint origin"))?;
        if !crate::secure_url(&parsed, allow_http)
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.username() != ""
            || parsed.password().is_some()
        {
            return Err(Error::InvalidArgument("invalid approved OIDC origin"));
        }
    }
    Ok(())
}

pub(super) fn validate_endpoint_url(
    issuer: &str,
    approved_endpoint_origins: &[String],
    value: &str,
    allow_http: bool,
    allow_explicit_override: bool,
) -> Result<url::Url> {
    let url = url::Url::parse(value).map_err(|_| Error::Unauthorized)?;
    let issuer = url::Url::parse(issuer).map_err(|_| Error::Unauthorized)?;
    let origin = url.origin().ascii_serialization();
    if value.len() > 2048
        || !crate::secure_url(&url, allow_http)
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
        || (!allow_explicit_override
            && origin != issuer.origin().ascii_serialization()
            && !approved_endpoint_origins
                .iter()
                .any(|allowed| url::Url::parse(allowed).is_ok_and(|u| u.origin() == url.origin())))
    {
        return Err(Error::Unauthorized);
    }
    Ok(url)
}

pub(super) struct IssuerSpec<'a> {
    pub(super) issuer: &'a str,
    pub(super) approved_endpoint_origins: &'a [String],
    pub(super) jwks_uri_override: Option<&'a str>,
    pub(super) cache_ttl: Duration,
    pub(super) refresh_cooldown: Duration,
}

impl<'a> IssuerSpec<'a> {
    pub(super) fn from_oidc(config: &'a OidcConfig) -> Self {
        Self {
            issuer: &config.issuer,
            approved_endpoint_origins: &config.approved_endpoint_origins,
            jwks_uri_override: None,
            cache_ttl: config.cache_ttl,
            refresh_cooldown: config.refresh_cooldown,
        }
    }

    pub(super) fn from_workload(config: &'a WorkloadOidcConfig) -> Self {
        Self {
            issuer: &config.issuer,
            approved_endpoint_origins: &config.approved_endpoint_origins,
            jwks_uri_override: config.jwks_uri_override.as_deref(),
            cache_ttl: config.cache_ttl,
            refresh_cooldown: config.refresh_cooldown,
        }
    }

    pub(super) fn endpoint(
        &self,
        value: &str,
        allow_http: bool,
        allow_explicit_override: bool,
    ) -> Result<url::Url> {
        validate_endpoint_url(
            self.issuer,
            self.approved_endpoint_origins,
            value,
            allow_http,
            allow_explicit_override,
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum KeyKind {
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

impl KeyKind {
    fn supports(self, algorithm: Algorithm) -> bool {
        match self {
            Self::Rsa => matches!(
                algorithm,
                Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512
            ),
            Self::EcP256 => algorithm == Algorithm::ES256,
            Self::EcP384 => algorithm == Algorithm::ES384,
            Self::Ed25519 => algorithm == Algorithm::EdDSA,
        }
    }
}

#[derive(Clone)]
pub(crate) struct CachedKey {
    kid: String,
    kind: KeyKind,
    pinned_alg: Option<Algorithm>,
    key: DecodingKey,
}

impl CachedKey {
    pub(crate) fn new(
        kid: String,
        kind: KeyKind,
        pinned_alg: Option<Algorithm>,
        key: DecodingKey,
    ) -> Self {
        Self {
            kid,
            kind,
            pinned_alg,
            key,
        }
    }

    pub(crate) fn matches(&self, kid: &str, algorithm: Algorithm) -> bool {
        self.kid == kid
            && self.kind.supports(algorithm)
            && self.pinned_alg.is_none_or(|pinned| pinned == algorithm)
    }
}

#[derive(Clone)]
pub(super) struct IssuerKeys {
    pub(super) jwks_uri: String,
    pub(super) via_override: bool,
    pub(super) entries: Vec<CachedKey>,
    pub(super) expires: Instant,
    pub(super) last_refresh: Option<Instant>,
    pub(super) failed_at: Option<Instant>,
    pub(super) bytes: usize,
    pub(super) seq: u64,
}

impl IssuerKeys {
    pub(super) fn find(&self, kid: &str, algorithm: Algorithm) -> Option<DecodingKey> {
        self.entries
            .iter()
            .find(|k| k.matches(kid, algorithm))
            .map(|k| k.key.clone())
    }
}

pub(super) fn evict_oldest_if_full<V>(
    map: &mut BTreeMap<String, Arc<V>>,
    issuer: &str,
    now: Instant,
    expires: impl Fn(&V) -> Instant,
    seq: impl Fn(&V) -> u64,
) {
    if map.contains_key(issuer) || map.len() < MAX_CACHED_ISSUERS {
        return;
    }
    map.retain(|_, v| expires(v) > now);
    while map.len() >= MAX_CACHED_ISSUERS {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| seq(v))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
}

pub(super) fn jwks_source_matches(cached: &IssuerKeys, spec: &IssuerSpec<'_>) -> bool {
    match spec.jwks_uri_override {
        Some(override_uri) => cached.via_override && cached.jwks_uri == override_uri,
        None => !cached.via_override,
    }
}

pub(super) enum KeyLookup {
    Hit(DecodingKey),
    Fetch { epoch: u64 },
}

#[derive(Default)]
pub(super) struct KeyCache {
    issuers: ArcSwap<BTreeMap<String, Arc<IssuerKeys>>>,
    epoch: AtomicU64,
    write: StdMutex<u64>,
}

impl KeyCache {
    pub(super) fn clear(&self) {
        let _guard = self.write.lock_or_recover();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.issuers.store(Arc::new(BTreeMap::new()));
    }

    pub(super) fn get(
        &self,
        spec: &IssuerSpec<'_>,
        kid: &str,
        algorithm: Algorithm,
        now: Instant,
    ) -> Option<DecodingKey> {
        let issuers = self.issuers.load();
        let cached = issuers.get(spec.issuer)?;
        if jwks_source_matches(cached, spec) && cached.expires > now {
            cached.find(kid, algorithm)
        } else {
            None
        }
    }

    pub(super) fn check_under_refresh_lock(
        &self,
        spec: &IssuerSpec<'_>,
        kid: &str,
        algorithm: Algorithm,
        now: Instant,
    ) -> Result<KeyLookup> {
        let issuers = self.issuers.load();
        if let Some(cached) = issuers.get(spec.issuer)
            && jwks_source_matches(cached, spec)
        {
            if cached.expires > now
                && let Some(key) = cached.find(kid, algorithm)
            {
                return Ok(KeyLookup::Hit(key));
            }
            if cached.failed_at.is_some_and(|time| {
                time.elapsed() < spec.refresh_cooldown.min(Duration::from_secs(1))
            }) {
                return Err(Error::Backend(Box::new(std::io::Error::other(
                    "OIDC provider retry backoff",
                ))));
            }
            if cached
                .last_refresh
                .is_some_and(|time| time.elapsed() < spec.refresh_cooldown)
            {
                return Err(Error::Unauthorized);
            }
        }
        Ok(KeyLookup::Fetch {
            epoch: self.epoch.load(Ordering::Acquire),
        })
    }

    pub(super) fn insert_success(
        &self,
        expected_epoch: u64,
        issuer: &str,
        mut entry: IssuerKeys,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.issuers.load()).clone();
        evict_oldest_if_full(&mut map, issuer, now, |v| v.expires, |v| v.seq);
        *next_seq = next_seq.wrapping_add(1);
        entry.seq = *next_seq;
        map.insert(issuer.to_owned(), Arc::new(entry));
        self.issuers.store(Arc::new(map));
    }

    pub(super) fn record_failure(
        &self,
        expected_epoch: u64,
        spec: &IssuerSpec<'_>,
        is_upstream: bool,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.issuers.load()).clone();
        if let Some(existing) = map
            .get(spec.issuer)
            .filter(|c| jwks_source_matches(c, spec))
        {
            let mut updated = (**existing).clone();
            if is_upstream {
                updated.failed_at = Some(Instant::now());
            } else {
                updated.last_refresh = Some(now);
            }
            map.insert(spec.issuer.to_owned(), Arc::new(updated));
        } else {
            evict_oldest_if_full(&mut map, spec.issuer, now, |v| v.expires, |v| v.seq);
            *next_seq = next_seq.wrapping_add(1);
            map.insert(
                spec.issuer.to_owned(),
                Arc::new(IssuerKeys {
                    jwks_uri: spec.jwks_uri_override.unwrap_or_default().to_owned(),
                    via_override: spec.jwks_uri_override.is_some(),
                    entries: Vec::new(),
                    expires: now,
                    last_refresh: (!is_upstream).then_some(now),
                    failed_at: is_upstream.then_some(Instant::now()),
                    bytes: 0,
                    seq: *next_seq,
                }),
            );
        }
        self.issuers.store(Arc::new(map));
    }

    pub(super) fn stats(&self) -> (usize, usize) {
        let issuers = self.issuers.load();
        let keys = issuers.values().map(|k| k.entries.len()).sum();
        let bytes = issuers.values().map(|k| k.bytes).sum();
        (keys, bytes)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.issuers.load().len()
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, issuer: &str) -> bool {
        self.issuers.load().contains_key(issuer)
    }
}

pub(super) fn issuer_slot(issuer: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in issuer.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) % MAX_CACHED_ISSUERS
}

pub(crate) struct Client {
    http: reqwest::Client,
    discovery: DiscoveryCache,
    discovery_refresh: [Mutex<()>; MAX_CACHED_ISSUERS],
    keys: KeyCache,
    keys_refresh: [Mutex<()>; MAX_CACHED_ISSUERS],
}

impl Client {
    pub fn new() -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(2))
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(1)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| Error::Backend(Box::new(e)))?;
        Ok(Self {
            http,
            discovery: DiscoveryCache::default(),
            discovery_refresh: std::array::from_fn(|_| Mutex::new(())),
            keys: KeyCache::default(),
            keys_refresh: std::array::from_fn(|_| Mutex::new(())),
        })
    }

    pub(crate) async fn clear_caches(&self) {
        self.discovery.clear();
        self.keys.clear();
    }
}
