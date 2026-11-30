//! OIDC code/PKCE flow and public-key JWT verification with bounded discovery/JWKS.

mod discovery;
mod keys;
mod verify;

use discovery::DiscoveryCache;
pub use jsonwebtoken::Algorithm as JwtAlgorithm;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result, RwLockExt};
use std::{
    sync::RwLock,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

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
        let issuer = url::Url::parse(&self.issuer)
            .map_err(|_| Error::InvalidArgument("invalid OIDC issuer"))?;
        if self.issuer.len() > 2048
            || !crate::secure_url(&issuer, allow_http)
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || issuer.username() != ""
            || issuer.password().is_some()
            || self.client_id.is_empty()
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
            || self.approved_endpoint_origins.len() > 8
            || self.cache_ttl.is_zero()
            || self.cache_ttl > Duration::from_secs(3600)
            || self.refresh_cooldown.is_zero()
            || self.refresh_cooldown > self.cache_ttl
        {
            return Err(Error::InvalidArgument(
                "invalid OIDC limits or algorithm allowlist",
            ));
        }
        for origin in &self.approved_endpoint_origins {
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

    pub(super) fn endpoint(&self, value: &str, allow_http: bool) -> Result<url::Url> {
        let url = url::Url::parse(value).map_err(|_| Error::Unauthorized)?;
        let issuer = url::Url::parse(&self.issuer).map_err(|_| Error::Unauthorized)?;
        let origin = url.origin().ascii_serialization();
        if value.len() > 2048
            || !crate::secure_url(&url, allow_http)
            || url.username() != ""
            || url.password().is_some()
            || url.fragment().is_some()
            || (origin != issuer.origin().ascii_serialization()
                && !self.approved_endpoint_origins.iter().any(|allowed| {
                    url::Url::parse(allowed).is_ok_and(|u| u.origin() == url.origin())
                }))
        {
            return Err(Error::Unauthorized);
        }
        Ok(url)
    }
}

pub(crate) struct CachedKey {
    kid: String,
    algorithm: Algorithm,
    key: DecodingKey,
}

pub(super) struct Keys {
    pub(super) entries: Vec<CachedKey>,
    pub(super) expires: Instant,
    pub(super) last_refresh: Option<Instant>,
    pub(super) failed_at: Option<Instant>,
    pub(super) bytes: usize,
    pub(super) epoch: u64,
}

pub(crate) struct Client {
    http: reqwest::Client,
    discovery: RwLock<DiscoveryCache>,
    discovery_refresh: Mutex<()>,
    keys: RwLock<Keys>,
    keys_refresh: Mutex<()>,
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
            discovery: RwLock::new(DiscoveryCache::default()),
            discovery_refresh: Mutex::new(()),
            keys: RwLock::new(Keys {
                entries: Vec::new(),
                expires: Instant::now(),
                last_refresh: None,
                failed_at: None,
                bytes: 0,
                epoch: 0,
            }),
            keys_refresh: Mutex::new(()),
        })
    }

    pub(crate) async fn clear_caches(&self) {
        {
            let mut discovery = self.discovery.write_or_recover();
            discovery.clear();
        }
        {
            let mut keys = self.keys.write_or_recover();
            keys.entries.clear();
            keys.expires = Instant::now();
            keys.last_refresh = None;
            keys.failed_at = None;
            keys.bytes = 0;
            keys.epoch = keys.epoch.wrapping_add(1);
        }
    }
}
