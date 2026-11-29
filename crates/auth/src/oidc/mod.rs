//! OIDC code/PKCE flow and public-key JWT verification with bounded discovery/JWKS.
mod keys;
use crate::{Authority, identity::Identity};
pub use jsonwebtoken::Algorithm as JwtAlgorithm;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use model::{Error, Result};
use serde::Deserialize;
use std::{
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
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
    fn endpoint(&self, value: &str, allow_http: bool) -> Result<url::Url> {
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

#[derive(Clone, Deserialize)]
pub(crate) struct Discovery {
    pub(crate) issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub(crate) jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}
struct CachedDiscovery {
    value: Discovery,
    expires: Instant,
}
#[derive(Default)]
struct DiscoveryCache {
    entry: Option<CachedDiscovery>,
    epoch: u64,
}
pub(crate) struct CachedKey {
    kid: String,
    algorithm: Algorithm,
    key: DecodingKey,
}
struct Keys {
    entries: Vec<CachedKey>,
    expires: Instant,
    last_refresh: Option<Instant>,
    failed_at: Option<Instant>,
    bytes: usize,
    epoch: u64,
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
            let mut discovery = write_unpoisoned(&self.discovery);
            discovery.entry = None;
            discovery.epoch = discovery.epoch.wrapping_add(1);
        }
        {
            let mut keys = write_unpoisoned(&self.keys);
            keys.entries.clear();
            keys.expires = Instant::now();
            keys.last_refresh = None;
            keys.failed_at = None;
            keys.bytes = 0;
            keys.epoch = keys.epoch.wrapping_add(1);
        }
    }

    pub(crate) async fn fetch_bounded_text(
        &self,
        raw_url: &str,
        allow_http: bool,
        max_bytes: usize,
    ) -> Result<String> {
        let parsed = url::Url::parse(raw_url.trim())
            .map_err(|_| Error::InvalidArgument("invalid metadata URL"))?;
        if raw_url.len() > 2048
            || !crate::secure_url(&parsed, allow_http)
            || parsed.username() != ""
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(Error::InvalidArgument("disallowed metadata URL"));
        }
        let bytes = bounded_document(
            self.http
                .get(parsed)
                .send()
                .await
                .map_err(|_| upstream("metadata transport unavailable"))?,
            max_bytes,
        )
        .await?;
        String::from_utf8(bytes).map_err(|_| Error::InvalidArgument("metadata must be UTF-8"))
    }

    pub(crate) async fn probe_discovery(
        &self,
        issuer_url: &str,
        allow_http: bool,
    ) -> std::result::Result<Discovery, String> {
        let trimmed = issuer_url.trim().trim_end_matches('/');
        let parsed = url::Url::parse(trimmed).map_err(|_| "invalid issuer URL".to_owned())?;
        if trimmed.len() > 2048
            || !crate::secure_url(&parsed, allow_http)
            || parsed.username() != ""
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("issuer URL must use https:// (or loopback http:// in dev)".to_owned());
        }
        let discovery_url = format!("{trimmed}/.well-known/openid-configuration");
        let resp = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| format!("OIDC discovery request failed: {e}"))?;
        let bytes = bounded_document(resp, 32 * 1024)
            .await
            .map_err(|e| format!("OIDC discovery fetch error: {e}"))?;
        let doc: Discovery = serde_json::from_slice(&bytes)
            .map_err(|_| "invalid OIDC discovery JSON document".to_owned())?;
        if doc.issuer.trim_end_matches('/') != trimmed {
            return Err(format!(
                "discovery issuer '{}' does not match '{}'",
                doc.issuer, trimmed
            ));
        }
        for ep in [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ] {
            let ep_url = url::Url::parse(ep)
                .map_err(|_| "invalid endpoint URL in OIDC discovery".to_owned())?;
            if !crate::secure_url(&ep_url, allow_http) {
                return Err("OIDC discovery returned insecure endpoint URL".to_owned());
            }
        }
        Ok(doc)
    }

    pub(crate) async fn metadata(
        &self,
        config: &OidcConfig,
        allow_http: bool,
    ) -> Result<Discovery> {
        {
            let cache = read_unpoisoned(&self.discovery);
            if let Some(cached) = cache.entry.as_ref()
                && cached.expires > Instant::now()
            {
                return Ok(cached.value.clone());
            }
        }
        let _refresh = self.discovery_refresh.lock().await;
        let epoch = {
            let cache = read_unpoisoned(&self.discovery);
            if let Some(cached) = cache.entry.as_ref()
                && cached.expires > Instant::now()
            {
                return Ok(cached.value.clone());
            }
            cache.epoch
        };
        let url = format!(
            "{}/.well-known/openid-configuration",
            config.issuer.trim_end_matches('/')
        );
        config.endpoint(&url, allow_http)?;
        let bytes = bounded_document(
            self.http
                .get(url)
                .send()
                .await
                .map_err(|_| upstream("OIDC discovery transport unavailable"))?,
            32 * 1024,
        )
        .await?;
        let value: Discovery = serde_json::from_slice(&bytes)
            .map_err(|_| upstream("invalid OIDC discovery document"))?;
        if value.issuer != config.issuer
            || value
                .code_challenge_methods_supported
                .as_ref()
                .is_some_and(|methods| {
                    methods.len() > 16 || !methods.iter().any(|method| method == "S256")
                })
        {
            return Err(upstream("OIDC discovery identity/endpoints invalid"));
        }
        for endpoint in [
            &value.authorization_endpoint,
            &value.token_endpoint,
            &value.jwks_uri,
        ] {
            config
                .endpoint(endpoint, allow_http)
                .map_err(|_| upstream("unapproved OIDC discovery endpoint"))?;
        }
        {
            let mut cache = write_unpoisoned(&self.discovery);
            if cache.epoch == epoch {
                cache.entry = Some(CachedDiscovery {
                    value: value.clone(),
                    expires: Instant::now() + config.cache_ttl,
                });
            }
        }
        Ok(value)
    }
    async fn key(
        &self,
        config: &OidcConfig,
        allow_http: bool,
        kid: &str,
        algorithm: Algorithm,
    ) -> Result<DecodingKey> {
        {
            let cache = read_unpoisoned(&self.keys);
            if cache.expires > Instant::now()
                && let Some(key) = cache
                    .entries
                    .iter()
                    .find(|k| k.kid == kid && k.algorithm == algorithm)
            {
                return Ok(key.key.clone());
            }
        }
        let _refresh = self.keys_refresh.lock().await;
        let now = Instant::now();
        let epoch = {
            let cache = read_unpoisoned(&self.keys);
            if cache.expires > now
                && let Some(key) = cache
                    .entries
                    .iter()
                    .find(|k| k.kid == kid && k.algorithm == algorithm)
            {
                return Ok(key.key.clone());
            }
            if cache.failed_at.is_some_and(|time| {
                time.elapsed() < config.refresh_cooldown.min(Duration::from_secs(1))
            }) {
                return Err(upstream("OIDC provider retry backoff"));
            }
            if cache
                .last_refresh
                .is_some_and(|time| time.elapsed() < config.refresh_cooldown)
            {
                return Err(Error::Unauthorized);
            }
            cache.epoch
        };
        let fetched = async {
            let metadata = self.metadata(config, allow_http).await?;
            let bytes = bounded_document(
                self.http
                    .get(metadata.jwks_uri)
                    .send()
                    .await
                    .map_err(|_| upstream("OIDC JWKS transport unavailable"))?,
                64 * 1024,
            )
            .await?;
            let entries =
                keys::parse(&bytes, config).map_err(|_| upstream("invalid OIDC JWKS document"))?;
            Ok::<_, Error>((entries, bytes.len()))
        }
        .await;
        match fetched {
            Ok((entries, length)) => {
                let result = entries
                    .iter()
                    .find(|key| key.kid == kid && key.algorithm == algorithm)
                    .map(|k| k.key.clone())
                    .ok_or(Error::Unauthorized);
                let mut cache = write_unpoisoned(&self.keys);
                if cache.epoch == epoch {
                    cache.last_refresh = Some(now);
                    cache.failed_at = None;
                    cache.entries = entries;
                    cache.bytes = length;
                    cache.expires = Instant::now() + config.cache_ttl;
                }
                result
            }
            Err(error) => {
                let mut cache = write_unpoisoned(&self.keys);
                if cache.epoch == epoch {
                    if matches!(error, Error::Backend(_) | Error::Io(_)) {
                        cache.failed_at = Some(Instant::now());
                    } else {
                        cache.last_refresh = Some(now);
                    }
                }
                Err(error)
            }
        }
    }
    pub(crate) async fn exchange(
        &self,
        config: &OidcConfig,
        allow_http: bool,
        redirect: &str,
        code: &str,
        verifier: &str,
    ) -> Result<String> {
        let metadata = self.metadata(config, allow_http).await?;
        let form_body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("client_id", &config.client_id)
                .append_pair("redirect_uri", redirect)
                .append_pair("code", code)
                .append_pair("code_verifier", verifier);
            if config.client_secret_post
                && let Some(secret) = &config.client_secret
            {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };
        let mut request = self
            .http
            .post(metadata.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body);
        if !config.client_secret_post
            && let Some(secret) = &config.client_secret
        {
            request = request.basic_auth(component(&config.client_id), Some(component(secret)));
        }
        let bytes = bounded(
            request.send().await.map_err(|_| Error::Unauthorized)?,
            64 * 1024,
        )
        .await?;
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let tokens: Tokens = serde_json::from_slice(&bytes).map_err(|_| Error::Unauthorized)?;
        if tokens.id_token.len() > 16 * 1024 {
            return Err(Error::Unauthorized);
        }
        Ok(tokens.id_token)
    }
}
fn read_unpoisoned<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}
fn write_unpoisoned<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}
fn component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
fn upstream(message: &'static str) -> Error {
    Error::Backend(Box::new(std::io::Error::other(message)))
}
async fn bounded_document(response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    bounded(response, max).await.map_err(|error| {
        if matches!(error, Error::Unauthorized) {
            upstream("OIDC provider document unavailable or oversized")
        } else {
            error
        }
    })
}
async fn bounded(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if response.status().is_server_error()
        || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
    {
        return Err(upstream("OIDC provider unavailable"));
    }
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|len| len > max as u64)
    {
        return Err(Error::Unauthorized);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| upstream("OIDC response interrupted"))?
    {
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|len| len > max)
        {
            return Err(Error::Unauthorized);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[derive(Deserialize)]
struct Claims {
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, serde_json::Value>,
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
impl Audience {
    fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

impl Authority {
    pub(crate) async fn verify_external(
        &self,
        token: &str,
        nonce: Option<&str>,
    ) -> Result<(Identity, u64)> {
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        if token.is_empty() || token.len() > 16 * 1024 {
            return Err(Error::Unauthorized);
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::Unauthorized)?;
        if !config.allowed_algorithms.contains(&header.alg)
            || header.crit.is_some()
            || header
                .typ
                .as_deref()
                .is_some_and(|typ| !matches!(typ, "JWT" | "application/jwt"))
        {
            return Err(Error::Unauthorized);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or(Error::Unauthorized)?;
        let key = self
            .oidc_client
            .key(config, self.config.allow_insecure_loopback, kid, header.alg)
            .await?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = config.allowed_algorithms.clone();
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&[&config.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let token = token.to_owned();
        let permit = self
            .jwt_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("JWT workers busy".into()))?;
        let claims = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            jsonwebtoken::decode::<Claims>(&token, &key, &validation)
                .map(|data| data.claims)
                .map_err(|_| Error::Unauthorized)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("JWT worker failed".into()))??;
        let now = crate::now()?;
        let audiences = claims.aud.values();
        if claims.exp <= now
            || claims.iat > now
            || claims.exp <= claims.iat
            || claims.exp - claims.iat > 86400
            || claims.nbf.is_some_and(|nbf| nbf > now)
            || audiences.is_empty()
            || audiences.len() > 8
            || audiences.iter().any(|aud| aud.len() > 256)
            || !audiences.contains(&config.client_id)
            || claims
                .azp
                .as_deref()
                .is_some_and(|azp| azp != config.client_id)
            || (audiences.len() > 1 && claims.azp.as_deref() != Some(&config.client_id))
            || nonce.is_some_and(|expected| claims.nonce.as_deref() != Some(expected))
        {
            return Err(Error::Unauthorized);
        }
        let mut captured = self
            .active_rbac()
            .as_ref()
            .map(|p| p.capture(&claims.extra))
            .transpose()?
            .unwrap_or_default();
        if let Some((claim, _)) = &ext.admin_claim
            && !matches!(claim.as_str(), "groups" | "roles" | "sub" | "email")
            && !captured.contains_key(claim)
            && let Some(val) = claims.extra.get(claim)
        {
            let vals = match val {
                serde_json::Value::String(s) => vec![s.clone()],
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .take(64)
                    .collect(),
                _ => Vec::new(),
            };
            if !vals.is_empty() {
                captured.insert(claim.clone(), vals);
            }
        }
        let email = (claims.extra.get("email_verified") == Some(&serde_json::Value::Bool(true)))
            .then(|| {
                claims
                    .extra
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .flatten();
        let display_name = claims
            .extra
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let identity = Identity {
            provider: crate::identity::IdentityProvider::Oidc,
            claims: captured,
            issuer: claims.iss,
            subject: claims.sub,
            email,
            display_name,
            groups: claims.groups,
            roles: claims.roles,
        };
        identity.validate()?;
        Ok((identity, claims.exp))
    }
    pub async fn verify_identity(&self, token: &str) -> Result<Identity> {
        let _permit = self.enter()?;
        Ok(self.verify_external(token, None).await?.0)
    }
    pub async fn jwks_cache_stats(&self) -> (usize, usize) {
        let cache = read_unpoisoned(&self.oidc_client.keys);
        (cache.entries.len(), cache.bytes)
    }
}
