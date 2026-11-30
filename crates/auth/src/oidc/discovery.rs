use super::{Client, IssuerKeys, IssuerSpec, MAX_CACHED_ISSUERS, OidcConfig, issuer_slot, keys};
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result, RwLockExt};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Clone, Deserialize)]
pub(crate) struct Discovery {
    pub(crate) issuer: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    pub(crate) jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

#[derive(Clone)]
pub(crate) struct InteractiveDiscovery {
    #[allow(dead_code)]
    pub(crate) issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[allow(dead_code)]
    pub(crate) jwks_uri: String,
}

struct CachedDiscovery {
    value: Discovery,
    expires: Instant,
    seq: u64,
}

#[derive(Default)]
pub(super) struct DiscoveryCache {
    entries: BTreeMap<String, CachedDiscovery>,
    epoch: u64,
    next_seq: u64,
}

impl DiscoveryCache {
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn insert_bounded(&mut self, issuer: String, value: Discovery, expires: Instant, now: Instant) {
        if !self.entries.contains_key(&issuer) && self.entries.len() >= MAX_CACHED_ISSUERS {
            self.entries.retain(|_, v| v.expires > now);
            while self.entries.len() >= MAX_CACHED_ISSUERS {
                let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.seq)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            issuer,
            CachedDiscovery {
                value,
                expires,
                seq: self.next_seq,
            },
        );
    }
}

fn validate_discovery_pkce(doc: &Discovery, require_pkce: bool) -> Result<()> {
    if doc
        .code_challenge_methods_supported
        .as_ref()
        .is_some_and(|methods| {
            methods.len() > 16 || (require_pkce && !methods.iter().any(|method| method == "S256"))
        })
    {
        return Err(upstream("OIDC discovery identity/endpoints invalid"));
    }
    Ok(())
}

fn jwks_source_matches(cached: &IssuerKeys, spec: &IssuerSpec<'_>) -> bool {
    match spec.jwks_uri_override {
        Some(override_uri) => cached.via_override && cached.jwks_uri == override_uri,
        None => !cached.via_override,
    }
}

impl Client {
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
            doc.authorization_endpoint.as_deref(),
            doc.token_endpoint.as_deref(),
            Some(doc.jwks_uri.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            let ep_url = url::Url::parse(ep)
                .map_err(|_| "invalid endpoint URL in OIDC discovery".to_owned())?;
            if !crate::secure_url(&ep_url, allow_http) {
                return Err("OIDC discovery returned insecure endpoint URL".to_owned());
            }
        }
        Ok(doc)
    }

    pub(super) async fn fetch_discovery(
        &self,
        spec: &IssuerSpec<'_>,
        allow_http: bool,
        require_pkce: bool,
    ) -> Result<Discovery> {
        {
            let cache = self.discovery.read_or_recover();
            if let Some(cached) = cache.entries.get(spec.issuer)
                && cached.expires > Instant::now()
            {
                validate_discovery_pkce(&cached.value, require_pkce)?;
                return Ok(cached.value.clone());
            }
        }
        let _refresh = self.discovery_refresh[issuer_slot(spec.issuer)]
            .lock()
            .await;
        let now = Instant::now();
        let epoch = {
            let cache = self.discovery.read_or_recover();
            if let Some(cached) = cache.entries.get(spec.issuer)
                && cached.expires > now
            {
                validate_discovery_pkce(&cached.value, require_pkce)?;
                return Ok(cached.value.clone());
            }
            cache.epoch
        };
        let url = format!(
            "{}/.well-known/openid-configuration",
            spec.issuer.trim_end_matches('/')
        );
        spec.endpoint(&url, allow_http, false)?;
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
        if value.issuer != spec.issuer {
            return Err(upstream("OIDC discovery identity/endpoints invalid"));
        }
        validate_discovery_pkce(&value, require_pkce)?;
        for endpoint in [
            value.authorization_endpoint.as_deref(),
            value.token_endpoint.as_deref(),
            Some(value.jwks_uri.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            spec.endpoint(endpoint, allow_http, false)
                .map_err(|_| upstream("unapproved OIDC discovery endpoint"))?;
        }
        {
            let mut cache = self.discovery.write_or_recover();
            if cache.epoch == epoch {
                cache.insert_bounded(
                    spec.issuer.to_owned(),
                    value.clone(),
                    Instant::now() + spec.cache_ttl,
                    now,
                );
            }
        }
        Ok(value)
    }

    pub(crate) async fn metadata(
        &self,
        config: &OidcConfig,
        allow_http: bool,
    ) -> Result<InteractiveDiscovery> {
        let spec = IssuerSpec::from_oidc(config);
        let doc = self.fetch_discovery(&spec, allow_http, true).await?;
        let authorization_endpoint = doc
            .authorization_endpoint
            .filter(|ep| !ep.trim().is_empty())
            .ok_or_else(|| upstream("OIDC discovery missing authorization_endpoint"))?;
        let token_endpoint = doc
            .token_endpoint
            .filter(|ep| !ep.trim().is_empty())
            .ok_or_else(|| upstream("OIDC discovery missing token_endpoint"))?;
        Ok(InteractiveDiscovery {
            issuer: doc.issuer,
            authorization_endpoint,
            token_endpoint,
            jwks_uri: doc.jwks_uri,
        })
    }

    pub(super) async fn key(
        &self,
        spec: &IssuerSpec<'_>,
        cache_algorithms: &[Algorithm],
        allow_http: bool,
        kid: &str,
        algorithm: Algorithm,
    ) -> Result<DecodingKey> {
        {
            let cache = self.keys.read_or_recover();
            if let Some(cached) = cache.issuers.get(spec.issuer)
                && jwks_source_matches(cached, spec)
                && cached.expires > Instant::now()
                && let Some(key) = cached.find(kid, algorithm)
            {
                return Ok(key);
            }
        }
        let _refresh = self.keys_refresh[issuer_slot(spec.issuer)].lock().await;
        let now = Instant::now();
        let epoch = {
            let cache = self.keys.read_or_recover();
            if let Some(cached) = cache.issuers.get(spec.issuer)
                && jwks_source_matches(cached, spec)
            {
                if cached.expires > now
                    && let Some(key) = cached.find(kid, algorithm)
                {
                    return Ok(key);
                }
                if cached.failed_at.is_some_and(|time| {
                    time.elapsed() < spec.refresh_cooldown.min(Duration::from_secs(1))
                }) {
                    return Err(upstream("OIDC provider retry backoff"));
                }
                if cached
                    .last_refresh
                    .is_some_and(|time| time.elapsed() < spec.refresh_cooldown)
                {
                    return Err(Error::Unauthorized);
                }
            }
            cache.epoch
        };
        let fetched = async {
            let (jwks_url, via_override) = if let Some(override_uri) = spec.jwks_uri_override {
                let parsed = spec
                    .endpoint(override_uri, allow_http, true)
                    .map_err(|_| upstream("unapproved OIDC JWKS override URL"))?;
                (parsed, true)
            } else {
                let metadata = self.fetch_discovery(spec, allow_http, false).await?;
                let parsed = spec
                    .endpoint(&metadata.jwks_uri, allow_http, false)
                    .map_err(|_| upstream("unapproved OIDC discovery endpoint"))?;
                (parsed, false)
            };
            let jwks_uri_str = jwks_url.as_str().to_owned();
            let bytes = bounded_document(
                self.http
                    .get(jwks_url)
                    .send()
                    .await
                    .map_err(|_| upstream("OIDC JWKS transport unavailable"))?,
                64 * 1024,
            )
            .await?;
            let entries = keys::parse(&bytes, cache_algorithms)
                .map_err(|_| upstream("invalid OIDC JWKS document"))?;
            Ok::<_, Error>((entries, bytes.len(), jwks_uri_str, via_override))
        }
        .await;
        match fetched {
            Ok((entries, length, jwks_uri, via_override)) => {
                let result = entries
                    .iter()
                    .find(|key| key.matches(kid, algorithm))
                    .map(|k| k.key.clone())
                    .ok_or(Error::Unauthorized);
                let mut cache = self.keys.write_or_recover();
                if cache.epoch == epoch {
                    cache.evict_if_full(spec.issuer, now);
                    let seq = cache.next_sequence();
                    cache.issuers.insert(
                        spec.issuer.to_owned(),
                        IssuerKeys {
                            jwks_uri,
                            via_override,
                            entries,
                            expires: Instant::now() + spec.cache_ttl,
                            last_refresh: Some(now),
                            failed_at: None,
                            bytes: length,
                            seq,
                        },
                    );
                }
                result
            }
            Err(error) => {
                let mut cache = self.keys.write_or_recover();
                if cache.epoch == epoch {
                    let is_upstream = matches!(error, Error::Backend(_) | Error::Io(_));
                    let existing_matches = cache
                        .issuers
                        .get(spec.issuer)
                        .is_some_and(|c| jwks_source_matches(c, spec));
                    if existing_matches && let Some(entry) = cache.issuers.get_mut(spec.issuer) {
                        if is_upstream {
                            entry.failed_at = Some(Instant::now());
                        } else {
                            entry.last_refresh = Some(now);
                        }
                    } else {
                        cache.evict_if_full(spec.issuer, now);
                        let seq = cache.next_sequence();
                        cache.issuers.insert(
                            spec.issuer.to_owned(),
                            IssuerKeys {
                                jwks_uri: spec.jwks_uri_override.unwrap_or_default().to_owned(),
                                via_override: spec.jwks_uri_override.is_some(),
                                entries: Vec::new(),
                                expires: now,
                                last_refresh: (!is_upstream).then_some(now),
                                failed_at: is_upstream.then_some(Instant::now()),
                                bytes: 0,
                                seq,
                            },
                        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::KeyCache;

    #[test]
    fn discovery_and_key_caches_evict_oldest_beyond_17_issuers() {
        let now = Instant::now();
        let future = now + Duration::from_secs(300);

        let mut dcache = DiscoveryCache::default();
        for idx in 0..20 {
            let issuer = format!("https://issuer-{idx}.example.com");
            dcache.insert_bounded(
                issuer.clone(),
                Discovery {
                    issuer: issuer.clone(),
                    authorization_endpoint: None,
                    token_endpoint: None,
                    jwks_uri: format!("{issuer}/jwks"),
                    code_challenge_methods_supported: None,
                },
                future,
                now,
            );
        }
        assert_eq!(dcache.entries.len(), MAX_CACHED_ISSUERS);
        assert!(!dcache.entries.contains_key("https://issuer-0.example.com"));
        assert!(!dcache.entries.contains_key("https://issuer-1.example.com"));
        assert!(!dcache.entries.contains_key("https://issuer-2.example.com"));
        assert!(dcache.entries.contains_key("https://issuer-19.example.com"));

        let mut kcache = KeyCache::default();
        for idx in 0..20 {
            let issuer = format!("https://issuer-{idx}.example.com");
            kcache.evict_if_full(&issuer, now);
            let seq = kcache.next_sequence();
            kcache.issuers.insert(
                issuer.clone(),
                IssuerKeys {
                    jwks_uri: format!("{issuer}/jwks"),
                    via_override: false,
                    entries: Vec::new(),
                    expires: future,
                    last_refresh: Some(now),
                    failed_at: None,
                    bytes: 128,
                    seq,
                },
            );
        }
        assert_eq!(kcache.issuers.len(), MAX_CACHED_ISSUERS);
        assert!(!kcache.issuers.contains_key("https://issuer-0.example.com"));
        assert!(kcache.issuers.contains_key("https://issuer-19.example.com"));
    }
}
