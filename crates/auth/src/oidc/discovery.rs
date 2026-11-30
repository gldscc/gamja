use super::{Client, OidcConfig, keys};
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result, RwLockExt};
use serde::Deserialize;
use std::time::{Duration, Instant};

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
pub(super) struct DiscoveryCache {
    entry: Option<CachedDiscovery>,
    epoch: u64,
}

impl DiscoveryCache {
    pub(super) fn clear(&mut self) {
        self.entry = None;
        self.epoch = self.epoch.wrapping_add(1);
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
            let cache = self.discovery.read_or_recover();
            if let Some(cached) = cache.entry.as_ref()
                && cached.expires > Instant::now()
            {
                return Ok(cached.value.clone());
            }
        }
        let _refresh = self.discovery_refresh.lock().await;
        let epoch = {
            let cache = self.discovery.read_or_recover();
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
            let mut cache = self.discovery.write_or_recover();
            if cache.epoch == epoch {
                cache.entry = Some(CachedDiscovery {
                    value: value.clone(),
                    expires: Instant::now() + config.cache_ttl,
                });
            }
        }
        Ok(value)
    }

    pub(super) async fn key(
        &self,
        config: &OidcConfig,
        allow_http: bool,
        kid: &str,
        algorithm: Algorithm,
    ) -> Result<DecodingKey> {
        {
            let cache = self.keys.read_or_recover();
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
            let cache = self.keys.read_or_recover();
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
                let mut cache = self.keys.write_or_recover();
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
                let mut cache = self.keys.write_or_recover();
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
