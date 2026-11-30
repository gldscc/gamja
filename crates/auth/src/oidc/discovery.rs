use super::{
    Client, IssuerKeys, IssuerSpec, KeyLookup, OidcConfig, evict_oldest_if_full, issuer_slot, keys,
};
use arc_swap::ArcSwap;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, MutexExt, Result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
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

#[derive(Clone)]
struct CachedDiscovery {
    value: Discovery,
    expires: Instant,
    seq: u64,
}

#[derive(Default)]
pub(super) struct DiscoveryCache {
    entries: ArcSwap<BTreeMap<String, Arc<CachedDiscovery>>>,
    epoch: AtomicU64,
    write: StdMutex<u64>,
}

impl DiscoveryCache {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn clear(&self) {
        let _guard = self.write.lock_or_recover();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.entries.store(Arc::new(BTreeMap::new()));
    }

    pub(super) fn get(
        &self,
        issuer: &str,
        now: Instant,
        require_pkce: bool,
    ) -> Result<Option<Discovery>> {
        let entries = self.entries.load();
        if let Some(cached) = entries.get(issuer)
            && cached.expires > now
        {
            validate_discovery_pkce(&cached.value, require_pkce)?;
            return Ok(Some(cached.value.clone()));
        }
        Ok(None)
    }

    pub(super) fn insert_if_epoch(
        &self,
        expected_epoch: u64,
        issuer: String,
        value: Discovery,
        expires: Instant,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.entries.load()).clone();
        evict_oldest_if_full(&mut map, &issuer, now, |v| v.expires, |v| v.seq);
        *next_seq = next_seq.wrapping_add(1);
        map.insert(
            issuer,
            Arc::new(CachedDiscovery {
                value,
                expires,
                seq: *next_seq,
            }),
        );
        self.entries.store(Arc::new(map));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.load().len()
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, issuer: &str) -> bool {
        self.entries.load().contains_key(issuer)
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
        if let Some(cached) = self
            .discovery
            .get(spec.issuer, Instant::now(), require_pkce)?
        {
            return Ok(cached);
        }
        let _refresh = self.discovery_refresh[issuer_slot(spec.issuer)]
            .lock()
            .await;
        let now = Instant::now();
        if let Some(cached) = self.discovery.get(spec.issuer, now, require_pkce)? {
            return Ok(cached);
        }
        let epoch = self.discovery.epoch();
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
        self.discovery.insert_if_epoch(
            epoch,
            spec.issuer.to_owned(),
            value.clone(),
            Instant::now() + spec.cache_ttl,
            now,
        );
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
        if let Some(key) = self.keys.get(spec, kid, algorithm, Instant::now()) {
            return Ok(key);
        }
        let _refresh = self.keys_refresh[issuer_slot(spec.issuer)].lock().await;
        let now = Instant::now();
        let epoch = match self
            .keys
            .check_under_refresh_lock(spec, kid, algorithm, now)?
        {
            KeyLookup::Hit(key) => return Ok(key),
            KeyLookup::Fetch { epoch } => epoch,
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
                self.keys.insert_success(
                    epoch,
                    spec.issuer,
                    IssuerKeys {
                        jwks_uri,
                        via_override,
                        entries,
                        expires: Instant::now() + spec.cache_ttl,
                        last_refresh: Some(now),
                        failed_at: None,
                        bytes: length,
                        seq: 0,
                    },
                    now,
                );
                result
            }
            Err(error) => {
                let is_upstream = matches!(error, Error::Backend(_) | Error::Io(_));
                self.keys.record_failure(epoch, spec, is_upstream, now);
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
    use crate::oidc::{KeyCache, MAX_CACHED_ISSUERS};
    use std::time::Duration;

    #[test]
    fn discovery_and_key_caches_evict_oldest_beyond_17_issuers() {
        let now = Instant::now();
        let future = now + Duration::from_secs(300);

        let dcache = DiscoveryCache::default();
        let epoch = dcache.epoch();
        for idx in 0..20 {
            let issuer = format!("https://issuer-{idx}.example.com");
            dcache.insert_if_epoch(
                epoch,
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
        assert_eq!(dcache.len(), MAX_CACHED_ISSUERS);
        assert!(!dcache.contains_key("https://issuer-0.example.com"));
        assert!(!dcache.contains_key("https://issuer-1.example.com"));
        assert!(!dcache.contains_key("https://issuer-2.example.com"));
        assert!(dcache.contains_key("https://issuer-19.example.com"));
        dcache.clear();
        assert_eq!(dcache.len(), 0);
        assert_ne!(dcache.epoch(), epoch);

        let kcache = KeyCache::default();
        for idx in 0..20 {
            let issuer = format!("https://issuer-{idx}.example.com");
            kcache.insert_success(
                0,
                &issuer,
                IssuerKeys {
                    jwks_uri: format!("{issuer}/jwks"),
                    via_override: false,
                    entries: Vec::new(),
                    expires: future,
                    last_refresh: Some(now),
                    failed_at: None,
                    bytes: 128,
                    seq: 0,
                },
                now,
            );
        }
        assert_eq!(kcache.len(), MAX_CACHED_ISSUERS);
        assert!(!kcache.contains_key("https://issuer-0.example.com"));
        assert!(kcache.contains_key("https://issuer-19.example.com"));
        kcache.clear();
        assert_eq!(kcache.len(), 0);
    }

    #[test]
    fn oidc_arcswap_caches_waitfree_concurrent_reads_clear_and_epoch_guard() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dcache = Arc::new(DiscoveryCache::default());
        let kcache = Arc::new(KeyCache::default());
        let now = Instant::now();
        let future = now + Duration::from_secs(300);
        let test_key = DecodingKey::from_secret(b"not-used-as-rsa-only-for-cache-slot").unwrap();

        // Epoch rollback prevention across clear().
        let stale_d_epoch = dcache.epoch();
        let stale_k_epoch = match kcache
            .check_under_refresh_lock(
                &IssuerSpec {
                    issuer: "https://stale.example.com",
                    approved_endpoint_origins: &[],
                    jwks_uri_override: None,
                    cache_ttl: Duration::from_secs(60),
                    refresh_cooldown: Duration::from_secs(30),
                },
                "kid-1",
                Algorithm::RS256,
                now,
            )
            .unwrap()
        {
            KeyLookup::Fetch { epoch } => epoch,
            KeyLookup::Hit(_) => panic!("expected cache miss"),
        };

        dcache.clear();
        kcache.clear();

        dcache.insert_if_epoch(
            stale_d_epoch,
            "https://stale.example.com".to_owned(),
            Discovery {
                issuer: "https://stale.example.com".to_owned(),
                authorization_endpoint: None,
                token_endpoint: None,
                jwks_uri: "https://stale.example.com/jwks".to_owned(),
                code_challenge_methods_supported: None,
            },
            future,
            now,
        );
        kcache.insert_success(
            stale_k_epoch,
            "https://stale.example.com",
            IssuerKeys {
                jwks_uri: "https://stale.example.com/jwks".to_owned(),
                via_override: false,
                entries: vec![crate::oidc::CachedKey::new(
                    "kid-1".to_owned(),
                    crate::oidc::KeyKind::Rsa,
                    Some(Algorithm::RS256),
                    test_key.clone(),
                )],
                expires: future,
                last_refresh: Some(now),
                failed_at: None,
                bytes: 64,
                seq: 0,
            },
            now,
        );
        assert_eq!(dcache.len(), 0);
        assert_eq!(kcache.len(), 0);

        // Concurrent wait-free reads across all 17 issuer slots while updates occur.
        let stop = Arc::new(AtomicBool::new(false));
        let readers_started = Arc::new(AtomicUsize::new(0));
        let issuers: Vec<String> = (0..MAX_CACHED_ISSUERS)
            .map(|i| format!("https://workload-{i}.example.com"))
            .collect();
        let d_epoch = dcache.epoch();
        for issuer in &issuers {
            dcache.insert_if_epoch(
                d_epoch,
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
            let k_epoch = match kcache
                .check_under_refresh_lock(
                    &IssuerSpec {
                        issuer,
                        approved_endpoint_origins: &[],
                        jwks_uri_override: None,
                        cache_ttl: Duration::from_secs(60),
                        refresh_cooldown: Duration::from_secs(30),
                    },
                    "kid-1",
                    Algorithm::RS256,
                    now,
                )
                .unwrap()
            {
                KeyLookup::Fetch { epoch } => epoch,
                KeyLookup::Hit(_) => panic!("unexpected hit"),
            };
            kcache.insert_success(
                k_epoch,
                issuer,
                IssuerKeys {
                    jwks_uri: format!("{issuer}/jwks"),
                    via_override: false,
                    entries: vec![crate::oidc::CachedKey::new(
                        "kid-1".to_owned(),
                        crate::oidc::KeyKind::Rsa,
                        Some(Algorithm::RS256),
                        test_key.clone(),
                    )],
                    expires: future,
                    last_refresh: Some(now),
                    failed_at: None,
                    bytes: 128,
                    seq: 0,
                },
                now,
            );
        }

        std::thread::scope(|scope| {
            for _ in 0..4 {
                let d_ref = &dcache;
                let k_ref = &kcache;
                let issuers_ref = &issuers;
                let stop_ref = &stop;
                let started_ref = &readers_started;
                scope.spawn(move || {
                    started_ref.fetch_add(1, Ordering::AcqRel);
                    let mut reads = 0usize;
                    while reads < 32 || !stop_ref.load(Ordering::Acquire) {
                        let issuer = &issuers_ref[reads % issuers_ref.len()];
                        let doc = d_ref
                            .get(issuer, Instant::now(), false)
                            .unwrap()
                            .expect("cached discovery");
                        assert_eq!(doc.issuer, *issuer);
                        let hit = k_ref.get(
                            &IssuerSpec {
                                issuer,
                                approved_endpoint_origins: &[],
                                jwks_uri_override: None,
                                cache_ttl: Duration::from_secs(60),
                                refresh_cooldown: Duration::from_secs(30),
                            },
                            "kid-1",
                            Algorithm::RS256,
                            Instant::now(),
                        );
                        assert!(hit.is_some());
                        assert_eq!(k_ref.stats().0, MAX_CACHED_ISSUERS);
                        reads += 1;
                    }
                });
            }
            while readers_started.load(Ordering::Acquire) < 4 {
                std::thread::yield_now();
            }
            for round in 0..8 {
                let issuer = &issuers[round % issuers.len()];
                let e = dcache.epoch();
                dcache.insert_if_epoch(
                    e,
                    issuer.clone(),
                    Discovery {
                        issuer: issuer.clone(),
                        authorization_endpoint: None,
                        token_endpoint: None,
                        jwks_uri: format!("{issuer}/jwks?v={round}"),
                        code_challenge_methods_supported: None,
                    },
                    Instant::now() + Duration::from_secs(300),
                    Instant::now(),
                );
                assert!(dcache.len() <= MAX_CACHED_ISSUERS);
                assert!(kcache.len() <= MAX_CACHED_ISSUERS);
            }
            stop.store(true, Ordering::Release);
        });

        dcache.clear();
        kcache.clear();
        assert_eq!(dcache.len(), 0);
        assert_eq!(kcache.len(), 0);
        assert_eq!(kcache.stats(), (0, 0));
    }
}
