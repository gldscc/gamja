use super::{
    Client, IssuerKeys, IssuerSpec, KeyLookup, OidcConfig, evict_oldest_if_full, issuer_slot, keys,
};
use arc_swap::ArcSwap;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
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
    pub authorization_endpoint: String,
    pub token_endpoint: String,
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
    write: SyncMutex<u64>,
}

impl DiscoveryCache {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn clear(&self) {
        let _guard = self.write.lock();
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
        let mut next_seq = self.write.lock();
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
        let trimmed = raw_url.trim();
        contracts::ssrf::validate_external_url(trimmed, allow_http)
            .map_err(|_| Error::InvalidArgument("disallowed metadata URL".into()))?;
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid metadata URL".into()))?;
        if parsed.fragment().is_some() {
            return Err(Error::InvalidArgument("disallowed metadata URL".into()));
        }
        let req =
            transport::http_client::HttpRequest::get(parsed.as_str()).max_response_bytes(max_bytes);
        let bytes =
            fetch_bounded_document(&self.http, req, "metadata transport unavailable").await?;
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidArgument("metadata must be UTF-8".into()))
    }

    pub(crate) async fn probe_discovery(
        &self,
        issuer_url: &str,
        allow_http: bool,
    ) -> std::result::Result<Discovery, String> {
        let trimmed = issuer_url.trim().trim_end_matches('/');
        contracts::ssrf::validate_external_url(trimmed, allow_http)
            .map_err(|e| format!("issuer URL rejected: {e}"))?;
        let parsed = url::Url::parse(trimmed).map_err(|_| "invalid issuer URL".to_owned())?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("issuer URL must not contain query or fragment".to_owned());
        }
        let discovery_url = format!("{trimmed}/.well-known/openid-configuration");
        let req =
            transport::http_client::HttpRequest::get(&discovery_url).max_response_bytes(32 * 1024);
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| format!("OIDC discovery request failed: {e}"))?;
        let bytes =
            bounded_document(resp).map_err(|e| format!("OIDC discovery fetch error: {e}"))?;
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
            if contracts::ssrf::validate_external_url(ep, allow_http).is_err() {
                return Err("OIDC discovery returned insecure or SSRF endpoint URL".to_owned());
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
        let bytes = fetch_bounded_document(
            &self.http,
            transport::http_client::HttpRequest::get(url).max_response_bytes(32 * 1024),
            "OIDC discovery transport unavailable",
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
            authorization_endpoint,
            token_endpoint,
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
            let bytes = fetch_bounded_document(
                &self.http,
                transport::http_client::HttpRequest::get(&jwks_uri_str)
                    .max_response_bytes(64 * 1024),
                "OIDC JWKS transport unavailable",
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
        let mut request = transport::http_client::HttpRequest::post(metadata.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .map_err(|_| Error::Unauthorized)?
            .body(transport::http_client::Bytes::from(form_body))
            .max_response_bytes(64 * 1024);
        if !config.client_secret_post
            && let Some(secret) = &config.client_secret
        {
            request = request
                .basic_auth(&component(&config.client_id), Some(&component(secret)))
                .map_err(|_| Error::Unauthorized)?;
        }
        let resp = self
            .http
            .send(request)
            .await
            .map_err(|err| idp_transport_error(&err, "OIDC token endpoint unavailable"))?;
        let bytes = bounded(resp)?;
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
    Error::backend_message(message)
}

async fn fetch_bounded_document(
    http: &transport::http_client::HttpClient,
    req: transport::http_client::HttpRequest,
    transport_err: &'static str,
) -> Result<Vec<u8>> {
    match http.send(req).await {
        Ok(resp) => bounded_document(resp),
        Err(err) => Err(idp_transport_error(&err, transport_err)),
    }
}

/// Single mapping of an identity-provider transport failure.
///
/// Every `HttpClientError` while talking to the IdP is an upstream
/// availability failure (`Backend`, counted by the key cache as upstream),
/// never a caller authentication failure: an outage must not surface as
/// `401`. The text is static so IdP addresses and TLS details never reach
/// the caller; every IdP request is retried by the caller from scratch, so
/// the delivery ambiguity of the failure does not change the decision.
fn idp_transport_error(
    err: &transport::http_client::HttpClientError,
    context: &'static str,
) -> Error {
    match err {
        transport::http_client::HttpClientError::BodyTooLarge(_) => {
            upstream("OIDC provider document unavailable or oversized")
        }
        _ => upstream(context),
    }
}

fn bounded_document(response: transport::http_client::HttpResponse) -> Result<Vec<u8>> {
    bounded(response).map_err(|error| {
        if matches!(error, Error::Unauthorized) {
            upstream("OIDC provider document unavailable or oversized")
        } else {
            error
        }
    })
}

fn bounded(response: transport::http_client::HttpResponse) -> Result<Vec<u8>> {
    if response.status.is_server_error()
        || response.status == transport::http_client::StatusCode::TOO_MANY_REQUESTS
    {
        return Err(upstream("OIDC provider unavailable"));
    }
    if !response.status.is_success() {
        return Err(Error::Unauthorized);
    }
    Ok(response.body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::{KeyCache, MAX_CACHED_ISSUERS};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    fn disc(issuer: &str, suffix: &str) -> Discovery {
        Discovery {
            issuer: issuer.into(),
            authorization_endpoint: None,
            token_endpoint: None,
            jwks_uri: format!("{issuer}/jwks{suffix}"),
            code_challenge_methods_supported: None,
        }
    }
    fn spec(issuer: &str) -> IssuerSpec<'_> {
        IssuerSpec {
            issuer,
            approved_endpoint_origins: &[],
            jwks_uri_override: None,
            cache_ttl: Duration::from_secs(60),
            refresh_cooldown: Duration::from_secs(30),
        }
    }
    fn ikeys(issuer: &str, key: Option<DecodingKey>, future: Instant, now: Instant) -> IssuerKeys {
        IssuerKeys {
            jwks_uri: format!("{issuer}/jwks"),
            via_override: false,
            entries: key
                .map(|k| {
                    crate::oidc::CachedKey::new(
                        "kid-1".into(),
                        crate::oidc::KeyKind::Rsa,
                        Some(Algorithm::RS256),
                        k,
                    )
                })
                .into_iter()
                .collect(),
            expires: future,
            last_refresh: Some(now),
            failed_at: None,
            bytes: 128,
            seq: 0,
        }
    }

    #[test]
    fn oidc_caches_eviction_epoch_guard_and_waitfree_concurrent_reads() {
        let now = Instant::now();
        let future = now + Duration::from_secs(300);
        let dcache = Arc::new(DiscoveryCache::default());
        let kcache = Arc::new(KeyCache::default());
        let key = DecodingKey::from_secret(b"not-used-as-rsa-only-for-cache-slot").unwrap();

        // Eviction beyond MAX_CACHED_ISSUERS (17) + clear epoch bump.
        let epoch = dcache.epoch();
        for i in 0..20 {
            let iss = format!("https://issuer-{i}.example.com");
            dcache.insert_if_epoch(epoch, iss.clone(), disc(&iss, ""), future, now);
            kcache.insert_success(0, &iss, ikeys(&iss, None, future, now), now);
        }
        assert_eq!(
            (dcache.len(), kcache.len()),
            (MAX_CACHED_ISSUERS, MAX_CACHED_ISSUERS)
        );
        assert!(
            !dcache.contains_key("https://issuer-0.example.com")
                && dcache.contains_key("https://issuer-19.example.com")
        );
        assert!(
            !kcache.contains_key("https://issuer-0.example.com")
                && kcache.contains_key("https://issuer-19.example.com")
        );
        dcache.clear();
        kcache.clear();
        assert!(dcache.len() == 0 && kcache.len() == 0 && dcache.epoch() != epoch);

        // Stale epoch inserts after clear() are dropped.
        let stale_d = dcache.epoch();
        let KeyLookup::Fetch { epoch: stale_k } = kcache
            .check_under_refresh_lock(
                &spec("https://stale.example.com"),
                "kid-1",
                Algorithm::RS256,
                now,
            )
            .unwrap()
        else {
            panic!("expected miss");
        };
        dcache.clear();
        kcache.clear();
        dcache.insert_if_epoch(
            stale_d,
            "https://stale.example.com".into(),
            disc("https://stale.example.com", ""),
            future,
            now,
        );
        kcache.insert_success(
            stale_k,
            "https://stale.example.com",
            ikeys("https://stale.example.com", Some(key.clone()), future, now),
            now,
        );
        assert_eq!((dcache.len(), kcache.len()), (0, 0));

        // Concurrent wait-free reads across all 17 slots during updates.
        let issuers: Vec<String> = (0..MAX_CACHED_ISSUERS)
            .map(|i| format!("https://workload-{i}.example.com"))
            .collect();
        let de = dcache.epoch();
        for iss in &issuers {
            dcache.insert_if_epoch(de, iss.clone(), disc(iss, ""), future, now);
            let KeyLookup::Fetch { epoch: ke } = kcache
                .check_under_refresh_lock(&spec(iss), "kid-1", Algorithm::RS256, now)
                .unwrap()
            else {
                panic!("unexpected hit");
            };
            kcache.insert_success(ke, iss, ikeys(iss, Some(key.clone()), future, now), now);
        }
        let (stop, started) = (AtomicBool::new(false), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    started.fetch_add(1, Ordering::AcqRel);
                    let mut reads = 0usize;
                    while reads < 32 || !stop.load(Ordering::Acquire) {
                        let iss = &issuers[reads % issuers.len()];
                        assert_eq!(
                            dcache
                                .get(iss, Instant::now(), false)
                                .unwrap()
                                .unwrap()
                                .issuer,
                            *iss
                        );
                        assert!(
                            kcache
                                .get(&spec(iss), "kid-1", Algorithm::RS256, Instant::now())
                                .is_some()
                        );
                        assert_eq!(kcache.stats().0, MAX_CACHED_ISSUERS);
                        reads += 1;
                    }
                });
            }
            while started.load(Ordering::Acquire) < 4 {
                std::thread::yield_now();
            }
            for r in 0..8 {
                let iss = &issuers[r % issuers.len()];
                dcache.insert_if_epoch(
                    dcache.epoch(),
                    iss.clone(),
                    disc(iss, &format!("?v={r}")),
                    Instant::now() + Duration::from_secs(300),
                    Instant::now(),
                );
                assert!(dcache.len() <= MAX_CACHED_ISSUERS && kcache.len() <= MAX_CACHED_ISSUERS);
            }
            stop.store(true, Ordering::Release);
        });
        dcache.clear();
        kcache.clear();
        assert_eq!(kcache.stats(), (0, 0));
    }

    #[test]
    fn idp_transport_failures_are_upstream_not_caller_auth() {
        use transport::http_client::HttpClientError as E;
        for err in [
            E::Connect("refused".into()),
            E::Timeout,
            E::Transport("reset".into()),
            E::Untrusted("unknown CA".into()),
            E::Tls("handshake".into()),
        ] {
            let mapped = idp_transport_error(&err, "OIDC token endpoint unavailable");
            assert!(matches!(mapped, Error::Backend(_)), "{err:?} -> {mapped:?}");
            assert_eq!(mapped.to_string(), "OIDC token endpoint unavailable");
        }
        assert_eq!(
            idp_transport_error(&E::BodyTooLarge(1), "x").to_string(),
            "OIDC provider document unavailable or oversized"
        );
    }

    struct MockDns(Vec<std::net::SocketAddr>);

    impl transport::http_client::HostResolver for MockDns {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _is_https: bool,
        ) -> transport::http_client::ResolveFuture<'a> {
            let addrs = self.0.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn oidc_client_blocks_ssrf_urls_and_dns_rebinding() {
        let client = Client::new(false).unwrap();
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/idp",
            "https://127.0.0.1/idp",
            "https://10.0.0.1/idp",
            "https://[::ffff:127.0.0.1]/idp",
            "https://0x7f000001/idp",
            "https://user:pass@example.com/idp",
        ] {
            assert!(
                client.probe_discovery(bad, false).await.is_err(),
                "probe_discovery must reject {bad}"
            );
            assert!(
                client.fetch_bounded_text(bad, false, 4096).await.is_err(),
                "fetch_bounded_text must reject {bad}"
            );
        }

        // DNS rebinding to loopback or IMDS fails closed before TCP connect.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lp_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });
        for target in [
            lp_addr,
            std::net::SocketAddr::new("169.254.169.254".parse().unwrap(), 443),
            std::net::SocketAddr::new("10.0.0.1".parse().unwrap(), 443),
            std::net::SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), lp_addr.port()),
        ] {
            let rebind_client =
                Client::with_resolver(false, Arc::new(MockDns(vec![target]))).unwrap();
            let url = format!(
                "https://idp.rebind.example.com:{}/metadata.xml",
                target.port()
            );
            assert!(
                rebind_client
                    .fetch_bounded_text(&url, false, 4096)
                    .await
                    .is_err(),
                "DNS rebind to {target} must fail closed"
            );
            assert!(
                rebind_client
                    .probe_discovery(
                        &format!("https://idp.rebind.example.com:{}", target.port()),
                        false
                    )
                    .await
                    .is_err(),
                "OIDC discovery DNS rebind to {target} must fail closed"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "loopback socket must never be contacted on OIDC/SAML DNS rebinding"
        );
        srv.abort();
    }
}
