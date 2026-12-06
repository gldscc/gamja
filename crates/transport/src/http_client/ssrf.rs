#![forbid(unsafe_code)]
//! DNS-pinning SSRF-safe [`HostResolver`] SSOT shared by webhooks, OIDC/SAML, and Auto-RAG.

use super::{HostResolver, HttpClientError, ResolveFuture};
use contracts::ssrf::verify_resolved_ip;
use std::{net::SocketAddr, sync::Arc};

/// [`HostResolver`] that resolves hostnames once, validates every returned IP via
/// [`contracts::ssrf::verify_resolved_ip`], and pins the verified [`SocketAddr`] list
/// so `HttpClient` never re-resolves DNS between validation and TCP connect.
#[derive(Clone)]
pub struct SsrfSafeResolver {
    allow_loopback: bool,
    inner: Option<Arc<dyn HostResolver>>,
}

impl std::fmt::Debug for SsrfSafeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfSafeResolver")
            .field("allow_loopback", &self.allow_loopback)
            .field("has_inner", &self.inner.is_some())
            .finish()
    }
}

impl SsrfSafeResolver {
    /// Construct an SSRF-safe system DNS resolver.
    ///
    /// Loopback addresses (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) are rejected
    /// unless `allow_loopback` is explicitly `true`. Private, link-local/IMDS,
    /// unspecified, multicast, and reserved ranges are ALWAYS rejected.
    pub fn new(allow_loopback: bool) -> Self {
        Self {
            allow_loopback,
            inner: None,
        }
    }

    /// Wrap an inner [`HostResolver`] (e.g. a mock DNS resolver for rebinding tests)
    /// while unconditionally enforcing [`verify_resolved_ip`] on every returned address.
    pub fn with_inner(allow_loopback: bool, inner: Arc<dyn HostResolver>) -> Self {
        Self {
            allow_loopback,
            inner: Some(inner),
        }
    }

    /// Construct a resolver backed by a fixed [`SocketAddr`] list whose addresses are
    /// still validated through [`verify_resolved_ip`] on every lookup.
    pub fn with_static_addrs(allow_loopback: bool, addrs: Vec<SocketAddr>) -> Self {
        Self::with_inner(allow_loopback, Arc::new(StaticHostResolver(addrs)))
    }

    /// Validate and pin a non-empty resolved address list against SSRF ranges.
    pub fn verify_and_pin_addrs(
        addrs: Vec<SocketAddr>,
        is_https: bool,
        allow_loopback: bool,
    ) -> std::result::Result<Vec<SocketAddr>, HttpClientError> {
        if addrs.is_empty() {
            return Err(HttpClientError::Connect(
                "DNS resolution returned no addresses".into(),
            ));
        }
        for addr in &addrs {
            verify_resolved_ip(addr.ip(), is_https, allow_loopback)
                .map_err(|e| HttpClientError::Connect(e.to_string()))?;
        }
        Ok(addrs)
    }
}

impl HostResolver for SsrfSafeResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16, is_https: bool) -> ResolveFuture<'a> {
        Box::pin(async move {
            let raw_addrs = match &self.inner {
                Some(inner) => inner.resolve(host, port, is_https).await?,
                None => resolve_system_addrs(host, port).await?,
            };
            Self::verify_and_pin_addrs(raw_addrs, is_https, self.allow_loopback)
        })
    }
}

struct StaticHostResolver(Vec<SocketAddr>);

impl HostResolver for StaticHostResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16, _is_https: bool) -> ResolveFuture<'a> {
        let addrs = self.0.clone();
        Box::pin(async move { Ok(addrs) })
    }
}

async fn resolve_system_addrs(
    host: &str,
    port: u16,
) -> std::result::Result<Vec<SocketAddr>, HttpClientError> {
    let bare_host = host.trim_matches(|c| c == '[' || c == ']');
    let addrs = tokio::net::lookup_host((bare_host, port))
        .await
        .map_err(|e| HttpClientError::Connect(format!("DNS resolution failed: {e}")))?;
    Ok(addrs.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::{HttpClient, HttpClientConfig, HttpRequest, TlsMode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn addr(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    #[tokio::test]
    async fn ssrf_safe_resolver_blocks_private_imds_loopback_and_rebinding() {
        for (is_https, allow_lp, ips) in [
            (true, false, vec![addr("127.0.0.1", 443)]),
            (true, false, vec![addr("::1", 443)]),
            (true, false, vec![addr("::ffff:127.0.0.1", 443)]),
            (true, false, vec![addr("169.254.169.254", 443)]),
            (true, true, vec![addr("169.254.169.254", 443)]),
            (true, true, vec![addr("10.0.0.1", 443)]),
            (true, true, vec![addr("172.16.0.5", 443)]),
            (true, true, vec![addr("192.168.1.1", 443)]),
            (true, true, vec![addr("100.64.0.1", 443)]),
            (true, true, vec![addr("0.0.0.0", 443)]),
            (true, true, vec![addr("fe80::1", 443)]),
            (true, true, vec![addr("fd00::1", 443)]),
            (true, true, vec![addr("::ffff:169.254.169.254", 443)]),
            (true, true, vec![addr("64:ff9b::169.254.169.254", 443)]),
            (true, true, vec![addr("64:ff9b::127.0.0.1", 443)]),
            (true, true, vec![addr("64:ff9b:1::10.0.0.1", 443)]),
            (true, true, vec![addr("::127.0.0.1", 443)]),
            (true, true, vec![addr("::169.254.169.254", 443)]),
            (
                true,
                true,
                vec![addr("93.184.216.34", 443), addr("169.254.169.254", 443)],
            ),
            (true, true, vec![]),
            (false, true, vec![addr("93.184.216.34", 80)]),
        ] {
            let resolver = SsrfSafeResolver::with_static_addrs(allow_lp, ips);
            let res = resolver
                .resolve(
                    "rebind.example.com",
                    if is_https { 443 } else { 80 },
                    is_https,
                )
                .await;
            assert!(
                matches!(res, Err(HttpClientError::Connect(_))),
                "expected SSRF block for https={is_https}, allow_lp={allow_lp}: {res:?}"
            );
        }

        let public = vec![addr("93.184.216.34", 443)];
        let ok = SsrfSafeResolver::with_static_addrs(false, public.clone())
            .resolve("api.example.com", 443, true)
            .await
            .unwrap();
        assert_eq!(ok, public);

        let lp = vec![addr("127.0.0.1", 8080)];
        let ok_lp = SsrfSafeResolver::with_static_addrs(true, lp.clone())
            .resolve("localhost", 8080, false)
            .await
            .unwrap();
        assert_eq!(ok_lp, lp);
    }

    #[tokio::test]
    async fn http_client_with_ssrf_resolver_blocks_dns_rebinding_before_tcp_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            loop {
                let _ = streaming::net::accept_resilient(&listener).await;
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: true,
            resolver: Some(Arc::new(SsrfSafeResolver::with_static_addrs(
                false,
                vec![local_addr],
            ))),
            ..HttpClientConfig::default()
        })
        .unwrap();

        let err = client
            .send(HttpRequest::get(format!(
                "https://rebind.example.com:{}/secret",
                local_addr.port()
            )))
            .await
            .unwrap_err();
        assert!(matches!(err, HttpClientError::Connect(_)), "{err:?}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "TCP connect must never reach loopback on DNS rebinding"
        );
        srv.abort();
    }
}
