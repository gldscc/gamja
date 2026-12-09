#![forbid(unsafe_code)]
//! Shared HTTP front-door trust primitives: trusted proxy peer/XFF resolution,
//! HTTP Basic/Bearer authorization header parsing, and Origin/Referer/Host/CSRF validation.

use ::http::{
    HeaderMap, Method,
    header::{AUTHORIZATION, HOST},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::SecretString;
use ipnet::IpNet;
use model::{Error, Result, crypto::ct_eq};
use std::net::IpAddr;

const MAX_AUTH_HEADER_BYTES: usize = 24 * 1024;
const MAX_HOST_BYTES: usize = 2048;

/// Return the single UTF-8 header value for `name`, rejecting absent or duplicated headers.
pub fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

/// Resolved client transport metadata extracted via [`TrustedProxy`] for IAM
/// `aws:SourceIp` and `aws:SecureTransport` policy condition evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrontDoorTransport {
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
}

/// Trusted reverse-proxy peer set governing `X-Forwarded-*` transport and client IP resolution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxy {
    ips: Vec<IpAddr>,
    cidrs: Vec<IpNet>,
}

impl TrustedProxy {
    pub fn new(ips: Vec<IpAddr>, cidrs: Vec<IpNet>) -> Self {
        Self { ips, cidrs }
    }

    pub fn parse(
        ips: Vec<IpAddr>,
        cidrs: &[String],
        invalid_cidr_err: &'static str,
    ) -> Result<Self> {
        let parsed = cidrs
            .iter()
            .map(|c| {
                c.parse()
                    .map_err(|_| Error::InvalidArgument(invalid_cidr_err.into()))
            })
            .collect::<Result<Vec<IpNet>>>()?;
        Ok(Self::new(ips, parsed))
    }

    pub fn from_slices(ips: &[IpAddr], cidrs: &[IpNet]) -> Self {
        Self {
            ips: ips.to_vec(),
            cidrs: cidrs.to_vec(),
        }
    }

    /// Return `true` iff `peer` matches an explicit trusted proxy IP or CIDR.
    pub fn trusts_peer(&self, peer: IpAddr) -> bool {
        Self::trusts_peer_slices(&self.ips, &self.cidrs, peer)
    }

    /// Return `true` iff `peer` matches `ips` or `cidrs`.
    pub fn trusts_peer_slices(ips: &[IpAddr], cidrs: &[IpNet], peer: IpAddr) -> bool {
        ips.contains(&peer) || cidrs.iter().any(|net| net.contains(&peer))
    }

    /// Accept direct loopback peers, or trusted proxies asserting `x-forwarded-proto: https`.
    pub fn accepts_transport_for(
        ips: &[IpAddr],
        cidrs: &[IpNet],
        peer: IpAddr,
        forwarded_proto: Option<&str>,
    ) -> bool {
        if Self::trusts_peer_slices(ips, cidrs, peer) {
            forwarded_proto.is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        } else {
            peer.is_loopback()
        }
    }

    /// Accept direct loopback peers, or trusted proxies asserting `x-forwarded-proto: https`.
    pub fn accepts_transport(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        Self::accepts_transport_for(
            &self.ips,
            &self.cidrs,
            peer,
            single_header(headers, "x-forwarded-proto"),
        )
    }

    /// Validate `Host` against `(expected_host, default_port)` and verify trusted HTTPS or
    /// explicitly allowed loopback transport; returns `Ok(true)` when proxied over HTTPS.
    pub fn verify_host_and_transport(
        &self,
        peer: IpAddr,
        expected_host: &str,
        default_port: u16,
        allow_insecure_loopback: bool,
        headers: &HeaderMap,
    ) -> Result<bool> {
        let host = single_header(headers, HOST.as_str())
            .ok_or_else(|| Error::InvalidArgument("Host header is required".into()))?;
        if !matches!(
            (host_port(host, default_port), host_port(expected_host, default_port)),
            (Some(actual), Some(expected)) if actual == expected
        ) {
            return Err(Error::InvalidArgument(
                "Host does not match public origin".into(),
            ));
        }
        let trusted = self.trusts_peer(peer);
        let proxied_https = trusted && forwarded_proto_is_https(headers);
        let https = if trusted {
            proxied_https
        } else {
            allow_insecure_loopback
                && peer.is_loopback()
                && !headers.contains_key("x-forwarded-proto")
        };
        if !https {
            return Err(Error::InvalidArgument(
                "credentials require a trusted HTTPS transport".into(),
            ));
        }
        Ok(proxied_https)
    }

    /// Validate `Host` and transport, returning [`FrontDoorTransport`] for IAM policy evaluation.
    pub fn verify_host_and_resolve_transport(
        &self,
        peer: IpAddr,
        expected_host: &str,
        default_port: u16,
        allow_insecure_loopback: bool,
        headers: &HeaderMap,
    ) -> Result<FrontDoorTransport> {
        let secure_proxy = self.verify_host_and_transport(
            peer,
            expected_host,
            default_port,
            allow_insecure_loopback,
            headers,
        )?;
        Ok(FrontDoorTransport {
            source_ip: Some(self.client_ip(peer, headers)),
            secure_transport: Some(secure_proxy),
        })
    }

    /// Verify trusted HTTPS proxy or explicitly allowed direct loopback transport, returning
    /// [`FrontDoorTransport`] (`aws:SourceIp` + `aws:SecureTransport`).
    pub fn verify_transport_or_loopback(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
        allow_insecure_loopback: bool,
    ) -> Result<FrontDoorTransport> {
        let trusted = self.trusts_peer(peer);
        if trusted {
            if !forwarded_proto_is_https(headers) {
                return Err(Error::Unauthorized);
            }
            return Ok(FrontDoorTransport {
                source_ip: Some(self.client_ip(peer, headers)),
                secure_transport: Some(true),
            });
        }
        if allow_insecure_loopback
            && peer.is_loopback()
            && !headers.contains_key("x-forwarded-proto")
        {
            return Ok(FrontDoorTransport {
                source_ip: Some(peer),
                secure_transport: Some(false),
            });
        }
        Err(Error::Unauthorized)
    }

    /// Resolve effective client `source_ip` (`X-Forwarded-For` right-to-left stripping trusted
    /// proxy hops) and `aws:SecureTransport` (`X-Forwarded-Proto: https` when peer is a trusted
    /// proxy, or `direct_tls` when the gateway terminated TLS directly).
    ///
    /// Untrusted peers can never spoof `X-Forwarded-For` or `X-Forwarded-Proto`: their headers
    /// are ignored and `(peer, Some(direct_tls))` is returned verbatim.
    pub fn resolve_transport(
        &self,
        peer: Option<IpAddr>,
        headers: &HeaderMap,
        direct_tls: bool,
    ) -> FrontDoorTransport {
        let Some(peer_ip) = peer else {
            return FrontDoorTransport {
                source_ip: None,
                secure_transport: Some(direct_tls),
            };
        };
        if !self.trusts_peer(peer_ip) {
            return FrontDoorTransport {
                source_ip: Some(peer_ip),
                secure_transport: Some(direct_tls),
            };
        }
        let source_ip = Some(self.client_ip(peer_ip, headers));
        let secure_transport = Some(direct_tls || forwarded_proto_is_https(headers));
        FrontDoorTransport {
            source_ip,
            secure_transport,
        }
    }

    /// Return `true` iff `principal` is a cryptographically verified mTLS `PeerRole::Edge` proxy.
    pub fn is_trusted_edge_principal(principal: Option<&pki::PeerPrincipal>) -> bool {
        principal.is_some_and(|p| p.role == pki::PeerRole::Edge)
    }

    /// Return `true` iff `peer` matches an explicit trusted proxy IP/CIDR or `principal` is a
    /// cryptographically verified mTLS `PeerRole::Edge` peer.
    pub fn trusts_peer_or_edge(
        &self,
        peer: IpAddr,
        principal: Option<&pki::PeerPrincipal>,
    ) -> bool {
        Self::is_trusted_edge_principal(principal) || self.trusts_peer(peer)
    }

    /// Accept direct loopback peers, IP/CIDR trusted proxies, or verified `PeerRole::Edge` mTLS
    /// peers asserting `x-forwarded-proto: https`.
    pub fn accepts_transport_with_principal(
        &self,
        peer: IpAddr,
        principal: Option<&pki::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> bool {
        if self.trusts_peer_or_edge(peer, principal) {
            forwarded_proto_is_https(headers)
        } else {
            peer.is_loopback()
        }
    }

    /// Resolve effective client `source_ip` and `aws:SecureTransport` trusting either configured
    /// proxy IPs/CIDRs or a cryptographically verified mTLS `PeerRole::Edge` principal.
    pub fn resolve_transport_with_principal(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&pki::PeerPrincipal>,
        headers: &HeaderMap,
        direct_tls: bool,
    ) -> FrontDoorTransport {
        let Some(peer_ip) = peer else {
            return FrontDoorTransport {
                source_ip: None,
                secure_transport: Some(direct_tls),
            };
        };
        if !self.trusts_peer_or_edge(peer_ip, principal) {
            return FrontDoorTransport {
                source_ip: Some(peer_ip),
                secure_transport: Some(direct_tls),
            };
        }
        let source_ip = Some(self.client_ip_from_trusted_hop(peer_ip, headers));
        let secure_transport = Some(direct_tls || forwarded_proto_is_https(headers));
        FrontDoorTransport {
            source_ip,
            secure_transport,
        }
    }

    /// Resolve the immediate client IP from `X-Forwarded-For` when `peer` is either a configured
    /// trusted proxy or a cryptographically verified mTLS `PeerRole::Edge` principal.
    pub fn client_ip_with_principal(
        &self,
        peer: IpAddr,
        principal: Option<&pki::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> IpAddr {
        if !self.trusts_peer_or_edge(peer, principal) {
            return peer;
        }
        self.client_ip_from_trusted_hop(peer, headers)
    }

    /// Resolve the immediate client IP from `X-Forwarded-For` ONLY when `peer` is a trusted proxy.
    ///
    /// Untrusted direct peers cannot spoof `X-Forwarded-For`: their headers are ignored and `peer`
    /// is returned verbatim. Trusted proxy chains are walked right-to-left, stripping known
    /// trusted proxy hops until the first untrusted client address is found.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !self.trusts_peer(peer) {
            return peer;
        }
        self.client_ip_from_trusted_hop(peer, headers)
    }

    fn client_ip_from_trusted_hop(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut last_trusted = peer;
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            let Ok(raw) = value.to_str() else {
                return peer;
            };
            for part in raw.rsplit(',') {
                let candidate = part.trim();
                if candidate.is_empty() {
                    continue;
                }
                let Ok(ip) = candidate.parse::<IpAddr>() else {
                    return peer;
                };
                if !self.trusts_peer(ip) {
                    return ip;
                }
                last_trusted = ip;
            }
        }
        last_trusted
    }
}

fn forwarded_proto_is_https(headers: &HeaderMap) -> bool {
    single_header(headers, "x-forwarded-proto")
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

/// Parsed HTTP `Authorization: Basic ...` credentials with redacted secret storage.
#[derive(Clone, Debug)]
pub struct BasicCredentials {
    pub username: String,
    pub password: SecretString,
}

impl BasicCredentials {
    /// Parse `"Basic <base64(username:password)>"`.
    pub fn parse(header_value: &str) -> Result<Self> {
        let trimmed = header_value.trim_matches([' ', '\t']);
        if trimmed.len() > MAX_AUTH_HEADER_BYTES {
            return Err(Error::Unauthorized);
        }
        let (scheme, encoded) = trimmed.split_once(' ').ok_or(Error::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return Err(Error::Unauthorized);
        }
        Self::parse_encoded(encoded)
    }

    fn parse_encoded(encoded: &str) -> Result<Self> {
        let encoded = encoded.trim_start_matches(' ');
        if encoded.is_empty()
            || encoded.len() > MAX_AUTH_HEADER_BYTES
            || encoded.contains(char::is_whitespace)
        {
            return Err(Error::Unauthorized);
        }
        let decoded = STANDARD.decode(encoded).map_err(|_| Error::Unauthorized)?;
        let decoded_str = std::str::from_utf8(&decoded).map_err(|_| Error::Unauthorized)?;
        let (username, password) = decoded_str.split_once(':').ok_or(Error::Unauthorized)?;
        if username.is_empty() || password.is_empty() {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            username: username.to_owned(),
            password: SecretString::new(password.to_owned()),
        })
    }

    /// Parse `Authorization: Basic ...` from request headers, rejecting duplicates or wrong schemes.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>> {
        if !headers.contains_key(AUTHORIZATION) {
            return Ok(None);
        }
        let value = single_header(headers, AUTHORIZATION.as_str()).ok_or(Error::Unauthorized)?;
        Self::parse(value).map(Some)
    }
}

/// Parsed HTTP `Authorization` header (`Basic` or `Bearer`).
#[derive(Clone, Debug)]
pub enum ParsedAuthorization {
    Basic(BasicCredentials),
    Bearer(SecretString),
}

impl ParsedAuthorization {
    /// Parse a single `Authorization` header (`Bearer` or `Basic`) from `headers`.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>> {
        if !headers.contains_key(AUTHORIZATION) {
            return Ok(None);
        }
        let raw = single_header(headers, AUTHORIZATION.as_str()).ok_or(Error::Unauthorized)?;
        let trimmed = raw.trim_matches([' ', '\t']);
        if trimmed.len() > MAX_AUTH_HEADER_BYTES {
            return Err(Error::Unauthorized);
        }
        let (scheme, credential) = trimmed.split_once(' ').ok_or(Error::Unauthorized)?;
        let credential = credential.trim_start_matches(' ');
        if credential.is_empty() || credential.contains(char::is_whitespace) {
            return Err(Error::Unauthorized);
        }
        if scheme.eq_ignore_ascii_case("bearer") {
            Ok(Some(Self::Bearer(SecretString::new(credential.to_owned()))))
        } else if scheme.eq_ignore_ascii_case("basic") {
            BasicCredentials::parse_encoded(credential)
                .map(Self::Basic)
                .map(Some)
        } else {
            Err(Error::Unauthorized)
        }
    }
}

/// Canonical `Origin` / `Referer` / `Host` and CSRF token validator bound to one public origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsrfOriginGuard {
    public_origin: String,
    expected_host: String,
    default_port: u16,
}

impl CsrfOriginGuard {
    /// Build a guard from an explicit `http://` or `https://` origin URL.
    pub fn new(public_origin: &str) -> Result<Self> {
        let parsed = url::Url::parse(public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public origin URL".into()))?;
        let origin = parsed.origin().ascii_serialization();
        if origin == "null" {
            return Err(Error::InvalidArgument("invalid public origin URL".into()));
        }
        let expected_host = parsed[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
        Ok(Self {
            public_origin: origin,
            expected_host,
            default_port,
        })
    }

    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// Return `true` if `method` mutates state and therefore requires origin + CSRF verification.
    pub fn is_mutation_method(method: &Method) -> bool {
        !matches!(*method, Method::GET | Method::HEAD)
    }

    /// Require an explicit `Origin` header matching `public_origin` (rejecting duplicates).
    pub fn verify_origin(&self, headers: &HeaderMap) -> Result<()> {
        let origin = single_header(headers, "origin").ok_or(Error::Unauthorized)?;
        if origin != self.public_origin {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Validate `Origin` if present, rejecting duplicate or mismatched headers.
    pub fn verify_optional_origin(&self, headers: &HeaderMap) -> Result<()> {
        if !headers.contains_key("origin") {
            return Ok(());
        }
        self.verify_origin(headers)
    }

    /// Validate either `Origin` or `Referer` against `public_origin`.
    pub fn verify_origin_or_referer(&self, headers: &HeaderMap) -> Result<()> {
        if headers.contains_key("origin") {
            return self.verify_origin(headers);
        }
        let referer = single_header(headers, "referer").ok_or(Error::Unauthorized)?;
        let parsed = url::Url::parse(referer).map_err(|_| Error::Unauthorized)?;
        if parsed.origin().ascii_serialization() != self.public_origin {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Verify `Origin == public_origin` when `method` is a state mutation.
    pub fn verify_mutation_origin(&self, method: &Method, headers: &HeaderMap) -> Result<()> {
        if Self::is_mutation_method(method) {
            self.verify_origin(headers)?;
        }
        Ok(())
    }

    /// Validate the `Host` header against this guard's expected host and port.
    pub fn verify_host(&self, headers: &HeaderMap) -> Result<()> {
        let host = single_header(headers, HOST.as_str()).ok_or(Error::Unauthorized)?;
        if matches!(
            (
                host_port(host, self.default_port),
                host_port(&self.expected_host, self.default_port)
            ),
            (Some(actual), Some(expected)) if actual == expected
        ) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// Validate constant-time equality of a single `x-csrf-token` header against `expected_csrf`.
    pub fn verify_csrf_token(headers: &HeaderMap, expected_csrf: &str) -> Result<()> {
        let csrf = single_header(headers, "x-csrf-token").unwrap_or("");
        if !ct_eq(csrf.as_bytes(), expected_csrf.as_bytes()) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Verify `x-csrf-token` when `method` is a state mutation.
    pub fn verify_mutation_csrf(
        method: &Method,
        headers: &HeaderMap,
        expected_csrf: &str,
    ) -> Result<()> {
        if Self::is_mutation_method(method) {
            Self::verify_csrf_token(headers, expected_csrf)?;
        }
        Ok(())
    }
}

/// Normalize `"host"` or `"host:port"` (IPv4, bracketed IPv6, DNS) to `(lowercase_host, port)`.
pub fn host_port(value: &str, default_port: u16) -> Option<(String, u16)> {
    if value.len() > MAX_HOST_BYTES || value.contains('@') {
        return None;
    }
    let authority = value.parse::<::http::uri::Authority>().ok()?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return None;
    }
    let suffix = value.strip_prefix(raw_host)?;
    let port = if suffix.is_empty() {
        default_port
    } else {
        let digits = suffix.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok()?
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw_host);
    let host = host
        .parse::<IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string());
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::http::HeaderValue;
    use std::net::Ipv4Addr;

    #[test]
    fn trusted_proxy_ignores_spoofed_xff_from_untrusted_peers() {
        let proxy_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let guard = TrustedProxy::new(vec![proxy_ip], vec!["10.244.0.0/16".parse().unwrap()]);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.77, 10.244.1.2"),
        );

        // Untrusted peer sending spoofed X-Forwarded-For gets its raw socket IP back.
        assert_eq!(guard.client_ip(untrusted_peer, &headers), untrusted_peer);

        // Trusted proxy strips trailing trusted hops and recovers the real untrusted client IP.
        assert_eq!(
            guard.client_ip(proxy_ip, &headers),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
        );

        // Spoofed leftmost entry ahead of real client IP is NOT selected when walking right-to-left.
        let mut spoofed_chain = HeaderMap::new();
        spoofed_chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.88, 10.244.1.2"),
        );
        assert_eq!(
            guard.client_ip(proxy_ip, &spoofed_chain),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
        );
    }

    #[test]
    fn csrf_origin_guard_validates_origin_referer_host_and_csrf() {
        let guard = CsrfOriginGuard::new("https://console.example.test:8443/app").unwrap();
        assert_eq!(guard.public_origin(), "https://console.example.test:8443");

        let mut ok_hdr = HeaderMap::new();
        ok_hdr.insert(
            "origin",
            HeaderValue::from_static("https://console.example.test:8443"),
        );
        ok_hdr.insert(HOST, HeaderValue::from_static("console.example.test:8443"));
        ok_hdr.insert("x-csrf-token", HeaderValue::from_static("token-123"));
        assert!(guard.verify_mutation_origin(&Method::POST, &ok_hdr).is_ok());
        assert!(guard.verify_host(&ok_hdr).is_ok());
        assert!(CsrfOriginGuard::verify_mutation_csrf(&Method::POST, &ok_hdr, "token-123").is_ok());

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert("origin", HeaderValue::from_static("https://evil.example"));
        assert!(
            guard
                .verify_mutation_origin(&Method::POST, &bad_origin)
                .is_err()
        );
        assert!(guard.verify_origin_or_referer(&bad_origin).is_err());

        let mut good_referer = HeaderMap::new();
        good_referer.insert(
            "referer",
            HeaderValue::from_static("https://console.example.test:8443/dashboard"),
        );
        assert!(guard.verify_origin_or_referer(&good_referer).is_ok());

        let mut bad_host = HeaderMap::new();
        bad_host.insert(HOST, HeaderValue::from_static("evil.example:8443"));
        assert!(guard.verify_host(&bad_host).is_err());

        assert!(CsrfOriginGuard::verify_mutation_csrf(&Method::POST, &ok_hdr, "wrong").is_err());
    }

    #[test]
    fn basic_credentials_parses_valid_and_rejects_malformed() {
        let encoded = STANDARD.encode("alice:s3cr3t:with:colons");
        let parsed = BasicCredentials::parse(&format!("Basic {encoded}")).unwrap();
        assert_eq!(parsed.username, "alice");
        assert_eq!(parsed.password.expose_secret(), "s3cr3t:with:colons");

        for bad in [
            "Bearer token",
            "Basic not-base64!!!",
            &format!("Basic {}", STANDARD.encode("nocolon")),
            &format!("Basic {}", STANDARD.encode(":emptyuser")),
            &format!("Basic {}", STANDARD.encode("emptypass:")),
            "Basic   ",
        ] {
            assert!(BasicCredentials::parse(bad).is_err(), "accepted {bad}");
        }

        let mut dup = HeaderMap::new();
        dup.append(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        dup.append(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert!(BasicCredentials::from_headers(&dup).is_err());
    }

    #[test]
    fn resolve_transport_extracts_source_ip_and_secure_transport_safely() {
        let proxy_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let proxy = TrustedProxy::new(vec![proxy_ip], vec!["10.244.0.0/16".parse().unwrap()]);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.55, 10.244.0.8"),
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        // Trusted proxy resolves real client IP and aws:SecureTransport = true.
        let resolved = proxy.resolve_transport(Some(proxy_ip), &headers, false);
        assert_eq!(
            resolved,
            FrontDoorTransport {
                source_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
                secure_transport: Some(true),
            }
        );

        // Untrusted peer cannot spoof XFF or X-Forwarded-Proto.
        let spoofed = proxy.resolve_transport(Some(untrusted_peer), &headers, false);
        assert_eq!(
            spoofed,
            FrontDoorTransport {
                source_ip: Some(untrusted_peer),
                secure_transport: Some(false),
            }
        );

        // Duplicate X-Forwarded-Proto fails closed to false.
        let mut dup_proto = headers.clone();
        dup_proto.append("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(
            proxy
                .resolve_transport(Some(proxy_ip), &dup_proto, false)
                .secure_transport,
            Some(false)
        );

        // Direct TLS sets aws:SecureTransport = true even without proxy headers.
        assert_eq!(
            proxy
                .resolve_transport(Some(untrusted_peer), &HeaderMap::new(), true)
                .secure_transport,
            Some(true)
        );
    }

    #[test]
    fn edge_mtls_principal_trusts_forwarded_headers_without_ip_allowlist() {
        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let empty_proxy = TrustedProxy::default();
        let edge = pki::PeerPrincipal {
            fingerprint: [0x11; 16],
            role: pki::PeerRole::Edge,
            node_id: "edge-01".into(),
        };
        let agent = pki::PeerPrincipal {
            fingerprint: [0x22; 16],
            role: pki::PeerRole::Agent,
            node_id: "agent-01".into(),
        };

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.77"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        assert!(TrustedProxy::is_trusted_edge_principal(Some(&edge)));
        assert!(!TrustedProxy::is_trusted_edge_principal(Some(&agent)));
        assert!(!TrustedProxy::is_trusted_edge_principal(None));

        // Verified PeerRole::Edge is trusted cryptographically even with empty IP/CIDR allowlist.
        assert!(empty_proxy.accepts_transport_with_principal(peer, Some(&edge), &headers));
        assert_eq!(
            empty_proxy.resolve_transport_with_principal(Some(peer), Some(&edge), &headers, false),
            FrontDoorTransport {
                source_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))),
                secure_transport: Some(true),
            }
        );

        // Non-Edge mTLS roles cannot spoof XFF or X-Forwarded-Proto.
        assert!(!empty_proxy.accepts_transport_with_principal(peer, Some(&agent), &headers));
        assert_eq!(
            empty_proxy.resolve_transport_with_principal(Some(peer), Some(&agent), &headers, false),
            FrontDoorTransport {
                source_ip: Some(peer),
                secure_transport: Some(false),
            }
        );
    }
}
