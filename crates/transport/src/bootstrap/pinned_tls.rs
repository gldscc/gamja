use crate::pki::{PeerRole, cert_sha256_pin, extract_peer_principal};
use constant_time_eq::constant_time_eq_32;
use model::{Error, Result};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

const MAX_PINNED_HTTP_REPLY_BYTES: usize = 512 * 1024;
const MAX_PINNED_HEADER_LINES: usize = 64;

/// Strict first-boot `rustls` server certificate verifier anchored solely to a CA SHA-256 pin.
///
/// Prevents Trust-On-First-Use (TOFU) MITM attacks during `/v1/ctrl/enroll`:
/// 1. Requires the server certificate chain to contain a CA certificate whose exact DER
///    SHA-256 equals `ca_sha256_pin` (constant-time comparison).
/// 2. Verifies the leaf certificate cryptographically against that pinned CA via `rustls-webpki`
///    for `KeyUsage::server_auth()` and the target `ServerName` (DNS or IP SAN).
/// 3. Optionally enforces that the server leaf carries `PeerRole::Controller` SPIFFE URI SAN.
#[derive(Clone, Debug)]
pub struct PinnedCaVerifier {
    ca_sha256_pin: [u8; 32],
    require_controller_role: bool,
}

impl PinnedCaVerifier {
    pub fn new(ca_sha256_pin: [u8; 32]) -> Self {
        Self {
            ca_sha256_pin,
            require_controller_role: true,
        }
    }

    pub fn without_role_check(ca_sha256_pin: [u8; 32]) -> Self {
        Self {
            ca_sha256_pin,
            require_controller_role: false,
        }
    }

    pub fn ca_sha256_pin(&self) -> [u8; 32] {
        self.ca_sha256_pin
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let mut pinned_ca: Option<&CertificateDer<'_>> = None;
        let mut extra_intermediates: Vec<CertificateDer<'_>> = Vec::new();
        for cert in intermediates {
            if pinned_ca.is_none()
                && constant_time_eq_32(&cert_sha256_pin(cert.as_ref()), &self.ca_sha256_pin)
            {
                pinned_ca = Some(cert);
            } else {
                extra_intermediates.push(cert.clone());
            }
        }
        if pinned_ca.is_none()
            && constant_time_eq_32(&cert_sha256_pin(end_entity.as_ref()), &self.ca_sha256_pin)
        {
            pinned_ca = Some(end_entity);
        }
        let Some(ca_cert) = pinned_ca else {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        };

        let anchor = webpki::anchor_from_trusted_cert(ca_cert)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let ee = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &extra_intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;

        ee.verify_is_valid_for_subject_name(server_name)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::NotValidForName))?;

        if self.require_controller_role {
            let principal = extract_peer_principal(end_entity.as_ref()).map_err(|_| {
                TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })?;
            if principal.role != PeerRole::Controller {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` pinned strictly to `ca_sha256_pin` (no client cert).
pub fn pinned_tls_client_config(
    ca_sha256_pin: [u8; 32],
    require_controller_role: bool,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = if require_controller_role {
        PinnedCaVerifier::new(ca_sha256_pin)
    } else {
        PinnedCaVerifier::without_role_check(ca_sha256_pin)
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to initialize pinned TLS config"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Execute a single bounded HTTP/1.1 JSON `POST` over TLS verified strictly by [`PinnedCaVerifier`].
///
/// Returns `(status_code, optional x-gamja-leader header, response_body)`.
pub(crate) fn pinned_https_post_json(
    origin: &str,
    path: &str,
    ca_sha256_pin: [u8; 32],
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Option<String>, Vec<u8>)> {
    let (host, port, authority) = parse_https_origin(origin)?;
    let sock_addr = resolve_first_addr(&host, port)?;
    let tcp = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| Error::OutcomeUnknown(format!("controller connect failed: {e}")))?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;

    let tls_cfg = pinned_tls_client_config(ca_sha256_pin, true)?;
    let server_name: ServerName<'static> = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.clone())
            .map_err(|_| Error::InvalidArgument("invalid controller TLS server name"))?
    };
    let conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|_| Error::InvalidArgument("invalid controller TLS client setup"))?;
    let mut stream = StreamOwned::new(conn, tcp);

    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(map_tls_io_error)?;
    stream.write_all(body).map_err(map_tls_io_error)?;
    stream.flush().map_err(map_tls_io_error)?;

    read_bounded_http_response(stream)
}

fn map_tls_io_error(error: io::Error) -> Error {
    if let Some(inner) = error.get_ref()
        && inner.is::<TlsError>()
    {
        return Error::Unauthorized;
    }
    if error.kind() == io::ErrorKind::InvalidData || error.kind() == io::ErrorKind::PermissionDenied
    {
        return Error::Unauthorized;
    }
    Error::OutcomeUnknown(format!("pinned TLS transport failed: {error}"))
}

fn read_bounded_http_response<R: Read>(reader: R) -> Result<(u16, Option<String>, Vec<u8>)> {
    let mut buf = BufReader::new(reader);
    let mut status_line = String::new();
    buf.read_line(&mut status_line).map_err(map_tls_io_error)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| Error::Corruption("malformed HTTP status line from controller".into()))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut leader_hint: Option<String> = None;

    for _ in 0..MAX_PINNED_HEADER_LINES {
        let mut line = String::new();
        let n = buf.read_line(&mut line).map_err(map_tls_io_error)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = value
                    .parse::<usize>()
                    .map_err(|_| Error::Corruption("invalid Content-Length".into()))?;
                if len > MAX_PINNED_HTTP_REPLY_BYTES {
                    return Err(Error::ResourceExhausted(
                        "controller reply exceeds size limit".into(),
                    ));
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("x-gamja-leader") && !value.is_empty() {
                leader_hint = Some(value.to_owned());
            }
        }
    }

    let body = if chunked {
        read_chunked_body(&mut buf, MAX_PINNED_HTTP_REPLY_BYTES)?
    } else if let Some(len) = content_length {
        let mut out = vec![0u8; len];
        buf.read_exact(&mut out).map_err(map_tls_io_error)?;
        out
    } else {
        let mut out = Vec::new();
        buf.take((MAX_PINNED_HTTP_REPLY_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(map_tls_io_error)?;
        if out.len() > MAX_PINNED_HTTP_REPLY_BYTES {
            return Err(Error::ResourceExhausted(
                "controller reply exceeds size limit".into(),
            ));
        }
        out
    };

    Ok((status, leader_hint, body))
}

fn read_chunked_body<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader.read_line(&mut size_line).map_err(map_tls_io_error)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| Error::Corruption("invalid chunked transfer size".into()))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > limit {
            return Err(Error::ResourceExhausted(
                "controller chunked reply exceeds size limit".into(),
            ));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(map_tls_io_error)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(map_tls_io_error)?;
    }
    Ok(out)
}

pub(crate) fn parse_https_origin(origin: &str) -> Result<(String, u16, String)> {
    let rest = origin
        .trim()
        .strip_prefix("https://")
        .ok_or(Error::InvalidArgument(
            "controller URL must use https:// scheme",
        ))?
        .trim_end_matches('/');
    if rest.is_empty() || rest.contains('/') || rest.contains('@') {
        return Err(Error::InvalidArgument("invalid controller HTTPS origin"));
    }
    let (host, port_str) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (ip, tail) = bracketed
            .split_once("]:")
            .ok_or(Error::InvalidArgument("IPv6 controller URL requires :port"))?;
        (ip.to_owned(), tail)
    } else {
        let (h, p) = rest
            .rsplit_once(':')
            .ok_or(Error::InvalidArgument("controller URL requires :port"))?;
        (h.to_owned(), p)
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or(Error::InvalidArgument("invalid controller port"))?;
    if host.is_empty() {
        return Err(Error::InvalidArgument("empty controller host"));
    }
    Ok((host, port, rest.to_owned()))
}

pub(crate) fn resolve_first_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|_| Error::InvalidArgument("cannot resolve target address"))?
        .next()
        .ok_or(Error::InvalidArgument("target address resolved to no IPs"))
}

pub fn parse_direct_agent_endpoint(raw: &str) -> Result<(String, u16)> {
    let target = raw.trim();
    if target.is_empty() || target.len() > 256 || target.contains('/') || target.contains('@') {
        return Err(Error::InvalidArgument(
            "GAMJA_AGENT must be formatted as <host>:<port>",
        ));
    }
    if let Ok(addr) = target.parse::<SocketAddr>() {
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
            return Err(Error::InvalidArgument("invalid GAMJA_AGENT socket address"));
        }
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port_str) = if let Some(bracketed) = target.strip_prefix('[') {
        bracketed
            .split_once("]:")
            .ok_or(Error::InvalidArgument("IPv6 GAMJA_AGENT requires :port"))?
    } else {
        target.rsplit_once(':').ok_or(Error::InvalidArgument(
            "GAMJA_AGENT must be formatted as <host>:<port>",
        ))?
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or(Error::InvalidArgument("invalid GAMJA_AGENT port"))?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
    {
        return Err(Error::InvalidArgument("invalid GAMJA_AGENT host"));
    }
    Ok((host.to_owned(), port))
}
