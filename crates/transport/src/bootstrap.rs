//! Unified node bootstrap (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN` Cluster Mode vs
//! `GAMJA_AGENT` Direct Single-Node Mode), [`PinnedCaVerifier`] anti-MITM TLS verifier,
//! atomic `0600` PKI persistence, background cert renewal, and dynamic [`AgentPool`] discovery.

use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    control::{ControllerClient, read_file, read_token},
    pki::{
        DEFAULT_RENEW_BEFORE_SECS, JoinToken, PeerRole, cert_not_after_unix_secs,
        cert_pem_sha256_pin, cert_sha256_pin, extract_peer_principal, unix_now_secs,
    },
};
use constant_time_eq::constant_time_eq_32;
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, DiscoverRequest, MAX_DISCOVER_WAIT_MS, ReplicaGroupRecord},
    replication::ReplicaRole,
};
use model::{Error, Result};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

/// Default PKI directory for cluster-enrolled mTLS materials.
pub const DEFAULT_PKI_DIR: &str = "/run/gamja/pki";

const MAX_PINNED_HTTP_REPLY_BYTES: usize = 512 * 1024;
const MAX_PINNED_HEADER_LINES: usize = 64;

/// Optional callback invoked whenever background mTLS renewal writes fresh certificates,
/// allowing servers (`gamja-agent`, `gamja-controller`) to call `ServerHandle::reload_tls`.
pub type TlsReloadCallback = Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Result<()> + Send + Sync>;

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

fn resolve_first_addr(host: &str, port: u16) -> Result<SocketAddr> {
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

// ---------------------------------------------------------------------------
// Atomic 0600 PKI File Persistence
// ---------------------------------------------------------------------------

/// Loaded or enrolled mTLS PKI material held in memory and persisted on disk.
#[derive(Clone)]
pub struct PkiMaterial {
    pub pki_dir: PathBuf,
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for PkiMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkiMaterial")
            .field("pki_dir", &self.pki_dir)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish_non_exhaustive()
    }
}

/// Atomically persist `ca.crt`, `tls.crt`, and `tls.key` (`0600` on Unix) into `pki_dir`.
pub fn write_pki_files_atomic(
    pki_dir: &Path,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<()> {
    fs::create_dir_all(pki_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(pki_dir, fs::Permissions::from_mode(0o700));
    }
    write_atomic_file(&pki_dir.join("ca.crt"), ca_pem, 0o644)?;
    write_atomic_file(&pki_dir.join("tls.crt"), cert_pem, 0o644)?;
    write_atomic_file(&pki_dir.join("tls.key"), key_pem, 0o600)?;
    if let Ok(dir) = fs::File::open(pki_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut rand = [0u8; 8];
    let _ = getrandom::fill(&mut rand);
    let suffix = crate::pki::encode_hex(&rand);
    let tmp = path.with_extension(format!("tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn load_existing_pki(pki_dir: &Path) -> Result<Option<PkiMaterial>> {
    let ca_path = pki_dir.join("ca.crt");
    let cert_path = pki_dir.join("tls.crt");
    let key_path = pki_dir.join("tls.key");
    if !ca_path.is_file() || !cert_path.is_file() || !key_path.is_file() {
        return Ok(None);
    }
    let ca_pem = read_file(&ca_path, 128 * 1024)?.to_vec();
    let cert_pem = read_file(&cert_path, 128 * 1024)?.to_vec();
    let key_pem = read_file(&key_path, 128 * 1024)?;
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(&cert_pem)
        .map_err(|_| Error::InvalidArgument("persisted tls.crt is invalid PEM"))?;
    let expires_at_secs = cert_not_after_unix_secs(cert.as_ref())?;
    Ok(Some(PkiMaterial {
        pki_dir: pki_dir.to_path_buf(),
        ca_pem,
        cert_pem,
        key_pem,
        expires_at_secs,
    }))
}

use rustls::pki_types::pem::PemObject;

// ---------------------------------------------------------------------------
// Unified Dual-Mode Bootstrap Configuration & Runtime
// ---------------------------------------------------------------------------

/// Operating mode selected exclusively by `GAMJA_CONTROLLER` (Cluster) or `GAMJA_AGENT` (Direct).
#[derive(Clone)]
pub enum BootstrapMode {
    /// Mode A (Cluster): auto-enroll with `GAMJA_JOIN_TOKEN` + pinned CA, renew certs in background,
    /// and dynamically watch controller discovery to hot-update [`AgentPool`].
    Cluster {
        controller_seeds: Vec<String>,
        join_token: Option<Zeroizing<String>>,
        pki_dir: PathBuf,
        node_id: String,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
        renew_before_secs: u64,
        discover_wait_ms: u64,
        background_poll_interval: Duration,
    },
    /// Mode B (Direct Single-Node Bypass): connect directly to a single `gamja-agent:7000`
    /// without any `gamja-controller` dependency.
    DirectAgent {
        agent_addr: String,
        tls_dir: Option<PathBuf>,
        bearer_token: Option<Zeroizing<String>>,
    },
}

impl std::fmt::Debug for BootstrapMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cluster {
                controller_seeds,
                pki_dir,
                node_id,
                ..
            } => f
                .debug_struct("Cluster")
                .field("controller_seeds", controller_seeds)
                .field("pki_dir", pki_dir)
                .field("node_id", node_id)
                .finish_non_exhaustive(),
            Self::DirectAgent {
                agent_addr,
                tls_dir,
                ..
            } => f
                .debug_struct("DirectAgent")
                .field("agent_addr", agent_addr)
                .field("tls_dir", tls_dir)
                .finish_non_exhaustive(),
        }
    }
}

/// Top-level bootstrap configuration loaded from environment variables or constructed programmatically.
#[derive(Clone, Debug)]
pub struct BootstrapConfig {
    pub mode: BootstrapMode,
}

impl BootstrapConfig {
    /// Parse bootstrap settings from process environment variables.
    ///
    /// Fails closed if BOTH `GAMJA_CONTROLLER` and `GAMJA_AGENT` are set, or if NEITHER is set.
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Deterministic environment parser for unit and integration testing without global env mutation.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let controller_raw = get("GAMJA_CONTROLLER").filter(|v| !v.trim().is_empty());
        let agent_raw = get("GAMJA_AGENT").filter(|v| !v.trim().is_empty());

        match (controller_raw, agent_raw) {
            (Some(_), Some(_)) => Err(Error::InvalidArgument(
                "GAMJA_CONTROLLER and GAMJA_AGENT are mutually exclusive; set only one",
            )),
            (None, None) => Err(Error::InvalidArgument(
                "must set either GAMJA_CONTROLLER (cluster mode) or GAMJA_AGENT (direct mode)",
            )),
            (Some(seeds_raw), None) => {
                let controller_seeds: Vec<String> = seeds_raw
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if controller_seeds.is_empty() {
                    return Err(Error::InvalidArgument(
                        "GAMJA_CONTROLLER contains no valid URLs",
                    ));
                }
                for seed in &controller_seeds {
                    parse_https_origin(seed)?;
                }
                let join_token = get("GAMJA_JOIN_TOKEN")
                    .filter(|v| !v.trim().is_empty())
                    .map(|v| Zeroizing::new(v.trim().to_owned()));
                let pki_dir = PathBuf::from(
                    get("GAMJA_PKI_DIR")
                        .filter(|v| !v.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_PKI_DIR.to_owned()),
                );
                if !pki_dir.is_absolute() {
                    return Err(Error::InvalidArgument(
                        "GAMJA_PKI_DIR must be an absolute path",
                    ));
                }
                let node_id = get("GAMJA_NODE_ID")
                    .or_else(|| get("HOSTNAME"))
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "gamja-node".to_owned());
                crate::pki::validate_node_id(&node_id)?;
                let dns_names = split_csv(get("GAMJA_CERT_DNS"));
                let ip_addrs = split_csv(get("GAMJA_CERT_IPS"));
                for ip in &ip_addrs {
                    ip.parse::<IpAddr>()
                        .map_err(|_| Error::InvalidArgument("invalid IP in GAMJA_CERT_IPS"))?;
                }
                let renew_before_secs = match get("GAMJA_RENEW_BEFORE_SECS") {
                    Some(v) if !v.trim().is_empty() => v
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_RENEW_BEFORE_SECS"))?,
                    _ => DEFAULT_RENEW_BEFORE_SECS,
                };
                let discover_wait_ms = match get("GAMJA_DISCOVER_WAIT_MS") {
                    Some(v) if !v.trim().is_empty() => v
                        .trim()
                        .parse::<u64>()
                        .ok()
                        .filter(|&ms| ms <= MAX_DISCOVER_WAIT_MS)
                        .ok_or(Error::InvalidArgument("invalid GAMJA_DISCOVER_WAIT_MS"))?,
                    _ => 10_000,
                };
                Ok(Self {
                    mode: BootstrapMode::Cluster {
                        controller_seeds,
                        join_token,
                        pki_dir,
                        node_id,
                        dns_names,
                        ip_addrs,
                        renew_before_secs,
                        discover_wait_ms,
                        background_poll_interval: Duration::from_secs(5),
                    },
                })
            }
            (None, Some(agent_str)) => {
                let target = agent_str.trim();
                let (host, port) = parse_direct_agent_endpoint(target)?;
                let is_loopback =
                    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
                let tls_dir = get("GAMJA_TLS_DIR")
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from);
                if let Some(dir) = &tls_dir
                    && !dir.is_absolute()
                {
                    return Err(Error::InvalidArgument(
                        "GAMJA_TLS_DIR must be an absolute path",
                    ));
                }
                if tls_dir.is_none() && !is_loopback {
                    return Err(Error::InvalidArgument(
                        "non-loopback GAMJA_AGENT requires GAMJA_TLS_DIR",
                    ));
                }
                let bearer_token =
                    if let Some(tok) = get("GAMJA_AGENT_TOKEN").filter(|v| !v.trim().is_empty()) {
                        Some(Zeroizing::new(tok.trim().to_owned()))
                    } else if let Some(file) =
                        get("GAMJA_AGENT_TOKEN_FILE").filter(|v| !v.trim().is_empty())
                    {
                        Some(Zeroizing::new(read_token(Path::new(file.trim()))?))
                    } else {
                        None
                    };
                let normalized = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                Ok(Self {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr: normalized,
                        tls_dir,
                        bearer_token,
                    },
                })
            }
        }
    }
}

fn split_csv(raw: Option<String>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// Which mode is active on a running [`BootstrapHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveBootstrapMode {
    Cluster,
    DirectAgent,
}

/// Active bootstrap runtime holding the hot-updated [`AgentPool`], optional [`ControllerClient`],
/// live PKI material, and background discovery + cert renewal workers.
pub struct BootstrapHandle {
    mode: ActiveBootstrapMode,
    agent_pool: AgentPool,
    controller: Option<ControllerClient>,
    pki: Option<Arc<RwLock<PkiMaterial>>>,
    dns_names: Vec<String>,
    ip_addrs: Vec<String>,
    on_tls_reload: Option<TlsReloadCallback>,
    stop: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl BootstrapHandle {
    pub fn mode(&self) -> ActiveBootstrapMode {
        self.mode
    }

    pub fn agent_pool(&self) -> &AgentPool {
        &self.agent_pool
    }

    pub fn controller(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    pub fn pki(&self) -> Option<PkiMaterial> {
        self.pki
            .as_ref()
            .map(|lock| lock.read().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Force an immediate discovery poll against `gamja-controller` and update `AgentPool`.
    pub fn sync_discovery_now(&self) -> Result<u64> {
        let Some(ctrl) = &self.controller else {
            return Ok(self.agent_pool.revision());
        };
        let reply = ctrl.discover(&DiscoverRequest {
            since_revision: 0,
            wait_timeout_ms: 0,
        })?;
        let endpoints = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
        self.agent_pool
            .replace_endpoints(reply.revision, endpoints)?;
        Ok(reply.revision)
    }

    /// Force an immediate live mTLS certificate renewal, atomic disk write, and hot TLS reload.
    pub fn renew_now(&self) -> Result<PkiMaterial> {
        let Some(ctrl) = &self.controller else {
            return Err(Error::InvalidArgument(
                "certificate renewal is only available in cluster mode",
            ));
        };
        let Some(pki_slot) = &self.pki else {
            return Err(Error::InvalidArgument("no PKI material loaded"));
        };
        renew_and_reload(
            ctrl,
            pki_slot,
            &self.agent_pool,
            &self.dns_names,
            &self.ip_addrs,
            self.on_tls_reload.as_ref(),
        )
    }

    /// Stop background discovery and certificate renewal threads cleanly.
    pub fn shutdown(mut self) {
        self.stop_workers();
    }

    fn stop_workers(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for BootstrapHandle {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

/// Bootstrap a Gamja workload (`gamja-agent`, gateway, `gamja-console`, `gamja-csi`) in either
/// **Cluster Mode** (`GAMJA_CONTROLLER`) or **Direct Single-Node Mode** (`GAMJA_AGENT`).
pub fn bootstrap(
    config: BootstrapConfig,
    on_tls_reload: Option<TlsReloadCallback>,
) -> Result<BootstrapHandle> {
    match config.mode {
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => {
            let resolved_addr = if let Ok(addr) = agent_addr.parse::<SocketAddr>() {
                addr
            } else {
                let (h, p) = parse_direct_agent_endpoint(&agent_addr)?;
                resolve_first_addr(&h, p)?
            };
            let pool_cfg = if let Some(dir) = tls_dir {
                let ca = read_file(&dir.join("ca.crt"), 128 * 1024)?;
                let cert = read_file(&dir.join("tls.crt"), 128 * 1024)?;
                let key = read_file(&dir.join("tls.key"), 128 * 1024)?;
                let mut cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
                if let Some(tok) = bearer_token {
                    cfg = cfg.with_token(tok.as_str());
                }
                cfg
            } else {
                let token = bearer_token.ok_or(Error::InvalidArgument(
                    "loopback GAMJA_AGENT without GAMJA_TLS_DIR requires GAMJA_AGENT_TOKEN",
                ))?;
                AgentPoolConfig::loopback(token.as_str())
            };
            let agent_pool = AgentPool::direct(AgentEndpoint::direct(resolved_addr), pool_cfg)?;
            Ok(BootstrapHandle {
                mode: ActiveBootstrapMode::DirectAgent,
                agent_pool,
                controller: None,
                pki: None,
                dns_names: Vec::new(),
                ip_addrs: Vec::new(),
                on_tls_reload: None,
                stop: Arc::new(AtomicBool::new(false)),
                workers: Vec::new(),
            })
        }
        BootstrapMode::Cluster {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            dns_names,
            ip_addrs,
            renew_before_secs,
            discover_wait_ms,
            background_poll_interval,
        } => {
            let pki_material = match load_existing_pki(&pki_dir)? {
                Some(existing) => existing,
                None => {
                    let raw_token = join_token.ok_or(Error::InvalidArgument(
                        "missing persisted PKI files in GAMJA_PKI_DIR and no GAMJA_JOIN_TOKEN provided",
                    ))?;
                    let parsed = JoinToken::parse(&raw_token)?;
                    let (reply, keypair) = ControllerClient::enroll_with_token(
                        &controller_seeds,
                        &parsed,
                        &node_id,
                        dns_names.clone(),
                        ip_addrs.clone(),
                    )?;
                    // Double-check returned CA bundle matches the token's SHA-256 pin before persisting.
                    let returned_pin = cert_pem_sha256_pin(reply.ca_cert_pem.as_bytes())?;
                    if !constant_time_eq_32(&returned_pin, &parsed.ca_sha256_pin) {
                        return Err(Error::Unauthorized);
                    }
                    write_pki_files_atomic(
                        &pki_dir,
                        reply.ca_cert_pem.as_bytes(),
                        reply.cert_pem.as_bytes(),
                        keypair.key_pem.as_bytes(),
                    )?;
                    PkiMaterial {
                        pki_dir: pki_dir.clone(),
                        ca_pem: reply.ca_cert_pem.into_bytes(),
                        cert_pem: reply.cert_pem.into_bytes(),
                        key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
                        expires_at_secs: reply.expires_at_ms / 1_000,
                    }
                }
            };

            let controller = ControllerClient::connect_mtls(
                controller_seeds,
                &pki_material.ca_pem,
                &pki_material.cert_pem,
                &pki_material.key_pem,
            )?;
            let pool_cfg = AgentPoolConfig::mtls(
                &pki_material.ca_pem,
                &pki_material.cert_pem,
                &pki_material.key_pem,
            )?;

            // Initial non-blocking discovery snapshot to populate AgentPool immediately.
            let initial_reply = controller.discover(&DiscoverRequest {
                since_revision: 0,
                wait_timeout_ms: 0,
            })?;
            let initial_endpoints = agents_to_endpoints_with_groups(
                &initial_reply.agents,
                &initial_reply.replica_groups,
            );
            let agent_pool = AgentPool::new(initial_endpoints.clone(), pool_cfg)?;
            if initial_reply.revision > 0 {
                let _ = agent_pool.replace_endpoints(initial_reply.revision, initial_endpoints);
            }

            let pki_slot = Arc::new(RwLock::new(pki_material));
            let stop = Arc::new(AtomicBool::new(false));
            let mut workers = Vec::with_capacity(2);

            // Background dynamic discovery watcher thread.
            {
                let stop = stop.clone();
                let ctrl = controller.clone();
                let pool = agent_pool.clone();
                let mut rev = initial_reply.revision;
                let wait_ms = discover_wait_ms.min(MAX_DISCOVER_WAIT_MS);
                let handle =
                    thread::Builder::new()
                        .name("gamja-discover".into())
                        .spawn(move || {
                            while !stop.load(Ordering::Relaxed) {
                                let step_wait = wait_ms.min(500);
                                match ctrl.discover(&DiscoverRequest {
                                    since_revision: rev,
                                    wait_timeout_ms: step_wait,
                                }) {
                                    Ok(reply) => {
                                        if reply.revision > rev {
                                            rev = reply.revision;
                                            let eps = agents_to_endpoints_with_groups(
                                                &reply.agents,
                                                &reply.replica_groups,
                                            );
                                            let _ = pool.replace_endpoints(rev, eps);
                                        }
                                    }
                                    Err(_) => {
                                        sleep_interruptible(&stop, Duration::from_millis(250));
                                    }
                                }
                            }
                        })?;
                workers.push(handle);
            }

            // Background certificate renewal thread.
            {
                let stop = stop.clone();
                let ctrl = controller.clone();
                let pool = agent_pool.clone();
                let pki = pki_slot.clone();
                let dns = dns_names.clone();
                let ips = ip_addrs.clone();
                let cb = on_tls_reload.clone();
                let poll = background_poll_interval.max(Duration::from_millis(100));
                let handle = thread::Builder::new()
                    .name("gamja-pki-renew".into())
                    .spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            let needs_renew = {
                                let guard = pki.read().unwrap_or_else(|e| e.into_inner());
                                let now = unix_now_secs();
                                guard.expires_at_secs.saturating_sub(now) <= renew_before_secs
                            };
                            if needs_renew {
                                let _ =
                                    renew_and_reload(&ctrl, &pki, &pool, &dns, &ips, cb.as_ref());
                            }
                            sleep_interruptible(&stop, poll);
                        }
                    })?;
                workers.push(handle);
            }

            Ok(BootstrapHandle {
                mode: ActiveBootstrapMode::Cluster,
                agent_pool,
                controller: Some(controller),
                pki: Some(pki_slot),
                dns_names,
                ip_addrs,
                on_tls_reload,
                stop,
                workers,
            })
        }
    }
}

fn renew_and_reload(
    controller: &ControllerClient,
    pki_slot: &Arc<RwLock<PkiMaterial>>,
    agent_pool: &AgentPool,
    dns_names: &[String],
    ip_addrs: &[String],
    on_tls_reload: Option<&TlsReloadCallback>,
) -> Result<PkiMaterial> {
    let (reply, keypair) = controller.renew(dns_names.to_vec(), ip_addrs.to_vec())?;
    let pki_dir = pki_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .pki_dir
        .clone();
    write_pki_files_atomic(
        &pki_dir,
        reply.ca_cert_pem.as_bytes(),
        reply.cert_pem.as_bytes(),
        keypair.key_pem.as_bytes(),
    )?;
    let next = PkiMaterial {
        pki_dir,
        ca_pem: reply.ca_cert_pem.into_bytes(),
        cert_pem: reply.cert_pem.into_bytes(),
        key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
        expires_at_secs: reply.expires_at_ms / 1_000,
    };
    controller.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
    agent_pool.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
    if let Some(callback) = on_tls_reload {
        callback(&next.cert_pem, &next.key_pem, &next.ca_pem)?;
    }
    let mut guard = pki_slot.write().unwrap_or_else(|e| e.into_inner());
    *guard = next.clone();
    Ok(next)
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(50);
    let mut remaining = total;
    while !remaining.is_zero() && !stop.load(Ordering::Relaxed) {
        let nap = remaining.min(step);
        thread::sleep(nap);
        remaining = remaining.saturating_sub(nap);
    }
}

/// Convert controller `AgentRecord`s into deterministic [`AgentEndpoint`] entries for [`AgentPool`].
pub fn agents_to_endpoints(agents: &[AgentRecord]) -> Vec<AgentEndpoint> {
    agents_to_endpoints_with_groups(agents, &[])
}

/// Convert controller `AgentRecord`s + authoritative `ReplicaGroupRecord`s into deterministic
/// [`AgentEndpoint`] entries for [`AgentPool`], prioritizing the current group leader Primary
/// and deprioritizing stale/fenced or sub-quorum fail-closed endpoints.
pub fn agents_to_endpoints_with_groups(
    agents: &[AgentRecord],
    replica_groups: &[ReplicaGroupRecord],
) -> Vec<AgentEndpoint> {
    let mut endpoints = Vec::with_capacity(agents.len());
    for rec in agents {
        let addr = rec.rpc_addr.parse::<SocketAddr>().ok().or_else(|| {
            rec.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        });
        let Some(address) = addr else {
            continue;
        };
        let group = replica_groups
            .iter()
            .find(|g| g.members.contains(&rec.replica_id));
        let is_primary = match group {
            Some(g) => !g.sub_quorum_fail_closed && g.leader_replica == rec.replica_id,
            None => !matches!(rec.role, ReplicaRole::Follower),
        };
        let ready = matches!(rec.node_state, NodeState::Active | NodeState::Cordoned);
        endpoints.push(AgentEndpoint {
            node_id: rec.node_id.clone(),
            replica_id: Some(rec.replica_id),
            address,
            is_primary,
            ready,
        });
    }
    endpoints.sort_by(|a, b| {
        (!a.is_primary)
            .cmp(&(!b.is_primary))
            .then_with(|| (!a.ready).cmp(&(!b.ready)))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    endpoints
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
    use std::net::Ipv4Addr;

    #[test]
    fn bootstrap_config_enforces_mutual_exclusivity_and_bounds() -> Result<()> {
        // Neither set -> fail closed.
        assert!(BootstrapConfig::from_env_with(|_| None).is_err());

        // Both set -> fail closed!
        assert!(
            BootstrapConfig::from_env_with(|k| match k {
                "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443".into()),
                "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
                _ => None,
            })
            .is_err()
        );

        // Non-loopback GAMJA_AGENT without TLS -> fail closed!
        assert!(
            BootstrapConfig::from_env_with(|k| match k {
                "GAMJA_AGENT" => Some("10.0.0.5:7000".into()),
                _ => None,
            })
            .is_err()
        );

        // Plain http:// GAMJA_CONTROLLER -> fail closed!
        assert!(
            BootstrapConfig::from_env_with(|k| match k {
                "GAMJA_CONTROLLER" => Some("http://127.0.0.1:7443".into()),
                _ => None,
            })
            .is_err()
        );

        // Valid Mode A (Cluster).
        let cluster = BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443,https://127.0.0.1:7444".into()),
            "GAMJA_PKI_DIR" => Some("/tmp/gamja-test-pki".into()),
            "GAMJA_NODE_ID" => Some("gw-s3-1".into()),
            _ => None,
        })?;
        assert!(matches!(cluster.mode, BootstrapMode::Cluster { .. }));

        // Valid Mode B (Direct Loopback Agent).
        let direct = BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
            "GAMJA_AGENT_TOKEN" => Some("direct-loopback-bearer-token-32bytes".into()),
            _ => None,
        })?;
        assert!(matches!(direct.mode, BootstrapMode::DirectAgent { .. }));

        // Valid Mode B (Direct DNS Agent with mTLS — validates offline without live DNS).
        let direct_dns = BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_AGENT" => Some("gamja-agent:7000".into()),
            "GAMJA_TLS_DIR" => Some("/etc/gamja/tls".into()),
            _ => None,
        })?;
        assert!(matches!(direct_dns.mode, BootstrapMode::DirectAgent { .. }));

        // Direct DNS Agent without GAMJA_TLS_DIR -> fail closed!
        assert!(
            BootstrapConfig::from_env_with(|k| match k {
                "GAMJA_AGENT" => Some("gamja-agent:7000".into()),
                _ => None,
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn pinned_ca_verifier_accepts_pinned_chain_and_rejects_wrong_pin_and_role() -> Result<()> {
        let now = unix_now_secs();
        let (_, real_ca) = CaAuthority::generate("prod-cluster", now)?;
        let (_, rogue_ca) = CaAuthority::generate("rogue-cluster", now)?;

        let kp_ctrl = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let ctrl_leaf = real_ca.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Controller,
            node_id: "ctrl-1",
            dns_names: &["ctrl-1.local".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp_ctrl.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;

        let kp_agent = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let agent_leaf = real_ca.sign_leaf(&LeafCertSpec {
            serial: 3,
            role: PeerRole::Agent,
            node_id: "agent-1",
            dns_names: &[],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp_agent.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;

        let verifier = PinnedCaVerifier::new(real_ca.sha256_pin());
        let check_time = UnixTime::since_unix_epoch(Duration::from_secs(now));
        let server_name = ServerName::try_from("127.0.0.1").unwrap();
        let ca_der = CertificateDer::from(real_ca.cert_der().to_vec());
        let ctrl_der = CertificateDer::from(ctrl_leaf.cert_der.clone());
        let agent_der = CertificateDer::from(agent_leaf.cert_der.clone());

        // Valid controller cert + pinned CA -> accepted.
        verifier
            .verify_server_cert(
                &ctrl_der,
                std::slice::from_ref(&ca_der),
                &server_name,
                &[],
                check_time,
            )
            .map_err(|e| Error::Corruption(format!("expected valid pin verify: {e}")))?;

        // Wrong pin -> rejected (prevents TOFU MITM).
        let wrong_pin_verifier = PinnedCaVerifier::new(rogue_ca.sha256_pin());
        assert!(
            wrong_pin_verifier
                .verify_server_cert(
                    &ctrl_der,
                    std::slice::from_ref(&ca_der),
                    &server_name,
                    &[],
                    check_time
                )
                .is_err()
        );

        // Valid CA pin but non-Controller role (Agent impersonating Controller) -> rejected.
        assert!(
            verifier
                .verify_server_cert(&agent_der, &[ca_der], &server_name, &[], check_time)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn agents_to_endpoints_with_groups_prioritizes_group_leader_and_handles_subquorum() {
        use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
        let r1 = ReplicaId([1; 16]);
        let r2 = ReplicaId([2; 16]);
        let r3 = ReplicaId([3; 16]);
        let mk_agent = |replica_id, node_id: &str, port: u16, role, node_state| AgentRecord {
            replica_id,
            pool_id: "01".repeat(16),
            node_id: node_id.to_owned(),
            rack: "rack-1".to_owned(),
            rpc_addr: format!("127.0.0.1:{port}"),
            metrics_addr: None,
            role,
            node_state,
            last_heartbeat_ms: 1000,
            last_status: None,
        };
        let agents = vec![
            mk_agent(r1, "agent-1", 7001, ReplicaRole::Primary, NodeState::Active),
            mk_agent(
                r2,
                "agent-2",
                7002,
                ReplicaRole::Follower,
                NodeState::Active,
            ),
            mk_agent(
                r3,
                "agent-3",
                7003,
                ReplicaRole::Follower,
                NodeState::Active,
            ),
        ];
        // Controller promoted r2 at term 2 -> r2 must sort first even before r1's AgentRecord role flips.
        let promoted_group = ReplicaGroupRecord {
            group_id: ReplicaGroupId([9; 16]),
            leader_replica: r2,
            term: AuthorityTerm(2),
            members: vec![r1, r2, r3],
            erasure: None,
            last_promotion_ms: 2000,
            sub_quorum_fail_closed: false,
        };
        let eps = agents_to_endpoints_with_groups(&agents, std::slice::from_ref(&promoted_group));
        assert_eq!(eps[0].node_id, "agent-2");
        assert!(eps[0].is_primary && eps[0].ready);
        assert!(!eps[1].is_primary);
        assert!(!eps[2].is_primary);

        // Under sub_quorum_fail_closed, no endpoint is advertised as Primary.
        let mut subq = promoted_group;
        subq.sub_quorum_fail_closed = true;
        let eps_subq = agents_to_endpoints_with_groups(&agents, &[subq]);
        assert!(eps_subq.iter().all(|ep| !ep.is_primary));
    }
}
