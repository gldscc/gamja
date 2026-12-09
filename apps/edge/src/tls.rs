#![forbid(unsafe_code)]
//! TLS material management for `gamja-edge`:
//! - One-time `rustls` `ring` crypto provider installation before `Server::new()`.
//! - `ArcSwap<UpstreamCertEntry>` holding `(Arc<CertKey>, u64 generation)` for lock-free
//!   mTLS cert rotation with Pingora `peer.group_key = generation` connection-pool isolation.
//! - [`UpstreamCertReloader`] wiring controller-enrolled leaf renewals into the store.
//! - Auto-generated self-signed downstream leaf cert persisted under `/run/gamja/edge-tls`
//!   using workspace `pki` crates and crash-safe `model::fs::atomic_write`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};

use arc_swap::{ArcSwap, ArcSwapOption};
use model::{Error, Result};
use parking_lot::Mutex;
use pingora_core::protocols::tls::CaType;
use pingora_core::utils::tls::{CertKey, WrappedX509, parse_x509};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, cert_not_after_unix_secs,
    generate_keypair_and_pop,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use transport::{BootstrapHandle, TlsReloadCallback};

const MAX_PEM_BYTES: usize = 256 * 1024;

static RING_PROVIDER_INIT: Once = Once::new();

/// Install `rustls::crypto::ring::default_provider()` once before Pingora `Server::new()`.
pub fn install_rustls_ring_provider() {
    RING_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Active upstream mTLS identity paired with its monotonic rotation generation.
///
/// Pingora hashes `HttpPeer::group_key` into the upstream connection pool key, so
/// setting `peer.group_key = entry.generation` forces immediate fresh H2+mTLS
/// connections upon certificate rotation without draining unrelated pools.
#[derive(Clone, Debug)]
pub struct UpstreamCertEntry {
    pub cert_key: Arc<CertKey>,
    pub rustls_client_config: Arc<ClientConfig>,
    pub generation: u64,
}

/// Lock-free hot-swappable upstream mTLS cert store + pinned cluster Root CA.
pub struct UpstreamCertStore {
    active: ArcSwap<UpstreamCertEntry>,
    generation: AtomicU64,
    cluster_ca: Arc<CaType>,
    root_store: Arc<RootCertStore>,
    rotate_lock: Mutex<()>,
}

impl UpstreamCertStore {
    /// Load the initial upstream mTLS cert chain, private key, and cluster Root CA from PEM bytes.
    pub fn from_pem_slices(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8]) -> Result<Self> {
        let cert_key = parse_cert_key_pem(cert_pem, key_pem)?;
        let cluster_ca = parse_ca_pem(ca_pem)?;
        let root_store = Arc::new(pki::tls::parse_root_cert_store(ca_pem)?);
        let rustls_client_config =
            build_upstream_rustls_client_config(Arc::clone(&root_store), cert_pem, key_pem)?;
        Ok(Self {
            active: ArcSwap::from_pointee(UpstreamCertEntry {
                cert_key: Arc::new(cert_key),
                rustls_client_config,
                generation: 1,
            }),
            generation: AtomicU64::new(1),
            cluster_ca,
            root_store,
            rotate_lock: Mutex::new(()),
        })
    }

    /// Lock-free snapshot of the current `(Arc<CertKey>, generation)` pair.
    pub fn current(&self) -> Arc<UpstreamCertEntry> {
        self.active.load_full()
    }

    /// Pinned cluster Root CA list for Pingora `PeerOptions::ca`.
    pub fn cluster_ca(&self) -> Arc<CaType> {
        Arc::clone(&self.cluster_ca)
    }

    /// Current monotonic certificate generation.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Atomically swap in a rotated client certificate/key and bump `generation`.
    ///
    /// On parse, expiry, or key-mismatch error the last valid pair stays active.
    pub fn rotate_from_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<u64> {
        validate_leaf_not_expired(cert_pem, model::time::now_secs())?;
        let cert_key = parse_cert_key_pem(cert_pem, key_pem)?;
        let rustls_client_config =
            build_upstream_rustls_client_config(Arc::clone(&self.root_store), cert_pem, key_pem)?;
        let _order = self.rotate_lock.lock();
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.active.store(Arc::new(UpstreamCertEntry {
            cert_key: Arc::new(cert_key),
            rustls_client_config,
            generation: next_gen,
        }));
        Ok(next_gen)
    }
}

/// Rotation target feeding controller-enrolled `PeerRole::Edge` leaf renewals from `transport`
/// bootstrap into the live [`UpstreamCertStore`] (no static cert files, no polling).
///
/// The cluster Root CA is pinned at install time; a CA rotation fails closed (upstream
/// verification errors) until the edge restarts and re-enrolls.
#[derive(Clone, Default)]
pub struct UpstreamCertReloader {
    target: Arc<ArcSwapOption<UpstreamCertStore>>,
}

impl UpstreamCertReloader {
    /// Create an empty reloader; renewals before [`Self::install`] are picked up by `install`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap rotation callback swapping the renewed leaf into the installed store.
    pub fn callback(&self) -> TlsReloadCallback {
        let target = Arc::clone(&self.target);
        Arc::new(move |cert_pem, key_pem, _ca_pem| {
            if let Some(store) = target.load_full() {
                store.rotate_from_pem(cert_pem, key_pem)?;
            }
            Ok(())
        })
    }

    /// Build the live store from the enrolled bootstrap PKI material. Fails closed when the
    /// active bootstrap mode carries no cluster PKI (direct-agent mode).
    pub fn install(&self, handle: &BootstrapHandle) -> Result<Arc<UpstreamCertStore>> {
        let mat = handle.pki().ok_or_else(|| {
            Error::InvalidArgument(
                "gamja-edge upstream mTLS requires controller enrollment (GAMJA_CONTROLLER)".into(),
            )
        })?;
        self.install_material(&mat.cert_pem, &mat.key_pem, &mat.ca_pem)
    }

    /// Build and publish the live store from one enrolled leaf generation.
    pub fn install_material(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
    ) -> Result<Arc<UpstreamCertStore>> {
        let store = Arc::new(UpstreamCertStore::from_pem_slices(
            cert_pem, key_pem, ca_pem,
        )?);
        self.target.store(Some(Arc::clone(&store)));
        Ok(store)
    }
}

/// Parse PEM certificate chain + PEM private key into Pingora's `CertKey`,
/// verifying that the leaf certificate public key matches the private key.
pub fn parse_cert_key_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertKey> {
    let certs_der: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            Error::InvalidArgument(format!("invalid client certificate PEM: {e}").into())
        })?;
    if certs_der.is_empty() {
        return Err(Error::InvalidArgument(
            "client certificate PEM contains no certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        Error::InvalidArgument(format!("invalid client private key PEM: {e}").into())
    })?;
    let key_secret = key.secret_der().to_vec();
    let certified = CertifiedKey::from_der(
        certs_der.clone(),
        key,
        &rustls::crypto::ring::default_provider(),
    )
    .map_err(|e| Error::InvalidArgument(format!("invalid certificate/key pair: {e}").into()))?;
    certified.keys_match().map_err(|e| {
        Error::InvalidArgument(format!("certificate and private key do not match: {e}").into())
    })?;
    let certs: Vec<Vec<u8>> = certs_der.into_iter().map(|c| c.as_ref().to_vec()).collect();
    Ok(CertKey::new(certs, key_secret))
}

/// Verify that the leaf certificate in `cert_pem` is not expired at `now_unix_secs`.
pub fn validate_leaf_not_expired(cert_pem: &[u8], now_unix_secs: u64) -> Result<()> {
    let leaf = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| Error::InvalidArgument("certificate PEM contains no certificates".into()))?
        .map_err(|e| Error::InvalidArgument(format!("invalid certificate PEM: {e}").into()))?;
    let not_after = cert_not_after_unix_secs(leaf.as_ref())?;
    if now_unix_secs >= not_after {
        return Err(Error::InvalidArgument(
            format!("certificate expired (notAfter={not_after}, now={now_unix_secs})").into(),
        ));
    }
    Ok(())
}

/// Parse PEM Root CA bundle into Pingora's `Arc<CaType>` (`Arc<[WrappedX509]>`).
pub fn parse_ca_pem(ca_pem: &[u8]) -> Result<Arc<CaType>> {
    let certs: Vec<WrappedX509> = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::InvalidArgument(format!("invalid CA certificate PEM: {e}").into()))?
        .into_iter()
        .map(|c| WrappedX509::new(c.as_ref().to_vec(), parse_x509))
        .collect();
    if certs.is_empty() {
        return Err(Error::InvalidArgument(
            "CA certificate PEM contains no certificates".into(),
        ));
    }
    Ok(Arc::from(certs))
}

/// Build a `rustls::ClientConfig` for raw TCP upstream mTLS (`:5432` pgwire / `:6379` kvstore)
/// using the pinned cluster Root CA and the active `PeerRole::Edge` client identity.
pub fn build_upstream_rustls_client_config(
    roots: Arc<RootCertStore>,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ClientConfig>> {
    let certs = pki::tls::parse_cert_chain(cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        Error::InvalidArgument(format!("invalid client private key PEM: {e}").into())
    })?;
    let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::backend_message(format!("rustls client protocol versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| {
            Error::InvalidArgument(format!("invalid upstream mTLS identity: {e}").into())
        })?;
    Ok(Arc::new(cfg))
}

/// ALPN protocol identifier required by PostgreSQL 17 `sslnegotiation=direct` clients.
pub const PG_DIRECT_TLS_ALPN: &[u8] = b"postgresql";

/// Build a `rustls::ServerConfig` for external TCP TLS termination (`:5432` STARTTLS / `:6379`).
pub fn build_downstream_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    build_downstream_rustls_server_config_with_alpn(cert_path, key_path, Vec::new())
}

/// Build a `rustls::ServerConfig` for PostgreSQL 17 direct TLS (`:5432`) that negotiates
/// ALPN `postgresql`.
pub fn build_downstream_pg_direct_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    build_downstream_rustls_server_config_with_alpn(
        cert_path,
        key_path,
        vec![PG_DIRECT_TLS_ALPN.to_vec()],
    )
}

fn build_downstream_rustls_server_config_with_alpn(
    cert_path: &Path,
    key_path: &Path,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    let cert_pem = model::fs::read_bounded(cert_path, MAX_PEM_BYTES)?;
    let key_pem = model::fs::read_bounded(key_path, MAX_PEM_BYTES)?;
    let certs = pki::tls::parse_cert_chain(&cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        Error::InvalidArgument(format!("invalid server private key PEM: {e}").into())
    })?;
    let mut cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::backend_message(format!("rustls server protocol versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            Error::InvalidArgument(format!("invalid downstream TLS certificate/key: {e}").into())
        })?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

/// Resolve downstream TLS `(cert_path, key_path)`, auto-generating and persisting a
/// self-signed ECDSA P-256 certificate under `auto_dir` (default `/run/gamja/edge-tls`)
/// when explicit paths are not configured.
pub fn ensure_downstream_tls_files(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    auto_dir: &Path,
    dns_sans: &[String],
) -> Result<(PathBuf, PathBuf)> {
    match (cert_path, key_path) {
        (Some(c), Some(k)) => {
            let cert_bytes = model::fs::read_bounded(c, MAX_PEM_BYTES)?;
            let key_bytes = model::fs::read_bounded(k, MAX_PEM_BYTES)?;
            let _ = parse_cert_key_pem(&cert_bytes, &key_bytes)?;
            Ok((c.to_path_buf(), k.to_path_buf()))
        }
        (Some(_), None) | (None, Some(_)) => Err(Error::InvalidArgument(
            "both downstream TLS cert and key paths must be set together".into(),
        )),
        (None, None) => {
            let cert_file = auto_dir.join("edge.crt");
            let key_file = auto_dir.join("edge.key");
            if cert_file.exists()
                && key_file.exists()
                && let (Ok(cb), Ok(kb)) = (
                    model::fs::read_bounded(&cert_file, MAX_PEM_BYTES),
                    model::fs::read_bounded(&key_file, MAX_PEM_BYTES),
                )
                && parse_cert_key_pem(&cb, &kb).is_ok()
                && validate_leaf_not_expired(&cb, model::time::now_secs()).is_ok()
            {
                return Ok((cert_file, key_file));
            }
            generate_and_persist_self_signed(&cert_file, &key_file, auto_dir, dns_sans)?;
            Ok((cert_file, key_file))
        }
    }
}

fn generate_and_persist_self_signed(
    cert_file: &Path,
    key_file: &Path,
    auto_dir: &Path,
    extra_dns_sans: &[String],
) -> Result<()> {
    model::fs::private_dir(auto_dir)?;
    let now = model::time::now_secs();
    let (_root_mat, ca) = CaAuthority::generate("edge-selfsigned", now)?;
    let kp = generate_keypair_and_pop(|_| b"gamja-edge-downstream".to_vec())?;

    let mut sans = vec!["localhost".to_string()];
    for s in extra_dns_sans {
        let trimmed = s.trim();
        if !trimmed.is_empty()
            && !sans
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            sans.push(trimmed.to_string());
        }
    }
    let ip_sans = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::GatewayS3,
        node_id: "gamja-edge-local",
        dns_names: &sans,
        ip_addrs: &ip_sans,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    // Write full chain (leaf + local CA) so TLS clients inspecting the chain see the issuer.
    let mut full_chain = leaf.cert_pem;
    if !full_chain.ends_with('\n') {
        full_chain.push('\n');
    }
    full_chain.push_str(ca.cert_pem());

    model::fs::atomic_write(cert_file, full_chain.as_bytes(), Some(0o644))?;
    model::fs::atomic_write(key_file, kp.key_pem.as_bytes(), Some(0o600))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_edge_cert_material(serial: u64, node_id: &str) -> (CaAuthority, String, String) {
        let now = model::time::now_secs();
        let (_mat, ca) = CaAuthority::generate("test-cluster", now).expect("root ca");
        let (cert, key) = issue_edge_cert(&ca, serial, node_id);
        (ca, cert, key)
    }

    fn issue_edge_cert(ca: &CaAuthority, serial: u64, node_id: &str) -> (String, String) {
        let now = model::time::now_secs();
        let kp = generate_keypair_and_pop(|_| b"edge-pop".to_vec()).expect("keypair");
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role: PeerRole::Edge,
                node_id,
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .expect("sign leaf");
        (leaf.cert_pem, kp.key_pem.to_string())
    }

    #[test]
    fn upstream_cert_store_rotates_and_increments_generation() {
        let (ca, cert1, key1) = make_edge_cert_material(10, "edge-0");
        let store = UpstreamCertStore::from_pem_slices(
            cert1.as_bytes(),
            key1.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
        .expect("store");
        assert_eq!(store.generation(), 1);
        let first = store.current();
        assert_eq!(first.generation, 1);

        let (cert2, key2) = issue_edge_cert(&ca, 11, "edge-0");
        let gen2 = store
            .rotate_from_pem(cert2.as_bytes(), key2.as_bytes())
            .expect("rotate");
        assert_eq!(gen2, 2);
        let second = store.current();
        assert_eq!(second.generation, 2);
        assert_ne!(first.cert_key.serial(), second.cert_key.serial());
    }

    #[test]
    fn downstream_auto_tls_persists_and_reuses_cert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (c1, k1) =
            ensure_downstream_tls_files(None, None, dir.path(), &["edge.gamja.local".into()])
                .expect("generate");
        let pem1 = model::fs::read_bounded(&c1, MAX_PEM_BYTES).expect("read cert");
        let (c2, k2) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("reuse");
        assert_eq!(c1, c2);
        assert_eq!(k1, k2);
        let pem2 = model::fs::read_bounded(&c2, MAX_PEM_BYTES).expect("read cert 2");
        assert_eq!(pem1, pem2);
    }

    #[test]
    fn downstream_auto_tls_regenerates_expired_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("edge.crt");
        let key_file = dir.path().join("edge.key");

        let now = model::time::now_secs();
        let past = now.saturating_sub(7200);
        let (_mat, ca) = CaAuthority::generate("expired-ca", past).expect("ca");
        let kp = generate_keypair_and_pop(|_| b"expired".to_vec()).expect("kp");
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial: 99,
                role: PeerRole::Edge,
                node_id: "expired-edge",
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: 60,
                now_unix_secs: past,
            })
            .expect("sign expired");
        model::fs::atomic_write(&cert_file, leaf.cert_pem.as_bytes(), Some(0o644)).expect("write");
        model::fs::atomic_write(&key_file, kp.key_pem.as_bytes(), Some(0o600)).expect("write");

        let (c, k) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("regen");
        let new_cert = model::fs::read_bounded(&c, MAX_PEM_BYTES).expect("read");
        let new_key = model::fs::read_bounded(&k, MAX_PEM_BYTES).expect("read");
        assert_ne!(new_cert, leaf.cert_pem.as_bytes());
        assert!(parse_cert_key_pem(&new_cert, &new_key).is_ok());
        assert!(validate_leaf_not_expired(&new_cert, model::time::now_secs()).is_ok());
    }

    #[test]
    fn downstream_auto_tls_regenerates_mismatched_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("edge.crt");
        let key_file = dir.path().join("edge.key");

        let (ca, cert_a, _key_a) = make_edge_cert_material(21, "edge-a");
        let (_cert_b, key_b) = issue_edge_cert(&ca, 22, "edge-b");
        model::fs::atomic_write(&cert_file, cert_a.as_bytes(), Some(0o644)).expect("write");
        model::fs::atomic_write(&key_file, key_b.as_bytes(), Some(0o600)).expect("write");

        let (c, k) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("regen");
        let new_cert = model::fs::read_bounded(&c, MAX_PEM_BYTES).expect("read");
        let new_key = model::fs::read_bounded(&k, MAX_PEM_BYTES).expect("read");
        assert_ne!(new_cert, cert_a.as_bytes());
        assert!(parse_cert_key_pem(&new_cert, &new_key).is_ok());
    }

    #[test]
    fn upstream_cert_reloader_callback_rotates_and_keeps_last_valid_on_failure() {
        let (ca, cert1, key1) = make_edge_cert_material(30, "edge-0");
        let ca_pem = ca.cert_pem();
        let reloader = UpstreamCertReloader::new();
        let callback = reloader.callback();
        // Renewal before install is a no-op (install reads the current enrolled material).
        callback(cert1.as_bytes(), key1.as_bytes(), ca_pem.as_bytes()).expect("pre-install");
        let store = reloader
            .install_material(cert1.as_bytes(), key1.as_bytes(), ca_pem.as_bytes())
            .expect("install");
        assert_eq!(store.generation(), 1);

        // Torn renewal: new cert with old key must fail and keep gen=1.
        let (cert2, key2) = issue_edge_cert(&ca, 31, "edge-0");
        assert!(callback(cert2.as_bytes(), key1.as_bytes(), ca_pem.as_bytes()).is_err());
        assert_eq!(store.generation(), 1);

        // A complete renewal through the bootstrap callback bumps gen=2.
        callback(cert2.as_bytes(), key2.as_bytes(), ca_pem.as_bytes()).expect("rotate");
        assert_eq!(store.generation(), 2);
        assert_eq!(store.current().generation, 2);
    }
}
