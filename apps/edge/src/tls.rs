#![forbid(unsafe_code)]
//! TLS material management for `gamja-edge`:
//! - One-time `rustls` `ring` crypto provider installation before `Server::new()`.
//! - Upstream cluster mTLS lives in [`crate::upstream_tls`] on the shared
//!   `gateway_kit::http::ClusterTlsSlot` (no edge-local client config).
//! - Auto-generated self-signed downstream leaf cert persisted under `/run/gamja/edge-tls`
//!   using workspace `pki` crates and crash-safe `model::fs::atomic_write`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use model::{Error, Result};
use pingora_core::utils::tls::CertKey;
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, cert_not_after_unix_secs,
    generate_keypair_and_pop,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

const MAX_PEM_BYTES: usize = 256 * 1024;

static RING_PROVIDER_INIT: Once = Once::new();

/// Install `rustls::crypto::ring::default_provider()` once before Pingora `Server::new()`.
pub fn install_rustls_ring_provider() {
    RING_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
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
}
