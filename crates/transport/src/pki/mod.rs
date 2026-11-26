//! Embedded ECDSA P-256 (`SHA256withECDSA`) X.509v3 CA, key-stays-on-node PoP,
//! join-token codec, and SPIFFE URI SAN extraction for mTLS RBAC.
//!
//! Every leaf certificate issued for Gamja cluster mTLS carries:
//! - ECDSA P-256 (`prime256v1`) key and `ecdsa-with-SHA256` signature (compatible with
//!   both Rust `rustls` TLS 1.2/1.3 and Linux `drivers/block/connect.c` TLS 1.2 kTLS),
//! - `BasicConstraints(critical, cA=FALSE)`, `KeyUsage(critical, digitalSignature|keyEncipherment)`,
//!   `ExtendedKeyUsage`, `SKI`, `AKI`, and `SubjectAltName` containing all requested `dNSName`,
//!   `iPAddress` (required by `X509_VERIFY_PARAM_set1_ip_asc`), and the canonical SPIFFE URI:
//!   `spiffe://gamja.local/role/<role>/id/<node_id>`.
//!
//! Backward-compatible 16-byte BLAKE3 leaf certificate fingerprints are always
//! computed alongside the parsed SPIFFE principal for Block writer authorization.

mod ca;
mod token;
mod x509;

#[cfg(test)]
mod tests;

pub use ca::{
    CaAuthority, CaRootMaterial, GeneratedKeypair, LeafCertSpec, SignedLeafCert,
    enroll_pop_message, generate_keypair_and_pop, generate_root_ca, renew_pop_message, verify_pop,
};
pub use contracts::controller::{
    MAX_NODE_ID_BYTES, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, SPIFFE_ROLE_PREFIX,
    SPIFFE_TRUST_DOMAIN, validate_cluster_id, validate_node_id,
};
pub use token::{JoinToken, hash_join_secret, verify_join_secret};
pub use x509::{
    cert_not_after_unix_secs, cert_pem_not_after_unix_secs, extract_peer_principal,
    extract_peer_principal_from_pem, parse_spiffe_uri,
};

use model::{Error, Result};
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default Root CA validity period (10 years).
pub const ROOT_CA_TTL_SECS: u64 = 10 * 365 * 86_400;

/// Default leaf certificate validity period (30 days; auto-renew at 20 days).
pub const LEAF_CERT_TTL_SECS: u64 = 30 * 86_400;

/// Default lead time before expiry to trigger background mTLS renewal (10 days -> renew at day 20).
pub const DEFAULT_RENEW_BEFORE_SECS: u64 = 10 * 86_400;

/// Backdate `notBefore` by 5 minutes to tolerate small clock skew across nodes.
pub const CERT_CLOCK_SKEW_SECS: u64 = 300;

/// Prefix of canonical one-time join tokens: `gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`.
pub const JOIN_TOKEN_PREFIX: &str = "gjt1";

/// Verified mTLS peer identity derived from the leaf X.509v3 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPrincipal {
    /// First 16 bytes of `BLAKE3(leaf_cert_der)`, preserving Block writer identity.
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
}

/// Compute the SHA-256 pin digest of a DER-encoded X.509 certificate.
pub fn cert_sha256_pin(cert_der: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, cert_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Compute the SHA-256 pin digest of the first certificate in a PEM bundle.
pub fn cert_pem_sha256_pin(cert_pem: &[u8]) -> Result<[u8; 32]> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM"))?;
    Ok(cert_sha256_pin(cert.as_ref()))
}

/// Current UNIX timestamp in seconds.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current UNIX timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn encode_hex<const N: usize>(bytes: &[u8; N]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(N * 2);
    for &byte in bytes {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    let raw = input.as_bytes();
    if raw.len() != N * 2 {
        return Err(Error::InvalidArgument(err));
    }
    let mut out = [0u8; N];
    let (pairs, _) = raw.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = nibble(pair[0], err)?;
        let lo = nibble(pair[1], err)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(byte: u8, err: &'static str) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Error::InvalidArgument(err)),
    }
}
