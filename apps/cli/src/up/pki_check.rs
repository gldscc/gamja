//! Cryptographic validation of committed mTLS PKI triplets against a cluster CA pin, role,
//! and effective `node_id`, aligned with `transport::bootstrap::load_committed_pki`.

use super::runner::VolumeInitState;
use contracts::controller::PeerRole;
use model::{Error, Result, crypto::ct_eq_32};
use pki::{cert_not_after_unix_secs, cert_pem_sha256_pin, parse_cert_chain, peer_principal};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

/// Result of validating a PKI triplet against an expected cluster CA pin, role, and `node_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum PkiVerification {
    /// Complete, cryptographically valid, unexpired identity bound to the expected CA and node.
    Valid,
    /// Triplet does not satisfy `transport::bootstrap::load_committed_pki` (the runtime would
    /// return `Ok(None)` and consume a fresh join token to enroll).
    Unusable(String),
    /// Triplet satisfies `transport::bootstrap::load_committed_pki` (the runtime would retain it
    /// and never consume a fresh join token), but it fails cryptographic chain/validity validation,
    /// lacks a valid SPIFFE principal, or is bound to a different CA, role, or `node_id`.
    Mismatched(String),
}

/// Validate a PKI triplet (`ca.crt`, `tls.crt`, `tls.key`) against an expected Root CA SHA-256
/// pin, `PeerRole`, and `node_id`.
///
/// Matches `transport::bootstrap::load_committed_pki` exactly when classifying `Unusable` vs
/// `Mismatched`, and enforces full WebPKI chain + validity verification via
/// `pki::tls::verify_client_cert_chain` for `Valid`.
pub fn verify_pki_identity(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    expected_ca_pin: &[u8; 32],
    expected_role: PeerRole,
    expected_node_id: &str,
) -> PkiVerification {
    // 1. Exact `transport::bootstrap::load_committed_pki` retention criteria.
    //    If any of these fail, the runtime loader returns `Ok(None)` and will enroll via token.
    let Ok(certs) = parse_cert_chain(cert_pem) else {
        return PkiVerification::Unusable("leaf certificate chain PEM is invalid".to_owned());
    };
    let Some(leaf) = certs.first() else {
        return PkiVerification::Unusable("leaf certificate chain is empty".to_owned());
    };
    if cert_not_after_unix_secs(leaf.as_ref()).is_err() {
        return PkiVerification::Unusable("leaf certificate expiry could not be parsed".to_owned());
    }
    if pki::tls::client(ca_pem, cert_pem, key_pem).is_err() {
        return PkiVerification::Unusable(
            "certificate, private key, or CA bundle cannot form a valid mTLS identity".to_owned(),
        );
    }

    // 2. Past this point, `load_committed_pki` WILL return `Ok(Some(_))` and the service runtime
    //    will retain these credentials without consuming a new join token. Any failure below MUST
    //    be reported as `Mismatched` (fail closed) rather than `Unusable`.
    let Ok(ca_pin) = cert_pem_sha256_pin(ca_pem) else {
        return PkiVerification::Mismatched("committed CA certificate PEM is invalid".to_owned());
    };
    if !ct_eq_32(&ca_pin, expected_ca_pin) {
        return PkiVerification::Mismatched(
            "committed CA certificate does not match the active cluster CA".to_owned(),
        );
    }
    if let Err(err) = pki::tls::verify_client_cert_chain(ca_pem, cert_pem, model::time::now_secs())
    {
        return PkiVerification::Mismatched(format!(
            "leaf certificate failed cryptographic chain or validity verification: {err}"
        ));
    }
    let Ok(principal) = peer_principal(cert_pem) else {
        return PkiVerification::Mismatched(
            "leaf certificate is missing a valid Gamja SPIFFE principal".to_owned(),
        );
    };
    if principal.role != expected_role || principal.node_id != expected_node_id {
        return PkiVerification::Mismatched(format!(
            "leaf certificate identity `{}:{}` does not match expected `{}:{}`",
            principal.role.as_str(),
            principal.node_id,
            expected_role.as_str(),
            expected_node_id
        ));
    }
    PkiVerification::Valid
}

/// Validate a workload PKI volume directory directly on disk using the canonical runtime loader
/// (`transport::bootstrap::load_committed_pki`), never exposing private key material.
pub fn verify_committed_pki_dir(
    pki_dir: &Path,
    expected_ca_pin: &[u8; 32],
    expected_role: PeerRole,
    expected_node_id: &str,
) -> Result<PkiVerification> {
    let Some(material) = transport::bootstrap::load_committed_pki(pki_dir)? else {
        return Ok(PkiVerification::Unusable(
            "no committed usable PKI generation".to_owned(),
        ));
    };
    Ok(verify_pki_identity(
        &material.ca_pem,
        &material.cert_pem,
        &material.key_pem,
        expected_ca_pin,
        expected_role,
        expected_node_id,
    ))
}

/// Validate a controller state volume directory read-only on disk without emitting any private key
/// material.
pub fn verify_controller_volume_dir(dir: &Path) -> Result<VolumeInitState> {
    let mut entries = fs::read_dir(dir)?;
    if entries.next().is_none() {
        return Ok(VolumeInitState::Empty);
    }
    let pki_dir = dir.join("pki");
    let seed_path = pki_dir.join("ca-seed.json");
    let seed_ok = fs::symlink_metadata(&seed_path)
        .map(|m| m.file_type().is_file() && m.len() > 0)
        .unwrap_or(false);
    if !seed_ok {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "controller volume is missing non-empty pki/ca-seed.json".to_owned(),
        ));
    }
    let Some(material) = transport::bootstrap::load_committed_pki(&pki_dir)? else {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "controller volume has incomplete or unusable committed PKI generation".to_owned(),
        ));
    };
    if let Err(err) = pki::tls::verify_client_cert_chain(
        &material.ca_pem,
        &material.cert_pem,
        model::time::now_secs(),
    ) {
        return Ok(VolumeInitState::PartialOrCorrupt(format!(
            "controller committed PKI failed chain/validity verification: {err}"
        )));
    }
    let ca_pin = cert_pem_sha256_pin(&material.ca_pem)
        .map_err(|_| Error::InvalidArgument("controller ca.crt PEM is invalid".into()))?;
    Ok(VolumeInitState::Initialized {
        ca_pin: Some(ca_pin),
    })
}
