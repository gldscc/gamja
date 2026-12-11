//! Cryptographic validation of committed mTLS PKI triplets against a cluster CA pin, role,
//! and effective `node_id`.

use contracts::controller::PeerRole;
use model::crypto::ct_eq_32;
use pki::{cert_expiry_secs, cert_pem_sha256_pin, parse_cert_chain, peer_principal};
use zeroize::Zeroizing;

/// Committed generational PKI bundle read from a workload PKI volume (`current -> gen-<20d>`).
#[derive(Clone, Debug)]
pub struct CommittedPkiBundle {
    pub generation: u64,
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

/// Result of validating a PKI triplet against an expected cluster CA pin, role, and `node_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PkiVerification {
    /// Complete, unexpired, cryptographically consistent identity bound to the expected CA and node.
    Valid,
    /// Triplet is unreadable, corrupt, or cert/key do not match (`load_committed_pki` returns `None`).
    Unusable(String),
    /// Triplet forms a valid keypair (`load_committed_pki` would load it), but it is expired or
    /// bound to a different CA, role, or `node_id`.
    Mismatched(String),
}

/// Validate a PKI triplet (`ca.crt`, `tls.crt`, `tls.key`) against an expected Root CA SHA-256
/// pin, `PeerRole`, and `node_id`.
pub fn verify_pki_identity(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    expected_ca_pin: &[u8; 32],
    expected_role: PeerRole,
    expected_node_id: &str,
) -> PkiVerification {
    if pki::tls::client(ca_pem, cert_pem, key_pem).is_err() {
        return PkiVerification::Unusable(
            "certificate, private key, or CA bundle cannot form a valid mTLS identity".to_owned(),
        );
    }
    let Ok(ca_pin) = cert_pem_sha256_pin(ca_pem) else {
        return PkiVerification::Unusable("CA certificate PEM is invalid".to_owned());
    };
    let Ok(expires_at) = cert_expiry_secs(cert_pem) else {
        return PkiVerification::Unusable("leaf certificate expiry could not be parsed".to_owned());
    };
    let Ok(principal) = peer_principal(cert_pem) else {
        return PkiVerification::Unusable(
            "leaf certificate is missing a valid Gamja SPIFFE principal".to_owned(),
        );
    };

    if !ct_eq_32(&ca_pin, expected_ca_pin) {
        return PkiVerification::Mismatched(
            "committed CA certificate does not match the active cluster CA".to_owned(),
        );
    }
    if !leaf_issued_by_ca(ca_pem, cert_pem) {
        return PkiVerification::Mismatched(
            "leaf certificate authority key identifier does not match the CA".to_owned(),
        );
    }
    if expires_at <= model::time::now_secs() {
        return PkiVerification::Mismatched("leaf certificate is expired".to_owned());
    }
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

/// Check that the leaf certificate's Authority Key Identifier (`2.5.29.35`) matches the CA
/// certificate's Subject Key Identifier (`2.5.29.14`).
pub(crate) fn leaf_issued_by_ca(ca_pem: &[u8], leaf_pem: &[u8]) -> bool {
    let Ok(ca_certs) = parse_cert_chain(ca_pem) else {
        return false;
    };
    let Ok(leaf_certs) = parse_cert_chain(leaf_pem) else {
        return false;
    };
    let (Some(ca_der), Some(leaf_der)) = (ca_certs.first(), leaf_certs.first()) else {
        return false;
    };
    let Some(ca_ski) = extract_cert_ski(ca_der.as_ref()) else {
        return false;
    };
    let Some(leaf_aki) = extract_cert_aki(leaf_der.as_ref()) else {
        return false;
    };
    ca_ski == leaf_aki
}

const OID_EXT_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_EXT_AKI: &[u8] = &[0x55, 0x1d, 0x23];

fn extract_cert_ski(cert_der: &[u8]) -> Option<Vec<u8>> {
    let ext_val = find_x509_extension(cert_der, OID_EXT_SKI)?;
    let (tag, inner, rest) = read_der_tlv(ext_val)?;
    if tag != 0x04 || !rest.is_empty() || inner.is_empty() {
        return None;
    }
    Some(inner.to_vec())
}

fn extract_cert_aki(cert_der: &[u8]) -> Option<Vec<u8>> {
    let ext_val = find_x509_extension(cert_der, OID_EXT_AKI)?;
    let (seq_tag, mut seq_body, rest) = read_der_tlv(ext_val)?;
    if seq_tag != 0x30 || !rest.is_empty() {
        return None;
    }
    while !seq_body.is_empty() {
        let (tag, inner, next) = read_der_tlv(seq_body)?;
        seq_body = next;
        if tag == 0x80 && !inner.is_empty() {
            return Some(inner.to_vec());
        }
    }
    None
}

fn find_x509_extension<'a>(cert_der: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    while !tbs.is_empty() {
        let (tag, inner, next) = read_der_tlv(tbs)?;
        tbs = next;
        if tag == 0xa3 {
            let (exts_tag, mut exts, _) = read_der_tlv(inner)?;
            if exts_tag != 0x30 {
                return None;
            }
            while !exts.is_empty() {
                let (ext_tag, mut ext, next_ext) = read_der_tlv(exts)?;
                exts = next_ext;
                if ext_tag != 0x30 {
                    continue;
                }
                let (oid_tag, ext_oid, rest) = read_der_tlv(ext)?;
                if oid_tag != 0x06 || ext_oid != oid {
                    continue;
                }
                ext = rest;
                let (next_tag, val, rest) = read_der_tlv(ext)?;
                if next_tag == 0x01 {
                    let (oct_tag, oct_val, _) = read_der_tlv(rest)?;
                    return (oct_tag == 0x04).then_some(oct_val);
                }
                return (next_tag == 0x04).then_some(val);
            }
        }
    }
    None
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}
