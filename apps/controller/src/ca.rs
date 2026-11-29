//! Embedded ECDSA P-256 CA state, issued certificate records, and join-token validation.

use contracts::controller::{
    EnrollRequest, JoinTokenSummary, PeerRole, RenewRequest, validate_node_id,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use transport::pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, SignedLeafCert, enroll_pop_message,
    renew_pop_message, verify_join_secret, verify_pop,
};

/// Quorum-replicated Root CA state stored under `ca_state["root"]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaRootRecord {
    pub cluster_id: String,
    pub root_cert_pem: String,
    pub root_key_pkcs8_der: Vec<u8>,
    pub ski: [u8; 20],
    pub ca_sha256_pin: [u8; 32],
    pub next_serial: u64,
}

impl CaRootRecord {
    pub fn authority(&self) -> Result<CaAuthority> {
        CaAuthority::from_parts(
            self.cluster_id.clone(),
            &self.root_cert_pem,
            &self.root_key_pkcs8_der,
        )
    }
}

/// Quorum-replicated metadata for every issued X.509v3 leaf certificate (`issued_certs[serial]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertRecord {
    pub serial: u64,
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
}

/// Quorum-replicated join-token record (`join_tokens[token_id]`).
///
/// Stores ONLY the domain-separated BLAKE3 `secret_hash` — never the plaintext secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenRecord {
    pub token_id: [u8; 16],
    pub secret_hash: [u8; 32],
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    pub created_by: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_uses: u32,
    pub used_count: u32,
    pub revoked: bool,
}

impl JoinTokenRecord {
    pub fn summary(&self) -> JoinTokenSummary {
        JoinTokenSummary {
            token_id: self.token_id,
            role: self.role,
            node_hint: self.node_hint.clone(),
            created_by: self.created_by.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            max_uses: self.max_uses,
            used_count: self.used_count,
            revoked: self.revoked,
        }
    }

    pub fn is_active(&self, now_ms: u64) -> bool {
        !self.revoked && self.used_count < self.max_uses && now_ms < self.expires_at_ms
    }
}

/// Validate a join-token enrollment request against stored token record and PoP signature.
pub fn verify_enrollment_request(
    token_record: &JoinTokenRecord,
    req: &EnrollRequest,
    now_ms: u64,
) -> Result<()> {
    req.validate()?;
    if token_record.token_id != req.token_id {
        return Err(Error::Unauthorized);
    }
    if !verify_join_secret(&token_record.secret_hash, &req.secret) {
        return Err(Error::Unauthorized);
    }
    if token_record.revoked {
        return Err(Error::Unauthorized);
    }
    if now_ms >= token_record.expires_at_ms {
        return Err(Error::Unauthorized);
    }
    if token_record.used_count >= token_record.max_uses {
        return Err(Error::Conflict(
            "join token has already been consumed (one-time replay rejected)".into(),
        ));
    }
    if let Some(hint) = &token_record.node_hint
        && hint != &req.node_id
    {
        return Err(Error::Unauthorized);
    }
    let pop_msg = enroll_pop_message(&req.token_id, &token_record.secret_hash, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;
    Ok(())
}

/// Validate a live mTLS renewal request PoP against the caller's authenticated SPIFFE identity.
pub fn verify_renewal_request(role: PeerRole, node_id: &str, req: &RenewRequest) -> Result<()> {
    req.validate()?;
    validate_node_id(node_id)?;
    let spiffe_uri = role.spiffe_uri(node_id)?;
    let pop_msg = renew_pop_message(&spiffe_uri, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;
    Ok(())
}

/// Parameters for [`sign_workload_leaf`].
pub struct WorkloadLeafSpec<'a> {
    pub serial: u64,
    pub role: PeerRole,
    pub node_id: &'a str,
    pub dns_names: &'a [String],
    pub ip_addrs: &'a [String],
    pub pubkey_sec1: &'a [u8],
    pub now_unix_secs: u64,
}

/// Sign a 30-day leaf certificate from the persisted Root CA state.
pub fn sign_workload_leaf(
    ca: &CaRootRecord,
    spec: &WorkloadLeafSpec<'_>,
) -> Result<(SignedLeafCert, IssuedCertRecord)> {
    let WorkloadLeafSpec {
        serial,
        role,
        node_id,
        dns_names,
        ip_addrs,
        pubkey_sec1,
        now_unix_secs,
    } = *spec;
    let authority = ca.authority()?;
    let parsed_ips = ip_addrs
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .map_err(|_| Error::InvalidArgument("invalid IP SAN"))
        })
        .collect::<Result<Vec<_>>>()?;
    let signed = authority.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names,
        ip_addrs: &parsed_ips,
        pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs,
    })?;
    let record = IssuedCertRecord {
        serial: signed.serial,
        fingerprint: signed.fingerprint,
        role,
        node_id: node_id.to_owned(),
        dns_names: dns_names.to_vec(),
        ip_addrs: ip_addrs.to_vec(),
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
        revoked: false,
    };
    Ok((signed, record))
}
