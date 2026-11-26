use super::{
    MAX_CERT_DNS_SANS, MAX_CERT_IP_SANS, MAX_ECDSA_P256_SIG_LEN, MAX_JOIN_TOKEN_TTL_SECS,
    MAX_JOIN_TOKEN_USES, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, hex16_serde, validate_node_id,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

fn validate_sans(dns_names: &[String], ip_addrs: &[String]) -> Result<()> {
    if dns_names.len() > MAX_CERT_DNS_SANS || ip_addrs.len() > MAX_CERT_IP_SANS {
        return Err(Error::InvalidArgument(
            "certificate SAN count exceeds allowed bound",
        ));
    }
    for dns in dns_names {
        if dns.is_empty()
            || dns.len() > 253
            || dns.starts_with('.')
            || dns.ends_with('.')
            || !dns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid DNS SAN entry"));
        }
    }
    for ip in ip_addrs {
        ip.parse::<IpAddr>()
            .map_err(|_| Error::InvalidArgument("invalid IP SAN entry"))?;
    }
    Ok(())
}

fn validate_pubkey_and_pop(pubkey_sec1: &[u8], pop_signature: &[u8]) -> Result<()> {
    if pubkey_sec1.len() != P256_UNCOMPRESSED_PUBKEY_LEN || pubkey_sec1[0] != 0x04 {
        return Err(Error::InvalidArgument(
            "public key must be a 65-byte uncompressed P-256 SEC1 point",
        ));
    }
    if pop_signature.is_empty() || pop_signature.len() > MAX_ECDSA_P256_SIG_LEN {
        return Err(Error::InvalidArgument(
            "proof-of-possession signature length out of bounds",
        ));
    }
    Ok(())
}

/// First-boot certificate enrollment request submitted over pinned-CA TLS (`POST /v1/ctrl/enroll`).
///
/// The private key never leaves the enrolling node; only the 65-byte uncompressed P-256
/// public key and a proof-of-possession ECDSA signature are transmitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
    #[serde(with = "hex16_serde")]
    pub secret: [u8; 16],
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl EnrollRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] || self.secret == [0; 16] {
            return Err(Error::InvalidArgument(
                "join token ID and secret must be nonzero",
            ));
        }
        validate_node_id(&self.node_id)?;
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Issued certificate bundle returned by `POST /v1/ctrl/enroll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Live mTLS certificate renewal request (`POST /v1/ctrl/renew`).
///
/// The controller binds renewal strictly to the caller's already-authenticated mTLS
/// `(role, node_id)` principal while accepting a fresh locally generated P-256 keypair + PoP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl RenewRequest {
    pub fn validate(&self) -> Result<()> {
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Renewed certificate bundle returned by `POST /v1/ctrl/renew`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Specification for issuing a new one-time or bounded-use `GAMJA_JOIN_TOKEN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSpec {
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    #[serde(default = "default_join_token_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_join_token_max_uses")]
    pub max_uses: u32,
}

const fn default_join_token_ttl_secs() -> u64 {
    3_600
}

const fn default_join_token_max_uses() -> u32 {
    1
}

impl JoinTokenSpec {
    pub fn validate(&self) -> Result<()> {
        if self.ttl_secs == 0 || self.ttl_secs > MAX_JOIN_TOKEN_TTL_SECS {
            return Err(Error::InvalidArgument(
                "join token ttl_secs outside 1..=604800s bound",
            ));
        }
        if self.max_uses == 0 || self.max_uses > MAX_JOIN_TOKEN_USES {
            return Err(Error::InvalidArgument(
                "join token max_uses outside 1..=64 bound",
            ));
        }
        if let Some(hint) = &self.node_hint {
            validate_node_id(hint)?;
        }
        Ok(())
    }
}

/// Non-secret metadata for an issued join token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSummary {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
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

/// Newly issued join token containing the one-time secret string (`gjt1.<id>.<secret>.<pin>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedJoinToken {
    pub token: String,
    pub summary: JoinTokenSummary,
}

/// Request to revoke an existing join token by ID (`POST /v1/ctrl/tokens/revoke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeJoinTokenRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
}

impl RevokeJoinTokenRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] {
            return Err(Error::InvalidArgument("join token ID must be nonzero"));
        }
        Ok(())
    }
}
