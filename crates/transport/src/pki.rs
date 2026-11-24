//! Peer certificate identity and SPIFFE URI SAN extraction for mTLS RBAC.
//!
//! Every leaf certificate issued for Gamja cluster mTLS carries a single SPIFFE
//! `uniformResourceIdentifier` (`[6] IMPLICIT IA5String`) Subject Alternative Name:
//! `spiffe://gamja.local/role/<role>/id/<node_id>`.
//!
//! Backward-compatible 16-byte BLAKE3 leaf certificate fingerprints are always
//! computed alongside the parsed SPIFFE principal for Block writer authorization.

use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber, asn1::ObjectIdentifier};
use model::{Error, Result};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Canonical trust-domain prefix for Gamja SPIFFE workload identities.
pub const SPIFFE_TRUST_DOMAIN: &str = "spiffe://gamja.local";

/// Canonical URI prefix preceding `<role>/id/<node_id>`.
pub const SPIFFE_ROLE_PREFIX: &str = "spiffe://gamja.local/role/";

/// Maximum byte length accepted for a SPIFFE `node_id` segment.
pub const MAX_NODE_ID_BYTES: usize = 128;

/// `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// Authenticated cluster workload role encoded in a peer's SPIFFE URI SAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    Agent,
    Controller,
    Console,
    GatewayS3,
    GatewayNfs,
    GatewayRegistry,
    GatewayWebdav,
    CsiNode,
    CsiController,
    CliAdmin,
}

impl PeerRole {
    /// Canonical lowercase SPIFFE path token for this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Controller => "controller",
            Self::Console => "console",
            Self::GatewayS3 => "gateway-s3",
            Self::GatewayNfs => "gateway-nfs",
            Self::GatewayRegistry => "gateway-registry",
            Self::GatewayWebdav => "gateway-webdav",
            Self::CsiNode => "csi-node",
            Self::CsiController => "csi-controller",
            Self::CliAdmin => "cli-admin",
        }
    }

    /// Parse a SPIFFE role token (strict lowercase canonical kebab-case).
    pub fn parse(input: &str) -> Option<Self> {
        match input {
            "agent" => Some(Self::Agent),
            "controller" => Some(Self::Controller),
            "console" => Some(Self::Console),
            "gateway-s3" => Some(Self::GatewayS3),
            "gateway-nfs" => Some(Self::GatewayNfs),
            "gateway-registry" => Some(Self::GatewayRegistry),
            "gateway-webdav" => Some(Self::GatewayWebdav),
            "csi-node" => Some(Self::CsiNode),
            "csi-controller" => Some(Self::CsiController),
            "cli-admin" => Some(Self::CliAdmin),
            _ => None,
        }
    }

    /// Format the canonical SPIFFE URI SAN for this role and node identifier.
    pub fn spiffe_uri(self, node_id: &str) -> Result<String> {
        validate_node_id(node_id)?;
        Ok(format!(
            "{SPIFFE_ROLE_PREFIX}{}/id/{node_id}",
            self.as_str()
        ))
    }
}

impl fmt::Display for PeerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or(Error::InvalidArgument("unknown SPIFFE peer role"))
    }
}

/// Verified mTLS peer identity derived from the leaf X.509v3 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPrincipal {
    /// First 16 bytes of `BLAKE3(leaf_cert_der)`, preserving Block writer identity.
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
}

/// Validate a SPIFFE workload node identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`).
pub fn validate_node_id(node_id: &str) -> Result<()> {
    if node_id.is_empty()
        || node_id.len() > MAX_NODE_ID_BYTES
        || !node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "SPIFFE node_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes",
        ));
    }
    Ok(())
}

/// Parse `spiffe://gamja.local/role/<role>/id/<node_id>` strictly.
pub fn parse_spiffe_uri(uri: &str) -> Result<(PeerRole, String)> {
    let rest = uri
        .strip_prefix(SPIFFE_ROLE_PREFIX)
        .ok_or(Error::Unauthorized)?;
    let (role_str, tail) = rest.split_once("/id/").ok_or(Error::Unauthorized)?;
    if tail.contains('/') || tail.contains('?') || tail.contains('#') {
        return Err(Error::Unauthorized);
    }
    let role = PeerRole::parse(role_str).ok_or(Error::Unauthorized)?;
    validate_node_id(tail).map_err(|_| Error::Unauthorized)?;
    Ok((role, tail.to_owned()))
}

/// Extract a required [`PeerPrincipal`] from a DER-encoded X.509v3 leaf certificate.
/// Fails closed with `Error::Unauthorized` if no valid Gamja SPIFFE URI SAN is present.
pub fn extract_peer_principal(cert_der: &[u8]) -> Result<PeerPrincipal> {
    extract_optional_peer_principal(cert_der)?.ok_or(Error::Unauthorized)
}

/// Extract a required [`PeerPrincipal`] from a PEM-encoded X.509v3 leaf certificate.
pub fn extract_peer_principal_from_pem(cert_pem: &[u8]) -> Result<PeerPrincipal> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid peer certificate PEM"))?;
    extract_peer_principal(cert.as_ref())
}

/// Extract an optional [`PeerPrincipal`] from a DER-encoded X.509v3 certificate.
///
/// - Returns `Ok(None)` if the certificate is valid DER and has NO `spiffe://` URI SAN
///   (supporting legacy bearer-mode mTLS tests).
/// - Returns `Err(Error::Unauthorized)` if the certificate DER is malformed, has an
///   invalid/foreign `spiffe://` URI SAN, or carries duplicate SPIFFE URI SANs.
pub fn extract_optional_peer_principal(cert_der: &[u8]) -> Result<Option<PeerPrincipal>> {
    let fingerprint = crate::tls::writer_id(cert_der);
    let spiffe = parse_cert_spiffe_san(cert_der)?;
    Ok(spiffe.map(|(role, node_id)| PeerPrincipal {
        fingerprint,
        role,
        node_id,
    }))
}

fn parse_cert_spiffe_san(cert_der: &[u8]) -> Result<Option<(PeerRole, String)>> {
    let mut reader = SliceReader::new(cert_der).map_err(|_| Error::Unauthorized)?;
    let cert_header = Header::decode(&mut reader).map_err(|_| Error::Unauthorized)?;
    if cert_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let cert_body = reader
        .read_slice(cert_header.length())
        .map_err(|_| Error::Unauthorized)?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }

    let mut cert_reader = SliceReader::new(cert_body).map_err(|_| Error::Unauthorized)?;
    // TBSCertificate SEQUENCE
    let tbs_header = Header::decode(&mut cert_reader).map_err(|_| Error::Unauthorized)?;
    if tbs_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let tbs_body = cert_reader
        .read_slice(tbs_header.length())
        .map_err(|_| Error::Unauthorized)?;

    let mut tbs = SliceReader::new(tbs_body).map_err(|_| Error::Unauthorized)?;
    // Optional [0] EXPLICIT version
    let first = Header::decode(&mut tbs).map_err(|_| Error::Unauthorized)?;
    if first.tag()
        == (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        })
    {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
        // Next must be serialNumber (INTEGER)
        skip_tlv(&mut tbs, Some(Tag::Integer))?;
    } else if first.tag() == Tag::Integer {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
    } else {
        return Err(Error::Unauthorized);
    }

    // signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE),
    // subjectPublicKeyInfo (SEQUENCE)
    for _ in 0..5 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }

    let mut found: Option<(PeerRole, String)> = None;
    let mut saw_san_ext = false;
    while !tbs.is_finished() {
        let header = Header::decode(&mut tbs).map_err(|_| Error::Unauthorized)?;
        let body = tbs
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        match header.tag() {
            Tag::ContextSpecific {
                constructed: false,
                number,
            } if number == TagNumber(1) || number == TagNumber(2) => {
                // issuerUniqueID [1] / subjectUniqueID [2]
            }
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            } => {
                // [3] EXPLICIT Extensions (SEQUENCE OF Extension)
                let mut ext_wrap = SliceReader::new(body).map_err(|_| Error::Unauthorized)?;
                let seq_hdr = Header::decode(&mut ext_wrap).map_err(|_| Error::Unauthorized)?;
                if seq_hdr.tag() != Tag::Sequence {
                    return Err(Error::Unauthorized);
                }
                let exts_body = ext_wrap
                    .read_slice(seq_hdr.length())
                    .map_err(|_| Error::Unauthorized)?;
                if !ext_wrap.is_finished() {
                    return Err(Error::Unauthorized);
                }
                parse_extensions(exts_body, &mut found, &mut saw_san_ext)?;
            }
            _ => return Err(Error::Unauthorized),
        }
    }

    Ok(found)
}

fn skip_tlv<'a>(reader: &mut SliceReader<'a>, expected: Option<Tag>) -> Result<&'a [u8]> {
    let header = Header::decode(reader).map_err(|_| Error::Unauthorized)?;
    if let Some(tag) = expected
        && header.tag() != tag
    {
        return Err(Error::Unauthorized);
    }
    reader
        .read_slice(header.length())
        .map_err(|_| Error::Unauthorized)
}

fn parse_extensions(
    exts_body: &[u8],
    found: &mut Option<(PeerRole, String)>,
    saw_san_ext: &mut bool,
) -> Result<()> {
    let mut exts = SliceReader::new(exts_body).map_err(|_| Error::Unauthorized)?;
    while !exts.is_finished() {
        let ext_body = skip_tlv(&mut exts, Some(Tag::Sequence))?;
        let mut ext = SliceReader::new(ext_body).map_err(|_| Error::Unauthorized)?;
        let oid = ObjectIdentifier::decode(&mut ext).map_err(|_| Error::Unauthorized)?;

        // Optional critical BOOLEAN, followed by extnValue OCTET STRING.
        let mut next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        if next.tag() == Tag::Boolean {
            ext.read_slice(next.length())
                .map_err(|_| Error::Unauthorized)?;
            next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        }
        if next.tag() != Tag::OctetString {
            return Err(Error::Unauthorized);
        }
        let value = ext
            .read_slice(next.length())
            .map_err(|_| Error::Unauthorized)?;
        if !ext.is_finished() {
            return Err(Error::Unauthorized);
        }

        if oid == OID_SUBJECT_ALT_NAME {
            if *saw_san_ext {
                // RFC 5280 forbids duplicate SAN extensions; fail closed.
                return Err(Error::Unauthorized);
            }
            *saw_san_ext = true;
            parse_san_extension(value, found)?;
        }
    }
    Ok(())
}

fn parse_san_extension(san_der: &[u8], found: &mut Option<(PeerRole, String)>) -> Result<()> {
    let mut reader = SliceReader::new(san_der).map_err(|_| Error::Unauthorized)?;
    let seq_body = skip_tlv(&mut reader, Some(Tag::Sequence))?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut names = SliceReader::new(seq_body).map_err(|_| Error::Unauthorized)?;
    while !names.is_finished() {
        let header = Header::decode(&mut names).map_err(|_| Error::Unauthorized)?;
        let value = names
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        // GeneralName::uniformResourceIdentifier is [6] IMPLICIT IA5String (primitive).
        if header.tag()
            == (Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(6),
            })
        {
            let uri = std::str::from_utf8(value).map_err(|_| Error::Unauthorized)?;
            if uri.starts_with("spiffe://") {
                let parsed = parse_spiffe_uri(uri)?;
                if found.is_some() {
                    // Reject ambiguous multiple SPIFFE identities.
                    return Err(Error::Unauthorized);
                }
                *found = Some(parsed);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_uri_parser_accepts_all_roles_and_rejects_malformed() -> Result<()> {
        for role in [
            PeerRole::Agent,
            PeerRole::Controller,
            PeerRole::Console,
            PeerRole::GatewayS3,
            PeerRole::GatewayNfs,
            PeerRole::GatewayRegistry,
            PeerRole::GatewayWebdav,
            PeerRole::CsiNode,
            PeerRole::CsiController,
            PeerRole::CliAdmin,
        ] {
            let uri = role.spiffe_uri("node-01.zone_a")?;
            let (parsed_role, parsed_id) = parse_spiffe_uri(&uri)?;
            assert_eq!(parsed_role, role);
            assert_eq!(parsed_id, "node-01.zone_a");
        }

        for bad in [
            "spiffe://other.local/role/agent/id/n1",
            "spiffe://gamja.local/role/unknown/id/n1",
            "spiffe://gamja.local/role/agent/id/",
            "spiffe://gamja.local/role/agent/id/a/b",
            "spiffe://gamja.local/role/agent/id/n1?x=1",
            "spiffe://gamja.local/role/agent/id/bad id",
            "https://gamja.local/role/agent/id/n1",
        ] {
            assert!(
                parse_spiffe_uri(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        Ok(())
    }
}
