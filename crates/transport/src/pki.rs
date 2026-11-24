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

pub use contracts::controller::{
    MAX_NODE_ID_BYTES, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, SPIFFE_ROLE_PREFIX,
    SPIFFE_TRUST_DOMAIN, validate_cluster_id, validate_node_id,
};

use constant_time_eq::constant_time_eq_32;
use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber, asn1::ObjectIdentifier};
use model::{Error, Result};
use pem_rfc7468::LineEnding;
use ring::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    },
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{
    fmt,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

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

/// `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

// Canonical DER OID value bytes (without outer tag/length).
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0a];
const OID_EXT_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EXT_AKI: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXT_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Verified mTLS peer identity derived from the leaf X.509v3 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPrincipal {
    /// First 16 bytes of `BLAKE3(leaf_cert_der)`, preserving Block writer identity.
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
}

/// Generated embedded ECDSA P-256 Root CA material persisted in controller quorum state.
#[derive(Clone)]
pub struct CaRootMaterial {
    pub cluster_id: String,
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub key_pem: Zeroizing<String>,
    pub ski: [u8; 20],
    pub sha256_pin: [u8; 32],
}

impl fmt::Debug for CaRootMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaRootMaterial")
            .field("cluster_id", &self.cluster_id)
            .field("sha256_pin", &encode_hex(&self.sha256_pin))
            .finish_non_exhaustive()
    }
}

/// Loaded ECDSA P-256 Root CA signer capable of issuing X.509v3 leaf certificates.
pub struct CaAuthority {
    cluster_id: String,
    cert_pem: String,
    cert_der: Vec<u8>,
    issuer_dn_der: Vec<u8>,
    ski: [u8; 20],
    sha256_pin: [u8; 32],
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl CaAuthority {
    /// Generate a fresh self-signed ECDSA P-256 X.509v3 Root CA (10-year TTL, `pathLen=0`).
    pub fn generate(cluster_id: &str, now_unix_secs: u64) -> Result<(CaRootMaterial, Self)> {
        let material = generate_root_ca(cluster_id, now_unix_secs)?;
        let authority = Self::from_parts(
            material.cluster_id.clone(),
            &material.cert_pem,
            &material.key_pkcs8_der,
        )?;
        Ok((material, authority))
    }

    /// Reconstruct a CA signer from persisted quorum state (`cluster_id`, `cert_pem`, `key_pkcs8_der`).
    pub fn from_parts(cluster_id: String, cert_pem: &str, key_pkcs8_der: &[u8]) -> Result<Self> {
        validate_cluster_id(&cluster_id)?;
        let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|_| Error::InvalidArgument("invalid Root CA certificate PEM"))?;
        let cert_der = cert.as_ref().to_vec();
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_pkcs8_der, &rng)
                .map_err(|_| Error::InvalidArgument("invalid Root CA PKCS#8 P-256 private key"))?;
        let ski = compute_ski(key_pair.public_key().as_ref());
        let sha256_pin = cert_sha256_pin(&cert_der);
        let issuer_dn_der = extract_subject_dn_der(&cert_der)?;
        Ok(Self {
            cluster_id,
            cert_pem: cert_pem.to_owned(),
            cert_der,
            issuer_dn_der,
            ski,
            sha256_pin,
            key_pair,
            rng,
        })
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn ski(&self) -> [u8; 20] {
        self.ski
    }

    pub fn sha256_pin(&self) -> [u8; 32] {
        self.sha256_pin
    }

    /// Issue an X.509v3 leaf certificate for a locally generated P-256 public key.
    pub fn sign_leaf(&self, spec: &LeafCertSpec<'_>) -> Result<SignedLeafCert> {
        if spec.serial == 0 {
            return Err(Error::InvalidArgument(
                "certificate serial number must be nonzero",
            ));
        }
        if spec.ttl_secs == 0 {
            return Err(Error::InvalidArgument(
                "certificate TTL must be greater than zero",
            ));
        }
        validate_node_id(spec.node_id)?;
        validate_sec1_pubkey(spec.pubkey_sec1)?;

        let not_before = spec.now_unix_secs.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let not_after = spec
            .now_unix_secs
            .checked_add(spec.ttl_secs)
            .ok_or(Error::InvalidArgument("certificate expiry overflow"))?;
        let spiffe_uri = spec.role.spiffe_uri(spec.node_id)?;
        let cn = format!("{}:{}", spec.role.as_str(), spec.node_id);
        let subject_dn_der = encode_dn("Gamja", &cn);
        let leaf_ski = compute_ski(spec.pubkey_sec1);

        let mut extensions = Vec::new();
        // 1. BasicConstraints (critical, cA=FALSE -> empty SEQUENCE).
        extensions.push(encode_extension(
            OID_EXT_BASIC_CONSTRAINTS,
            true,
            &der_seq(&[]),
        ));
        // 2. KeyUsage (critical, digitalSignature | keyEncipherment).
        // bit 0 (0x80) | bit 2 (0x20) = 0xa0, 5 trailing unused bits.
        extensions.push(encode_extension(
            OID_EXT_KEY_USAGE,
            true,
            &der_bit_string(5, &[0xa0]),
        ));
        // 3. ExtendedKeyUsage (serverAuth + clientAuth for Agent/Controller, clientAuth otherwise).
        let mut eku_inner = Vec::new();
        if spec.role.needs_server_auth() {
            eku_inner.extend_from_slice(&der_oid(OID_KP_SERVER_AUTH));
        }
        eku_inner.extend_from_slice(&der_oid(OID_KP_CLIENT_AUTH));
        extensions.push(encode_extension(OID_EXT_EKU, false, &der_seq(&eku_inner)));
        // 4. SubjectKeyIdentifier.
        extensions.push(encode_extension(
            OID_EXT_SKI,
            false,
            &der_octet_string(&leaf_ski),
        ));
        // 5. AuthorityKeyIdentifier ([0] IMPLICIT keyIdentifier).
        let aki_inner = der_tlv(0x80, &self.ski);
        extensions.push(encode_extension(OID_EXT_AKI, false, &der_seq(&aki_inner)));
        // 6. SubjectAltName: dNSName [2], iPAddress [7], uniformResourceIdentifier [6].
        let san_value = encode_san_extension(spec.dns_names, spec.ip_addrs, &spiffe_uri)?;
        extensions.push(encode_extension(OID_EXT_SAN, false, &san_value));

        let tbs_der = encode_tbs_certificate(
            spec.serial,
            &self.issuer_dn_der,
            not_before,
            not_after,
            &subject_dn_der,
            spec.pubkey_sec1,
            &extensions,
        )?;
        let sig = self
            .key_pair
            .sign(&self.rng, &tbs_der)
            .map_err(|_| Error::Backend(Box::new(std::io::Error::other("ECDSA signing failed"))))?;
        let cert_der = encode_signed_certificate(&tbs_der, sig.as_ref());
        let cert_pem = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
            .map_err(|_| Error::InvalidArgument("failed to encode leaf certificate PEM"))?;
        let fingerprint = crate::tls::writer_id(&cert_der);

        Ok(SignedLeafCert {
            cert_pem,
            cert_der,
            serial: spec.serial,
            fingerprint,
            issued_at_ms: spec.now_unix_secs.saturating_mul(1_000),
            expires_at_ms: not_after.saturating_mul(1_000),
        })
    }
}

/// Parameters for signing an X.509v3 leaf certificate.
#[derive(Clone, Debug)]
pub struct LeafCertSpec<'a> {
    pub serial: u64,
    pub role: PeerRole,
    pub node_id: &'a str,
    pub dns_names: &'a [String],
    pub ip_addrs: &'a [IpAddr],
    pub pubkey_sec1: &'a [u8],
    pub ttl_secs: u64,
    pub now_unix_secs: u64,
}

/// Signed leaf certificate returned by [`CaAuthority::sign_leaf`].
#[derive(Clone, Debug)]
pub struct SignedLeafCert {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub serial: u64,
    pub fingerprint: [u8; 16],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Locally generated ECDSA P-256 keypair and PoP signature; private key stays on the node.
pub struct GeneratedKeypair {
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub key_pem: Zeroizing<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("pubkey_len", &self.pubkey_sec1.len())
            .field("pop_sig_len", &self.pop_signature.len())
            .finish_non_exhaustive()
    }
}

/// Parsed `GAMJA_JOIN_TOKEN` (`gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`).
#[derive(Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub token_id: [u8; 16],
    pub secret: [u8; 16],
    pub ca_sha256_pin: [u8; 32],
}

impl Drop for JoinToken {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinToken")
            .field("token_id", &encode_hex(&self.token_id))
            .field("ca_sha256_pin", &encode_hex(&self.ca_sha256_pin))
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl JoinToken {
    /// Generate a fresh CSPRNG join token bound to `ca_sha256_pin`.
    pub fn generate(ca_sha256_pin: [u8; 32]) -> Result<Self> {
        if ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument("CA SHA-256 pin must be nonzero"));
        }
        let mut token_id = [0u8; 16];
        let mut secret = [0u8; 16];
        fill_nonzero_random(&mut token_id)?;
        fill_nonzero_random(&mut secret)?;
        Ok(Self {
            token_id,
            secret,
            ca_sha256_pin,
        })
    }

    /// Encode as `gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`.
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{JOIN_TOKEN_PREFIX}.{}.{}.{}",
            encode_hex(&self.token_id),
            encode_hex(&self.secret),
            encode_hex(&self.ca_sha256_pin),
        ))
    }

    /// Strictly parse a `gjt1.<token_id>.<secret>.<ca_sha256_pin>` token string.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('.');
        let prefix = parts
            .next()
            .ok_or(Error::InvalidArgument("empty join token"))?;
        if prefix != JOIN_TOKEN_PREFIX {
            return Err(Error::InvalidArgument("join token must begin with 'gjt1.'"));
        }
        let id_hex = parts
            .next()
            .ok_or(Error::InvalidArgument("join token missing token_id"))?;
        let secret_hex = parts
            .next()
            .ok_or(Error::InvalidArgument("join token missing secret"))?;
        let pin_hex = parts
            .next()
            .ok_or(Error::InvalidArgument("join token missing ca_sha256_pin"))?;
        if parts.next().is_some() {
            return Err(Error::InvalidArgument(
                "join token has unexpected trailing fields",
            ));
        }
        let token_id = decode_hex::<16>(id_hex, "join token_id must be 32 lowercase hex digits")?;
        let secret = decode_hex::<16>(secret_hex, "join secret must be 32 lowercase hex digits")?;
        let ca_sha256_pin = decode_hex::<32>(
            pin_hex,
            "join ca_sha256_pin must be 64 lowercase hex digits",
        )?;
        if token_id == [0; 16] || secret == [0; 16] || ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument(
                "join token components must all be nonzero",
            ));
        }
        Ok(Self {
            token_id,
            secret,
            ca_sha256_pin,
        })
    }

    /// Compute the domain-separated BLAKE3 hash of this token's secret.
    pub fn secret_hash(&self) -> [u8; 32] {
        hash_join_secret(&self.secret)
    }
}

/// Generate a fresh self-signed ECDSA P-256 X.509v3 Root CA (`BasicConstraints(cA=TRUE, pathLen=0)`,
/// `KeyUsage(keyCertSign|cRLSign)`, `SKI`, 10-year TTL).
pub fn generate_root_ca(cluster_id: &str, now_unix_secs: u64) -> Result<CaRootMaterial> {
    validate_cluster_id(cluster_id)?;
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("P-256 keygen failed"))))?;
    let key_pkcs8_der = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("P-256 key parse failed"))))?;
    let pubkey_sec1 = key_pair.public_key().as_ref();
    validate_sec1_pubkey(pubkey_sec1)?;

    let ski = compute_ski(pubkey_sec1);
    let dn_der = encode_dn("Gamja", &format!("gamja-root-ca-{cluster_id}"));
    let not_before = now_unix_secs.saturating_sub(CERT_CLOCK_SKEW_SECS);
    let not_after = now_unix_secs
        .checked_add(ROOT_CA_TTL_SECS)
        .ok_or(Error::InvalidArgument("Root CA expiry overflow"))?;

    let mut extensions = Vec::new();
    // BasicConstraints(critical, cA=TRUE, pathLen=0).
    let mut bc_inner = Vec::new();
    bc_inner.extend_from_slice(&[0x01, 0x01, 0xff]); // BOOLEAN TRUE
    bc_inner.extend_from_slice(&der_uint_u64(0)); // pathLenConstraint = 0
    extensions.push(encode_extension(
        OID_EXT_BASIC_CONSTRAINTS,
        true,
        &der_seq(&bc_inner),
    ));
    // KeyUsage(critical, keyCertSign (bit 5) | cRLSign (bit 6) = 0x06, 1 unused bit).
    extensions.push(encode_extension(
        OID_EXT_KEY_USAGE,
        true,
        &der_bit_string(1, &[0x06]),
    ));
    // SubjectKeyIdentifier (20-byte truncated SHA-256 of uncompressed public key).
    extensions.push(encode_extension(
        OID_EXT_SKI,
        false,
        &der_octet_string(&ski),
    ));

    let tbs_der = encode_tbs_certificate(
        1,
        &dn_der,
        not_before,
        not_after,
        &dn_der,
        pubkey_sec1,
        &extensions,
    )?;
    let sig = key_pair
        .sign(&rng, &tbs_der)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("Root CA signing failed"))))?;
    let cert_der = encode_signed_certificate(&tbs_der, sig.as_ref());
    let cert_pem = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
        .map_err(|_| Error::InvalidArgument("failed to encode Root CA PEM"))?;
    let key_pem = Zeroizing::new(
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &key_pkcs8_der)
            .map_err(|_| Error::InvalidArgument("failed to encode Root CA key PEM"))?,
    );
    let sha256_pin = cert_sha256_pin(&cert_der);

    Ok(CaRootMaterial {
        cluster_id: cluster_id.to_owned(),
        cert_pem,
        cert_der,
        key_pkcs8_der,
        key_pem,
        ski,
        sha256_pin,
    })
}

/// Generate a local ECDSA P-256 keypair and sign a Proof-of-Possession message built from the
/// newly generated uncompressed SEC1 public key. Private key never leaves the caller.
pub fn generate_keypair_and_pop(
    build_pop_message: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<GeneratedKeypair> {
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("P-256 keygen failed"))))?;
    let key_pkcs8_der = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("P-256 key parse failed"))))?;
    let pubkey_sec1 = key_pair.public_key().as_ref().to_vec();
    validate_sec1_pubkey(&pubkey_sec1)?;

    let pop_msg = build_pop_message(&pubkey_sec1);
    let sig = key_pair
        .sign(&rng, &pop_msg)
        .map_err(|_| Error::Backend(Box::new(std::io::Error::other("PoP signing failed"))))?;
    let key_pem = Zeroizing::new(
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &key_pkcs8_der)
            .map_err(|_| Error::InvalidArgument("failed to encode private key PEM"))?,
    );
    Ok(GeneratedKeypair {
        key_pkcs8_der,
        key_pem,
        pubkey_sec1,
        pop_signature: sig.as_ref().to_vec(),
    })
}

/// Canonical enrollment PoP transcript: `"gamja-enroll-pop-v1" || token_id || secret_hash || pubkey`.
pub fn enroll_pop_message(
    token_id: &[u8; 16],
    secret_hash: &[u8; 32],
    pubkey_sec1: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(19 + 16 + 32 + pubkey_sec1.len());
    msg.extend_from_slice(b"gamja-enroll-pop-v1");
    msg.extend_from_slice(token_id);
    msg.extend_from_slice(secret_hash);
    msg.extend_from_slice(pubkey_sec1);
    msg
}

/// Canonical renewal PoP transcript: `"gamja-renew-pop-v1" || spiffe_uri || pubkey`.
pub fn renew_pop_message(spiffe_uri: &str, pubkey_sec1: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(18 + spiffe_uri.len() + pubkey_sec1.len());
    msg.extend_from_slice(b"gamja-renew-pop-v1");
    msg.extend_from_slice(spiffe_uri.as_bytes());
    msg.extend_from_slice(pubkey_sec1);
    msg
}

/// Verify an ECDSA P-256 Proof-of-Possession signature against an uncompressed SEC1 public key.
pub fn verify_pop(pubkey_sec1: &[u8], pop_message: &[u8], pop_signature: &[u8]) -> Result<()> {
    validate_sec1_pubkey(pubkey_sec1)?;
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pubkey_sec1);
    verifier
        .verify(pop_message, pop_signature)
        .map_err(|_| Error::Unauthorized)
}

/// Domain-separated BLAKE3 hash of a 16-byte join-token secret.
pub fn hash_join_secret(secret: &[u8; 16]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja-join-secret-v1");
    hasher.update(secret);
    *hasher.finalize().as_bytes()
}

/// Constant-time verification of a candidate join-token secret against its stored BLAKE3 hash.
pub fn verify_join_secret(expected_hash: &[u8; 32], candidate_secret: &[u8; 16]) -> bool {
    let candidate_hash = hash_join_secret(candidate_secret);
    constant_time_eq_32(expected_hash, &candidate_hash)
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

/// Extract `notAfter` UNIX timestamp (in seconds) from a DER-encoded X.509 certificate.
pub fn cert_not_after_unix_secs(cert_der: &[u8]) -> Result<u64> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let validity_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let mut val = SliceReader::new(validity_body).map_err(|_| Error::Unauthorized)?;
    // skip notBefore
    skip_tlv(&mut val, None)?;
    // read notAfter
    let hdr = Header::decode(&mut val).map_err(|_| Error::Unauthorized)?;
    let raw = val
        .read_slice(hdr.length())
        .map_err(|_| Error::Unauthorized)?;
    parse_asn1_time(hdr.tag(), raw)
}

/// Extract `notAfter` UNIX timestamp (in seconds) from a PEM-encoded X.509 certificate.
pub fn cert_pem_not_after_unix_secs(cert_pem: &[u8]) -> Result<u64> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM"))?;
    cert_not_after_unix_secs(cert.as_ref())
}

// ---------------------------------------------------------------------------
// Internal ASN.1 / DER encoding & parsing helpers
// ---------------------------------------------------------------------------

fn validate_sec1_pubkey(pubkey_sec1: &[u8]) -> Result<()> {
    if pubkey_sec1.len() != P256_UNCOMPRESSED_PUBKEY_LEN || pubkey_sec1[0] != 0x04 {
        return Err(Error::InvalidArgument(
            "expected 65-byte uncompressed SEC1 P-256 public key",
        ));
    }
    Ok(())
}

fn compute_ski(pubkey_sec1: &[u8]) -> [u8; 20] {
    let hash = digest(&SHA256, pubkey_sec1);
    let mut ski = [0u8; 20];
    ski.copy_from_slice(&hash.as_ref()[..20]);
    ski
}

fn fill_nonzero_random<const N: usize>(buf: &mut [u8; N]) -> Result<()> {
    for _ in 0..8 {
        getrandom::fill(buf)
            .map_err(|_| Error::Backend(Box::new(std::io::Error::other("CSPRNG failed"))))?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(());
        }
    }
    Err(Error::Backend(Box::new(std::io::Error::other(
        "CSPRNG produced all zeros",
    ))))
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_uint_u64(value: u64) -> Vec<u8> {
    let raw = value.to_be_bytes();
    let first_nonzero = raw.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &raw[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn encode_dn(org: &str, cn: &str) -> Vec<u8> {
    let mut org_atv = der_oid(OID_ORG);
    org_atv.extend_from_slice(&der_utf8_string(org));
    let org_rdn = der_set(&der_seq(&org_atv));

    let mut cn_atv = der_oid(OID_CN);
    cn_atv.extend_from_slice(&der_utf8_string(cn));
    let cn_rdn = der_set(&der_seq(&cn_atv));

    let mut dn = Vec::with_capacity(org_rdn.len() + cn_rdn.len());
    dn.extend_from_slice(&org_rdn);
    dn.extend_from_slice(&cn_rdn);
    der_seq(&dn)
}

fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // BOOLEAN TRUE
    }
    body.extend_from_slice(&der_octet_string(value_der));
    der_seq(&body)
}

fn encode_san_extension(
    dns_names: &[String],
    ip_addrs: &[IpAddr],
    spiffe_uri: &str,
) -> Result<Vec<u8>> {
    let mut inner = Vec::new();
    let mut seen_dns = Vec::with_capacity(dns_names.len());
    for dns in dns_names {
        if dns.is_empty()
            || dns.len() > 253
            || !dns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid DNS SAN entry"));
        }
        if !seen_dns.contains(dns) {
            // dNSName [2] IMPLICIT IA5String
            inner.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
            seen_dns.push(dns.clone());
        }
    }
    let mut seen_ips = Vec::with_capacity(ip_addrs.len());
    for &ip in ip_addrs {
        if !seen_ips.contains(&ip) {
            // iPAddress [7] IMPLICIT OCTET STRING
            match ip {
                IpAddr::V4(v4) => inner.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => inner.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
            seen_ips.push(ip);
        }
    }
    // uniformResourceIdentifier [6] IMPLICIT IA5String
    inner.extend_from_slice(&der_tlv(0x86, spiffe_uri.as_bytes()));
    Ok(der_seq(&inner))
}

fn encode_spki_p256(pubkey_sec1: &[u8]) -> Vec<u8> {
    let mut alg = der_oid(OID_EC_PUBLIC_KEY);
    alg.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut body = der_seq(&alg);
    body.extend_from_slice(&der_bit_string(0, pubkey_sec1));
    der_seq(&body)
}

fn encode_ecdsa_sha256_alg_id() -> Vec<u8> {
    // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA256.
    der_seq(&der_oid(OID_ECDSA_SHA256))
}

fn encode_tbs_certificate(
    serial: u64,
    issuer_dn_der: &[u8],
    not_before_unix: u64,
    not_after_unix: u64,
    subject_dn_der: &[u8],
    pubkey_sec1: &[u8],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut tbs = Vec::with_capacity(512);
    // version [0] EXPLICIT INTEGER v3(2)
    tbs.extend_from_slice(&der_tlv(0xa0, &der_uint_u64(2)));
    // serialNumber
    tbs.extend_from_slice(&der_uint_u64(serial));
    // signature AlgorithmIdentifier
    tbs.extend_from_slice(&encode_ecdsa_sha256_alg_id());
    // issuer Name
    tbs.extend_from_slice(issuer_dn_der);
    // validity SEQUENCE { notBefore, notAfter }
    let mut validity = encode_asn1_time(not_before_unix)?;
    validity.extend_from_slice(&encode_asn1_time(not_after_unix)?);
    tbs.extend_from_slice(&der_seq(&validity));
    // subject Name
    tbs.extend_from_slice(subject_dn_der);
    // subjectPublicKeyInfo
    tbs.extend_from_slice(&encode_spki_p256(pubkey_sec1));
    // extensions [3] EXPLICIT SEQUENCE OF Extension
    if !extensions.is_empty() {
        let mut exts_body = Vec::new();
        for ext in extensions {
            exts_body.extend_from_slice(ext);
        }
        tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&exts_body)));
    }
    Ok(der_seq(&tbs))
}

fn encode_signed_certificate(tbs_der: &[u8], signature_der: &[u8]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(tbs_der.len() + signature_der.len() + 32);
    cert.extend_from_slice(tbs_der);
    cert.extend_from_slice(&encode_ecdsa_sha256_alg_id());
    cert.extend_from_slice(&der_bit_string(0, signature_der));
    der_seq(&cert)
}

/// Convert UNIX seconds to UTC `(year, month, day, hour, minute, second)` (Howard Hinnant algorithm).
fn unix_secs_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, second)
}

/// Inverse of `unix_secs_to_utc`: UTC `(year, month, day, hour, minute, second)` -> UNIX seconds.
fn utc_to_unix_secs(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Result<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
        || year < 1970
    {
        return Err(Error::InvalidArgument("invalid ASN.1 UTC timestamp"));
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return Err(Error::InvalidArgument("timestamp precedes UNIX epoch"));
    }
    Ok((days as u64) * 86_400 + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

fn encode_asn1_time(unix_secs: u64) -> Result<Vec<u8>> {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(unix_secs);
    if (1950..=2049).contains(&year) {
        // RFC 5280 §4.1.2.5.1: UTCTime YYMMDDHHMMSSZ (tag 0x17)
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, s.as_bytes()))
    } else if (2050..=9999).contains(&year) {
        // RFC 5280 §4.1.2.5.2: GeneralizedTime YYYYMMDDHHMMSSZ (tag 0x18)
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, s.as_bytes()))
    } else {
        Err(Error::InvalidArgument(
            "certificate timestamp outside X.509 range",
        ))
    }
}

fn parse_asn1_time(tag: Tag, raw: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Unauthorized)?;
    let parse_u32 = |s: &str| s.parse::<u32>().map_err(|_| Error::Unauthorized);
    if tag == Tag::UtcTime && text.len() == 13 && text.ends_with('Z') {
        let yy = i64::from(parse_u32(&text[0..2])?);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month = parse_u32(&text[2..4])?;
        let day = parse_u32(&text[4..6])?;
        let hour = parse_u32(&text[6..8])?;
        let min = parse_u32(&text[8..10])?;
        let sec = parse_u32(&text[10..12])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else if tag == Tag::GeneralizedTime && text.len() == 15 && text.ends_with('Z') {
        let year = i64::from(parse_u32(&text[0..4])?);
        let month = parse_u32(&text[4..6])?;
        let day = parse_u32(&text[6..8])?;
        let hour = parse_u32(&text[8..10])?;
        let min = parse_u32(&text[10..12])?;
        let sec = parse_u32(&text[12..14])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else {
        Err(Error::Unauthorized)
    }
}

fn tbs_reader(cert_der: &[u8]) -> Result<SliceReader<'_>> {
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
    let tbs_header = Header::decode(&mut cert_reader).map_err(|_| Error::Unauthorized)?;
    if tbs_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let tbs_body = cert_reader
        .read_slice(tbs_header.length())
        .map_err(|_| Error::Unauthorized)?;
    SliceReader::new(tbs_body).map_err(|_| Error::Unauthorized)
}

fn skip_version_and_serial(tbs: &mut SliceReader<'_>) -> Result<()> {
    let first = Header::decode(tbs).map_err(|_| Error::Unauthorized)?;
    if first.tag()
        == (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        })
    {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
        skip_tlv(tbs, Some(Tag::Integer))?;
    } else if first.tag() == Tag::Integer {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
    } else {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn extract_subject_dn_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer, validity
    for _ in 0..3 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }
    let subject_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    Ok(der_seq(subject_body))
}

fn parse_cert_spiffe_san(cert_der: &[u8]) -> Result<Option<(PeerRole, String)>> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{ServerName, UnixTime};
    use std::{net::Ipv4Addr, process::Command};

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

    #[test]
    fn embedded_p256_ca_signs_valid_x509v3_certs_for_webpki_rustls_and_openssl() -> Result<()> {
        let now = unix_now_secs();
        let (ca_mat, ca) = CaAuthority::generate("cluster-test-01", now)?;
        assert_eq!(
            cert_pem_sha256_pin(ca_mat.cert_pem.as_bytes())?,
            ca.sha256_pin()
        );

        // Generate keypair + PoP locally (key never leaves node).
        let token = JoinToken::generate(ca.sha256_pin())?;
        let token_str = token.encode();
        let parsed = JoinToken::parse(&token_str)?;
        assert_eq!(parsed.token_id, token.token_id);
        assert_eq!(parsed.ca_sha256_pin, ca.sha256_pin());
        assert!(verify_join_secret(&token.secret_hash(), &parsed.secret));
        assert!(!verify_join_secret(&token.secret_hash(), &[0xff; 16]));

        let secret_hash = token.secret_hash();
        let kp =
            generate_keypair_and_pop(|pk| enroll_pop_message(&token.token_id, &secret_hash, pk))?;
        let pop_msg = enroll_pop_message(&token.token_id, &secret_hash, &kp.pubkey_sec1);
        verify_pop(&kp.pubkey_sec1, &pop_msg, &kp.pop_signature)?;
        // Wrong PoP message fails closed.
        let mut bad_msg = pop_msg.clone();
        bad_msg[0] ^= 0xff;
        assert!(matches!(
            verify_pop(&kp.pubkey_sec1, &bad_msg, &kp.pop_signature),
            Err(Error::Unauthorized)
        ));

        let dns = vec!["gamja-agent-1.local".to_owned(), "localhost".to_owned()];
        let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Agent,
            node_id: "agent-01",
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;

        // Extract SPIFFE principal and expiry.
        let principal = extract_peer_principal(&leaf.cert_der)?;
        assert_eq!(principal.role, PeerRole::Agent);
        assert_eq!(principal.node_id, "agent-01");
        assert_eq!(principal.fingerprint, leaf.fingerprint);
        assert_eq!(
            cert_not_after_unix_secs(&leaf.cert_der)?,
            now + LEAF_CERT_TTL_SECS
        );

        // Verify with rustls-webpki (serverAuth + clientAuth + DNS + IP SAN).
        let ca_der = CertificateDer::from(ca.cert_der().to_vec());
        let anchor = webpki::anchor_from_trusted_cert(&ca_der)
            .map_err(|_| Error::Corruption("webpki failed to parse Root CA anchor".into()))?;
        let leaf_der = CertificateDer::from(leaf.cert_der.clone());
        let ee = webpki::EndEntityCert::try_from(&leaf_der)
            .map_err(|_| Error::Corruption("webpki failed to parse leaf cert".into()))?;
        let check_time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            &[],
            check_time,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| Error::Corruption(format!("webpki serverAuth failed: {e:?}")))?;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            check_time,
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| Error::Corruption(format!("webpki clientAuth failed: {e:?}")))?;

        let dns_name = ServerName::try_from("gamja-agent-1.local").unwrap();
        ee.verify_is_valid_for_subject_name(&dns_name)
            .map_err(|e| Error::Corruption(format!("DNS SAN failed: {e:?}")))?;
        let ip_name = ServerName::try_from("127.0.0.1").unwrap();
        ee.verify_is_valid_for_subject_name(&ip_name)
            .map_err(|e| Error::Corruption(format!("IP SAN failed: {e:?}")))?;

        // Verify rustls server & client TLS configs accept our generated PEMs cleanly.
        let _server_tls = crate::tls::server(
            leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
        )?;
        let _client_tls = crate::tls::client(
            ca.cert_pem().as_bytes(),
            leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
        )?;

        // Verify with OpenSSL CLI if installed (both macOS & m1pro-ci Linux have openssl).
        if Command::new("openssl").arg("version").output().is_ok() {
            let dir = tempfile::tempdir()?;
            let ca_path = dir.path().join("ca.crt");
            let leaf_path = dir.path().join("leaf.crt");
            let key_path = dir.path().join("leaf.key");
            std::fs::write(&ca_path, ca.cert_pem())?;
            std::fs::write(&leaf_path, &leaf.cert_pem)?;
            std::fs::write(&key_path, kp.key_pem.as_str())?;

            let verify = Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&ca_path)
                .arg(&leaf_path)
                .output()?;
            assert!(
                verify.status.success(),
                "openssl verify failed: {}",
                String::from_utf8_lossy(&verify.stderr)
            );
            let x509 = Command::new("openssl")
                .args(["x509", "-in"])
                .arg(&leaf_path)
                .args(["-noout", "-text"])
                .output()?;
            assert!(x509.status.success());
            let text = String::from_utf8_lossy(&x509.stdout);
            assert!(text.contains("DNS:gamja-agent-1.local"), "{text}");
            assert!(text.contains("IP Address:127.0.0.1"), "{text}");
            assert!(
                text.contains("URI:spiffe://gamja.local/role/agent/id/agent-01"),
                "{text}"
            );
            let pkey = Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&key_path)
                .args(["-noout", "-check"])
                .output()?;
            assert!(
                pkey.status.success(),
                "openssl pkey check failed: {}",
                String::from_utf8_lossy(&pkey.stderr)
            );
        }
        Ok(())
    }

    #[test]
    fn join_token_parser_rejects_malformed_inputs() {
        for bad in [
            "",
            "gjt2.11111111111111111111111111111111.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333",
            "gjt1.00000000000000000000000000000000.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333",
            "gjt1.abcd.2222.3333",
            "gjt1.11111111111111111111111111111111.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333.extra",
        ] {
            assert!(JoinToken::parse(bad).is_err(), "expected failure for {bad}");
        }
    }
}
