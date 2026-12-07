use super::{
    CERT_CLOCK_SKEW_SECS, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, ROOT_CA_TTL_SECS,
    cert_sha256_pin, validate_cluster_id, validate_node_id,
    x509::{
        OID_EXT_AKI, OID_EXT_BASIC_CONSTRAINTS, OID_EXT_EKU, OID_EXT_KEY_USAGE, OID_EXT_SAN,
        OID_EXT_SKI, OID_KP_CLIENT_AUTH, OID_KP_SERVER_AUTH, der_bit_string, der_octet_string,
        der_oid, der_seq, der_tlv, der_uint_u64, encode_dn, encode_extension, encode_san_extension,
        encode_signed_certificate, encode_tbs_certificate, extract_subject_dn_der,
    },
};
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
use std::{fmt, net::IpAddr};
use zeroize::Zeroizing;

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
            .field("sha256_pin", &model::hex::encode(&self.sha256_pin))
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
            .map_err(|_| Error::InvalidArgument("invalid Root CA certificate PEM".into()))?;
        let cert_der = cert.as_ref().to_vec();
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_pkcs8_der, &rng)
                .map_err(|_| {
                    Error::InvalidArgument("invalid Root CA PKCS#8 P-256 private key".into())
                })?;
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
                "certificate serial number must be nonzero".into(),
            ));
        }
        if spec.ttl_secs == 0 {
            return Err(Error::InvalidArgument(
                "certificate TTL must be greater than zero".into(),
            ));
        }
        validate_node_id(spec.node_id)?;
        validate_sec1_pubkey(spec.pubkey_sec1)?;

        let not_before = spec.now_unix_secs.saturating_sub(CERT_CLOCK_SKEW_SECS);
        let not_after = spec
            .now_unix_secs
            .checked_add(spec.ttl_secs)
            .ok_or(Error::InvalidArgument("certificate expiry overflow".into()))?;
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
            .map_err(|_| Error::backend_message("ECDSA signing failed"))?;
        let cert_der = encode_signed_certificate(&tbs_der, sig.as_ref());
        let cert_pem = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
            .map_err(|_| Error::InvalidArgument("failed to encode leaf certificate PEM".into()))?;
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

impl LeafCertSpec<'_> {
    /// Parse string IP SAN entries into [`IpAddr`] values for [`Self::ip_addrs`].
    pub fn parse_ip_sans(ip_addrs: &[String]) -> Result<Vec<IpAddr>> {
        ip_addrs
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map_err(|_| Error::InvalidArgument("invalid IP SAN".into()))
            })
            .collect()
    }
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

/// Generate a fresh self-signed ECDSA P-256 X.509v3 Root CA (`BasicConstraints(cA=TRUE, pathLen=0)`,
/// `KeyUsage(keyCertSign|cRLSign)`, `SKI`, 10-year TTL).
pub fn generate_root_ca(cluster_id: &str, now_unix_secs: u64) -> Result<CaRootMaterial> {
    validate_cluster_id(cluster_id)?;
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::backend_message("P-256 keygen failed"))?;
    let key_pkcs8_der = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
        .map_err(|_| Error::backend_message("P-256 key parse failed"))?;
    let pubkey_sec1 = key_pair.public_key().as_ref();
    validate_sec1_pubkey(pubkey_sec1)?;

    let ski = compute_ski(pubkey_sec1);
    let dn_der = encode_dn("Gamja", &format!("gamja-root-ca-{cluster_id}"));
    let not_before = now_unix_secs.saturating_sub(CERT_CLOCK_SKEW_SECS);
    let not_after = now_unix_secs
        .checked_add(ROOT_CA_TTL_SECS)
        .ok_or(Error::InvalidArgument("Root CA expiry overflow".into()))?;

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
        .map_err(|_| Error::backend_message("Root CA signing failed"))?;
    let cert_der = encode_signed_certificate(&tbs_der, sig.as_ref());
    let cert_pem = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
        .map_err(|_| Error::InvalidArgument("failed to encode Root CA PEM".into()))?;
    let key_pem = Zeroizing::new(
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &key_pkcs8_der)
            .map_err(|_| Error::InvalidArgument("failed to encode Root CA key PEM".into()))?,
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
        .map_err(|_| Error::backend_message("P-256 keygen failed"))?;
    let key_pkcs8_der = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
        .map_err(|_| Error::backend_message("P-256 key parse failed"))?;
    let pubkey_sec1 = key_pair.public_key().as_ref().to_vec();
    validate_sec1_pubkey(&pubkey_sec1)?;

    let pop_msg = build_pop_message(&pubkey_sec1);
    let sig = key_pair
        .sign(&rng, &pop_msg)
        .map_err(|_| Error::backend_message("PoP signing failed"))?;
    let key_pem = Zeroizing::new(
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &key_pkcs8_der)
            .map_err(|_| Error::InvalidArgument("failed to encode private key PEM".into()))?,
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

/// Canonical Kubernetes SA enrollment PoP transcript:
/// `"gamja-enroll-k8s-pop-v1" || blake3(jwt) || pubkey`.
pub fn enroll_k8s_pop_message(jwt: &str, pubkey_sec1: &[u8]) -> Vec<u8> {
    let jwt_hash = blake3::hash(jwt.as_bytes());
    let mut msg = Vec::with_capacity(23 + 32 + pubkey_sec1.len());
    msg.extend_from_slice(b"gamja-enroll-k8s-pop-v1");
    msg.extend_from_slice(jwt_hash.as_bytes());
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

fn validate_sec1_pubkey(pubkey_sec1: &[u8]) -> Result<()> {
    if pubkey_sec1.len() != P256_UNCOMPRESSED_PUBKEY_LEN || pubkey_sec1[0] != 0x04 {
        return Err(Error::InvalidArgument(
            "expected 65-byte uncompressed SEC1 P-256 public key".into(),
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
