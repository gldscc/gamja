//! Canonical JWKS / JWK (RSA, EC P-256/P-384, Ed25519) decoder and JWT audience claim SSOT.
//!
//! Used by `auth` (OIDC / workload JWT verification), `gamja-controller` (Kubernetes SA
//! auto-enrollment), and `id-vault` (via `auth::Authority`).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use model::{Error, Result};
use serde::{Deserialize, de::DeserializeOwned};

/// Maximum number of JWK entries accepted in a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 16;

/// Flexible JWT `aud` claim accepting either a single string, an array of strings, or absent/null.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum AudClaim {
    One(String),
    Many(Vec<String>),
    #[default]
    None,
}

impl AudClaim {
    /// Return all audience strings present in the claim.
    pub fn values(&self) -> &[String] {
        match self {
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v,
            Self::None => &[],
        }
    }

    /// Return `true` when `target` is contained in this audience claim.
    pub fn contains(&self, target: &str) -> bool {
        self.values().iter().any(|s| s == target)
    }
}

/// Raw JSON Web Key entry (RFC 7517) supporting RSA, EC (`P-256`, `P-384`), and OKP (`Ed25519`).
#[derive(Clone, Debug, Deserialize)]
pub struct JwkEntry {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(rename = "use", default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

/// Raw JSON Web Key Set document (RFC 7517 Section 5).
#[derive(Clone, Debug, Deserialize)]
pub struct JwksDoc {
    pub keys: Vec<JwkEntry>,
}

/// Validated cryptographic key family decoded from a JWK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwkKeyKind {
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

impl JwkKeyKind {
    /// Return `true` if this key kind is compatible with `algorithm`.
    pub fn supports(self, algorithm: Algorithm) -> bool {
        match self {
            Self::Rsa => matches!(
                algorithm,
                Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512
            ),
            Self::EcP256 => algorithm == Algorithm::ES256,
            Self::EcP384 => algorithm == Algorithm::ES384,
            Self::Ed25519 => algorithm == Algorithm::EdDSA,
        }
    }
}

/// Validated public decoding key extracted from a JWKS document.
#[derive(Clone)]
pub struct DecodedJwk {
    pub kid: String,
    pub kind: JwkKeyKind,
    pub pinned_alg: Option<Algorithm>,
    pub key: DecodingKey,
}

impl DecodedJwk {
    /// Return `true` when this key matches `kid` and permits `algorithm`.
    pub fn matches(&self, kid: &str, algorithm: Algorithm) -> bool {
        self.kid == kid
            && self.kind.supports(algorithm)
            && self.pinned_alg.is_none_or(|pinned| pinned == algorithm)
    }
}

fn validate_rsa_components(n: &str, e: &str) -> Result<DecodingKey> {
    let modulus = URL_SAFE_NO_PAD.decode(n).map_err(|_| Error::Unauthorized)?;
    let exponent = URL_SAFE_NO_PAD.decode(e).map_err(|_| Error::Unauthorized)?;
    if modulus.len() < 256
        || modulus.len() > 512
        || modulus.first().is_none_or(|b| *b == 0)
        || exponent.is_empty()
        || exponent.len() > 4
    {
        return Err(Error::Unauthorized);
    }
    let bits = (modulus.len() - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
    if !(2048..=4096).contains(&bits) {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_rsa_components(n, e).map_err(|_| Error::Unauthorized)
}

fn validate_ec_components(x: &str, y: &str, coord_len: usize) -> Result<DecodingKey> {
    let x_raw = URL_SAFE_NO_PAD.decode(x).map_err(|_| Error::Unauthorized)?;
    let y_raw = URL_SAFE_NO_PAD.decode(y).map_err(|_| Error::Unauthorized)?;
    if x_raw.len() != coord_len || y_raw.len() != coord_len {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_ec_components(x, y).map_err(|_| Error::Unauthorized)
}

fn validate_ed25519_component(x: &str) -> Result<DecodingKey> {
    let raw = URL_SAFE_NO_PAD.decode(x).map_err(|_| Error::Unauthorized)?;
    let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Unauthorized)?;
    let public =
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Unauthorized)?;
    if public.is_weak() {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_ed_components(x).map_err(|_| Error::Unauthorized)
}

/// Convert a single [`JwkEntry`] into a validated [`DecodingKey`] for `alg`.
///
/// Enforces key-type/algorithm binding, RSA 2048–4096-bit modulus bounds, EC curve/coordinate
/// lengths, and non-weak Ed25519 keys.
pub fn jwk_to_decoding_key(jwk: &JwkEntry, alg: Algorithm) -> Result<DecodingKey> {
    if jwk.usage.as_deref().is_some_and(|u| u != "sig")
        || jwk
            .key_ops
            .as_ref()
            .is_some_and(|ops| ops.len() > 8 || !ops.iter().any(|op| op == "verify"))
    {
        return Err(Error::Unauthorized);
    }
    match (jwk.kty.as_str(), alg) {
        ("RSA", Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512) => {
            if let Some(pinned) = jwk.alg.as_deref() {
                let expected = match alg {
                    Algorithm::RS256 => "RS256",
                    Algorithm::RS384 => "RS384",
                    Algorithm::RS512 => "RS512",
                    _ => unreachable!(),
                };
                if pinned != expected {
                    return Err(Error::Unauthorized);
                }
            }
            let (n, e) = (
                jwk.n.as_deref().ok_or(Error::Unauthorized)?,
                jwk.e.as_deref().ok_or(Error::Unauthorized)?,
            );
            validate_rsa_components(n, e)
        }
        ("EC", Algorithm::ES256) => {
            if jwk.crv.as_deref().is_some_and(|c| c != "P-256")
                || jwk.alg.as_deref().is_some_and(|a| a != "ES256")
            {
                return Err(Error::Unauthorized);
            }
            let (x, y) = (
                jwk.x.as_deref().ok_or(Error::Unauthorized)?,
                jwk.y.as_deref().ok_or(Error::Unauthorized)?,
            );
            validate_ec_components(x, y, 32)
        }
        ("EC", Algorithm::ES384) => {
            if jwk.crv.as_deref().is_some_and(|c| c != "P-384")
                || jwk.alg.as_deref().is_some_and(|a| a != "ES384")
            {
                return Err(Error::Unauthorized);
            }
            let (x, y) = (
                jwk.x.as_deref().ok_or(Error::Unauthorized)?,
                jwk.y.as_deref().ok_or(Error::Unauthorized)?,
            );
            validate_ec_components(x, y, 48)
        }
        ("OKP", Algorithm::EdDSA) => {
            if jwk.crv.as_deref().is_some_and(|c| c != "Ed25519")
                || jwk.alg.as_deref().is_some_and(|a| a != "EdDSA")
            {
                return Err(Error::Unauthorized);
            }
            let x = jwk.x.as_deref().ok_or(Error::Unauthorized)?;
            validate_ed25519_component(x)
        }
        _ => Err(Error::Unauthorized),
    }
}

/// Parse and strictly validate a JWKS JSON document against `allowed_algorithms`.
pub fn parse_jwks(bytes: &[u8], allowed_algorithms: &[Algorithm]) -> Result<Vec<DecodedJwk>> {
    let doc: JwksDoc = serde_json::from_slice(bytes).map_err(|_| Error::Unauthorized)?;
    if doc.keys.is_empty() || doc.keys.len() > MAX_JWKS_KEYS {
        return Err(Error::Unauthorized);
    }
    let mut result = Vec::with_capacity(doc.keys.len());
    for key in doc.keys {
        let kid = key
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or(Error::Unauthorized)?
            .to_owned();
        if key.usage.as_deref().is_some_and(|usage| usage != "sig")
            || key
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() > 8 || !ops.iter().any(|op| op == "verify"))
        {
            continue;
        }
        let (kind, pinned_alg, decoding) = match key.kty.as_str() {
            "RSA" => {
                let n = key.n.as_deref().ok_or(Error::Unauthorized)?;
                let e = key.e.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_rsa_components(n, e)?;
                let pinned = match key.alg.as_deref() {
                    None => None,
                    Some("RS256") => Some(Algorithm::RS256),
                    Some("RS384") => Some(Algorithm::RS384),
                    Some("RS512") => Some(Algorithm::RS512),
                    Some(_) => continue,
                };
                let allowed = match pinned {
                    Some(alg) => allowed_algorithms.contains(&alg),
                    None => allowed_algorithms.iter().any(|a| {
                        matches!(a, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512)
                    }),
                };
                if !allowed {
                    continue;
                }
                (JwkKeyKind::Rsa, pinned, decoding)
            }
            "EC" => {
                let (kind, alg, alg_str, coord_len) = match key.crv.as_deref() {
                    Some("P-256") => (JwkKeyKind::EcP256, Algorithm::ES256, "ES256", 32),
                    Some("P-384") => (JwkKeyKind::EcP384, Algorithm::ES384, "ES384", 48),
                    _ => continue,
                };
                let x = key.x.as_deref().ok_or(Error::Unauthorized)?;
                let y = key.y.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_ec_components(x, y, coord_len)?;
                if !allowed_algorithms.contains(&alg)
                    || key.alg.as_deref().is_some_and(|raw| raw != alg_str)
                {
                    continue;
                }
                (kind, Some(alg), decoding)
            }
            "OKP" => {
                if key.crv.as_deref() != Some("Ed25519") {
                    continue;
                }
                let x = key.x.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_ed25519_component(x)?;
                if !allowed_algorithms.contains(&Algorithm::EdDSA)
                    || key.alg.as_deref().is_some_and(|alg| alg != "EdDSA")
                {
                    continue;
                }
                (JwkKeyKind::Ed25519, Some(Algorithm::EdDSA), decoding)
            }
            _ => continue,
        };
        if result.iter().any(|old: &DecodedJwk| old.kid == kid) {
            return Err(Error::Unauthorized);
        }
        result.push(DecodedJwk {
            kid,
            kind,
            pinned_alg,
            key: decoding,
        });
    }
    if result.is_empty() {
        return Err(Error::Unauthorized);
    }
    Ok(result)
}

/// Decode and verify a JWT using a [`JwksDoc`] keyed by the token header's `kid` and `alg`.
pub fn verify_jwt_with_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDoc,
    configure: impl FnOnce(&mut Validation),
) -> Result<T> {
    let hdr = decode_header(token).map_err(|_| Error::Unauthorized)?;
    let kid = hdr.kid.ok_or(Error::Unauthorized)?;
    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kid.as_deref() == Some(kid.as_str()))
        .ok_or(Error::Unauthorized)?;
    let dec_key = jwk_to_decoding_key(jwk, hdr.alg)?;
    let mut val = Validation::new(hdr.alg);
    configure(&mut val);
    let data = decode::<T>(token, &dec_key, &val).map_err(|_| Error::Unauthorized)?;
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate_keypair_and_pop;
    use jsonwebtoken::{EncodingKey, Header, encode};

    #[test]
    fn aud_claim_deserializes_single_many_and_null() {
        let one: AudClaim = serde_json::from_str("\"gamja\"").expect("one");
        assert!(one.contains("gamja"));
        assert!(!one.contains("other"));
        let many: AudClaim = serde_json::from_str("[\"a\",\"b\"]").expect("many");
        assert!(many.contains("b"));
        let none: AudClaim = serde_json::from_str("null").expect("null");
        assert!(none.values().is_empty());
    }

    #[test]
    fn parse_jwks_and_verify_jwt_es256_roundtrip() {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("keygen");
        let x = URL_SAFE_NO_PAD.encode(&kp.pubkey_sec1[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&kp.pubkey_sec1[33..65]);
        let raw = serde_json::json!({
            "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k1", "x": x, "y": y }]
        })
        .to_string();
        let keys = parse_jwks(raw.as_bytes(), &[Algorithm::ES256]).expect("parse_jwks");
        assert_eq!(keys.len(), 1);
        assert!(keys[0].matches("k1", Algorithm::ES256));
        assert!(!keys[0].matches("k1", Algorithm::RS256));

        let doc: JwksDoc = serde_json::from_str(&raw).expect("doc");
        let mut hdr = Header::new(Algorithm::ES256);
        hdr.kid = Some("k1".into());
        let claims = serde_json::json!({
            "sub": "alice",
            "exp": crate::now_secs() + 300,
        });
        let jwt =
            encode(&hdr, &claims, &EncodingKey::from_ec_der(&kp.key_pkcs8_der)).expect("sign jwt");
        let verified: serde_json::Value =
            verify_jwt_with_jwks(&jwt, &doc, |v| v.validate_aud = false).expect("verify");
        assert_eq!(verified["sub"], "alice");
    }

    #[test]
    fn jwk_rejects_short_rsa_and_weak_ed25519() {
        let short_rsa = JwkEntry {
            kty: "RSA".into(),
            kid: Some("r1".into()),
            alg: Some("RS256".into()),
            usage: Some("sig".into()),
            key_ops: None,
            n: Some(URL_SAFE_NO_PAD.encode([0x80u8; 128])),
            e: Some(URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01])),
            crv: None,
            x: None,
            y: None,
        };
        assert!(jwk_to_decoding_key(&short_rsa, Algorithm::RS256).is_err());

        // All-zero Ed25519 public key is a weak low-order point.
        let weak_ed = JwkEntry {
            kty: "OKP".into(),
            kid: Some("e1".into()),
            alg: Some("EdDSA".into()),
            usage: Some("sig".into()),
            key_ops: None,
            n: None,
            e: None,
            crv: Some("Ed25519".into()),
            x: Some(URL_SAFE_NO_PAD.encode([0u8; 32])),
            y: None,
        };
        assert!(jwk_to_decoding_key(&weak_ed, Algorithm::EdDSA).is_err());
    }
}
