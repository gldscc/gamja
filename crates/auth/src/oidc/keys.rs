use super::{CachedKey, OidcConfig};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result};
use serde::Deserialize;

#[derive(Deserialize)]
struct Document {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}
pub(super) fn parse(bytes: &[u8], config: &OidcConfig) -> Result<Vec<CachedKey>> {
    let doc: Document = serde_json::from_slice(bytes).map_err(|_| Error::Unauthorized)?;
    if doc.keys.is_empty() || doc.keys.len() > 16 {
        return Err(Error::Unauthorized);
    }
    let mut result = Vec::with_capacity(doc.keys.len());
    for key in doc.keys {
        let kid = key
            .kid
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or(Error::Unauthorized)?;
        if key.usage.as_deref().is_some_and(|usage| usage != "sig")
            || key
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() > 8 || !ops.iter().any(|op| op == "verify"))
        {
            continue;
        }
        let (algorithm, decoding) = match key.kty.as_str() {
            "RSA" => {
                let n = key.n.ok_or(Error::Unauthorized)?;
                let e = key.e.ok_or(Error::Unauthorized)?;
                let modulus = URL_SAFE_NO_PAD
                    .decode(&n)
                    .map_err(|_| Error::Unauthorized)?;
                let exponent = URL_SAFE_NO_PAD
                    .decode(&e)
                    .map_err(|_| Error::Unauthorized)?;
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
                (Algorithm::RS256, DecodingKey::from_rsa_components(&n, &e))
            }
            "EC" => {
                if key.crv.as_deref() != Some("P-256") {
                    continue;
                }
                let x = key.x.ok_or(Error::Unauthorized)?;
                let y = key.y.ok_or(Error::Unauthorized)?;
                if URL_SAFE_NO_PAD
                    .decode(&x)
                    .map_err(|_| Error::Unauthorized)?
                    .len()
                    != 32
                    || URL_SAFE_NO_PAD
                        .decode(&y)
                        .map_err(|_| Error::Unauthorized)?
                        .len()
                        != 32
                {
                    return Err(Error::Unauthorized);
                }
                (Algorithm::ES256, DecodingKey::from_ec_components(&x, &y))
            }
            "OKP" => {
                if key.crv.as_deref() != Some("Ed25519") {
                    continue;
                }
                let x = key.x.ok_or(Error::Unauthorized)?;
                let raw = URL_SAFE_NO_PAD
                    .decode(&x)
                    .map_err(|_| Error::Unauthorized)?;
                if raw.len() != 32 {
                    return Err(Error::Unauthorized);
                }
                let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Unauthorized)?;
                let public = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    .map_err(|_| Error::Unauthorized)?;
                if public.is_weak() {
                    return Err(Error::Unauthorized);
                }
                (Algorithm::EdDSA, DecodingKey::from_ed_components(&x))
            }
            _ => continue,
        };
        if !config.allowed_algorithms.contains(&algorithm)
            || key
                .alg
                .as_deref()
                .is_some_and(|alg| alg != format!("{algorithm:?}"))
        {
            continue;
        }
        if result.iter().any(|old: &CachedKey| old.kid == kid) {
            return Err(Error::Unauthorized);
        }
        result.push(CachedKey {
            kid,
            algorithm,
            key: decoding.map_err(|_| Error::Unauthorized)?,
        });
    }
    if result.is_empty() {
        return Err(Error::Unauthorized);
    }
    Ok(result)
}
