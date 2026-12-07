//! ES256 JWKS key storage, rotation, JWT signing, and verification for OIDC IdP.

use crate::{
    crypto::{KeyHierarchy, open_aead, seal_aead},
    tables::{VaultStore, decode_payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) const PK_JWKS_PREFIX: &str = "OIDC#JWKS";
const SYSTEM_TENANT: &str = "__system__";
pub(crate) const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AwsTagsClaim {
    pub principal_tags: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transitive_tag_keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    pub tenant: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(
        rename = "https://aws.amazon.com/tags",
        skip_serializing_if = "Option::is_none"
    )]
    pub aws_tags: Option<AwsTagsClaim>,
}

pub(crate) struct ClaimsInput<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) tenant: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a str,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: Option<bool>,
    pub(crate) groups: Vec<String>,
    pub(crate) scope: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) tags: &'a BTreeMap<String, String>,
    pub(crate) transitive_tag_keys: &'a [String],
}

pub(crate) fn build_claims_struct(input: &ClaimsInput<'_>) -> Result<OidcClaims> {
    let now = now_secs();
    let mut jti_raw = [0u8; 16];
    getrandom::fill(&mut jti_raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let aws_tags = (!input.tags.is_empty()).then(|| AwsTagsClaim {
        principal_tags: input
            .tags
            .iter()
            .map(|(k, v)| (k.clone(), vec![v.clone()]))
            .collect(),
        transitive_tag_keys: input.transitive_tag_keys.to_vec(),
    });
    Ok(OidcClaims {
        iss: input.issuer.to_owned(),
        sub: input.sub.to_owned(),
        aud: input.aud.to_owned(),
        exp: now.saturating_add(DEFAULT_TOKEN_TTL_SECS),
        iat: now,
        jti: model::hex::encode(&jti_raw),
        tenant: input.tenant.to_owned(),
        email: input.email.clone(),
        email_verified: input.email_verified,
        groups: input.groups.clone(),
        scope: input.scope.clone(),
        nonce: input.nonce.clone(),
        aws_tags,
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredJwkKey {
    pub(crate) kid: String,
    pub(crate) active: bool,
    pub(crate) pkcs8_sealed_b64: String,
    pub(crate) x_b64: String,
    pub(crate) y_b64: String,
    pub(crate) created_at_ms: u64,
}

pub fn ensure_signing_key(
    store: &VaultStore,
    keys: &KeyHierarchy,
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    let items = store.query_pk(store.ids.idp_tokens, PK_JWKS_PREFIX, None, false, 16)?;
    for item in &items {
        let k: StoredJwkKey = decode_payload(item)?;
        if k.active {
            let env = STANDARD
                .decode(&k.pkcs8_sealed_b64)
                .map_err(|_| Error::corruption("corrupt JWK sealed base64"))?;
            let der = open_aead(&dek, format!("oidc-jwk\0{}", k.kid).as_bytes(), &env)?;
            return Ok((k.kid, der));
        }
    }
    rotate_signing_key(store, keys)
}

pub fn rotate_signing_key(
    store: &VaultStore,
    keys: &KeyHierarchy,
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    let items = store.query_pk(store.ids.idp_tokens, PK_JWKS_PREFIX, None, false, 16)?;
    for item in &items {
        let mut k: StoredJwkKey = decode_payload(item)?;
        if k.active {
            k.active = false;
            store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, &k.kid, &k, |_| {})?;
        }
    }
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::backend_message("ES256 keygen failed"))?;
    let der = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
        .map_err(|_| Error::backend_message("ES256 key parse failed"))?;
    let pub_sec1 = kp.public_key().as_ref();
    if pub_sec1.len() != 65 || pub_sec1[0] != 0x04 {
        return Err(Error::backend_message("unexpected P-256 public key"));
    }
    let mut kid_raw = [0u8; 8];
    getrandom::fill(&mut kid_raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let kid = format!("es256-{}", model::hex::encode(&kid_raw));
    let sealed = seal_aead(&dek, format!("oidc-jwk\0{kid}").as_bytes(), &der, 1)?;
    let rec = StoredJwkKey {
        kid: kid.clone(),
        active: true,
        pkcs8_sealed_b64: STANDARD.encode(&sealed),
        x_b64: URL_SAFE_NO_PAD.encode(&pub_sec1[1..33]),
        y_b64: URL_SAFE_NO_PAD.encode(&pub_sec1[33..65]),
        created_at_ms: now_ms(),
    };
    store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, &kid, &rec, |_| {})?;
    Ok((kid, der))
}

pub fn jwks_document(store: &VaultStore, keys: &KeyHierarchy) -> Result<serde_json::Value> {
    let _ = ensure_signing_key(store, keys)?;
    let items = store.query_pk(store.ids.idp_tokens, PK_JWKS_PREFIX, None, false, 16)?;
    let mut jwks = Vec::new();
    for item in items {
        let k: StoredJwkKey = decode_payload(&item)?;
        jwks.push(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": k.kid,
            "x": k.x_b64,
            "y": k.y_b64,
        }));
    }
    Ok(serde_json::json!({ "keys": jwks }))
}

pub fn sign_jwt(store: &VaultStore, keys: &KeyHierarchy, claims: &OidcClaims) -> Result<String> {
    let (kid, der) = ensure_signing_key(store, keys)?;
    let mut hdr = Header::new(Algorithm::ES256);
    hdr.kid = Some(kid);
    let key = EncodingKey::from_ec_der(&der);
    encode(&hdr, claims, &key).map_err(|_| Error::backend_message("JWT signing failed"))
}

pub fn verify_access_token(store: &VaultStore, issuer: &str, token: &str) -> Result<OidcClaims> {
    let hdr = jsonwebtoken::decode_header(token).map_err(|_| Error::Unauthorized)?;
    let kid = hdr.kid.ok_or(Error::Unauthorized)?;
    if hdr.alg != Algorithm::ES256 {
        return Err(Error::Unauthorized);
    }
    let item = store
        .get_item(store.ids.idp_tokens, PK_JWKS_PREFIX, &kid)?
        .ok_or(Error::Unauthorized)?;
    let jwk: StoredJwkKey = decode_payload(&item)?;
    let key =
        DecodingKey::from_ec_components(&jwk.x_b64, &jwk.y_b64).map_err(|_| Error::Unauthorized)?;
    let mut val = Validation::new(Algorithm::ES256);
    val.set_issuer(&[issuer]);
    val.validate_aud = false;
    let data = decode::<OidcClaims>(token, &key, &val).map_err(|_| Error::Unauthorized)?;
    Ok(data.claims)
}
