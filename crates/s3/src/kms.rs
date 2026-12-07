//! S3 `SSE-KMS` (`aws:kms`) envelope encryption primitives and port contract.
//!
//! `crates/s3` delegates `GenerateDataKey` / `Decrypt` to `SseKmsPort` (implemented
//! in `apps/gw-s3` over `transport::http_client::HttpClient` calling `gamja-id`
//! `TrentService.{GenerateDataKey, Decrypt}`), keeping `crates/s3` decoupled from HTTP transport.

use base64::{Engine, engine::general_purpose::STANDARD};
use model::Error;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use s3s::S3Result;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const SSE_ALGORITHM_KMS: &str = "aws:kms";
pub const HEADER_SSE: &str = "x-amz-server-side-encryption";
pub const HEADER_SSE_KEY_ID: &str = "x-amz-server-side-encryption-aws-kms-key-id";
pub const HEADER_SSE_CONTEXT: &str = "x-amz-server-side-encryption-context";

pub(crate) const META_SSE_PREFIX: &str = "__gamja_sse_";
pub(crate) const META_SSE_ALG: &str = "__gamja_sse_alg";
pub(crate) const META_SSE_KEY_ID: &str = "__gamja_sse_kms_key_id";
pub(crate) const META_SSE_EDEK: &str = "__gamja_sse_kms_edek";
pub(crate) const META_SSE_NONCE: &str = "__gamja_sse_kms_nonce";
pub(crate) const META_SSE_PLAIN_LEN: &str = "__gamja_sse_plain_len";
pub(crate) const META_SSE_CONTEXT: &str = "__gamja_sse_kms_ctx";

/// Generated 256-bit data encryption key returned by [`SseKmsPort::generate_data_key`].
#[derive(Clone, Debug)]
pub struct GeneratedDataKey {
    pub key_id: String,
    pub plaintext: Zeroizing<Vec<u8>>,
    pub ciphertext_blob: Vec<u8>,
}

/// Decoupled KMS port used by S3 object write/read/head handlers for `SSE-KMS`.
#[async_trait::async_trait]
pub trait SseKmsPort: Send + Sync {
    async fn generate_data_key(
        &self,
        key_id: Option<&str>,
        context: &BTreeMap<String, String>,
    ) -> model::Result<GeneratedDataKey>;

    async fn decrypt(
        &self,
        key_id: Option<&str>,
        ciphertext_blob: &[u8],
        context: &BTreeMap<String, String>,
    ) -> model::Result<Zeroizing<Vec<u8>>>;
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SseKmsRequestSpec {
    pub key_id: Option<String>,
    pub context: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredSseKmsMeta {
    pub kms_key_id: String,
    pub edek: Vec<u8>,
    pub nonce: [u8; 12],
    pub plain_len: u64,
    pub context: BTreeMap<String, String>,
}

pub(crate) fn is_allowed_sse_header(name: &str, value: &http::HeaderValue) -> bool {
    match name {
        HEADER_SSE => value.to_str().ok().is_some_and(|v| v == SSE_ALGORITHM_KMS),
        HEADER_SSE_KEY_ID | HEADER_SSE_CONTEXT => true,
        _ => false,
    }
}

pub(crate) fn parse_sse_kms_headers(
    headers: &http::HeaderMap,
) -> S3Result<Option<SseKmsRequestSpec>> {
    let sse_val = headers.get(HEADER_SSE).and_then(|v| v.to_str().ok());
    let key_id = headers
        .get(HEADER_SSE_KEY_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let ctx_b64 = headers
        .get(HEADER_SSE_CONTEXT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(alg) = sse_val else {
        if key_id.is_some() || ctx_b64.is_some() {
            return Err(s3s::s3_error!(
                InvalidArgument,
                "x-amz-server-side-encryption: aws:kms is required with KMS headers"
            ));
        }
        return Ok(None);
    };
    if alg != SSE_ALGORITHM_KMS {
        return Err(s3s::s3_error!(NotImplemented));
    }

    let context = match ctx_b64 {
        Some(raw) => {
            let decoded = STANDARD
                .decode(raw)
                .map_err(|_| s3s::s3_error!(InvalidArgument, "invalid KMS context base64"))?;
            serde_json::from_slice::<BTreeMap<String, String>>(&decoded)
                .map_err(|_| s3s::s3_error!(InvalidArgument, "invalid KMS context JSON"))?
        }
        None => BTreeMap::new(),
    };

    Ok(Some(SseKmsRequestSpec { key_id, context }))
}

pub(crate) fn reject_reserved_sse_metadata(metadata: &BTreeMap<String, String>) -> S3Result<()> {
    if metadata.keys().any(|k| k.starts_with(META_SSE_PREFIX)) {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "user metadata key uses reserved internal prefix"
        ));
    }
    Ok(())
}

pub(crate) fn strip_and_extract_sse_meta(
    metadata: &mut BTreeMap<String, String>,
) -> S3Result<Option<StoredSseKmsMeta>> {
    let Some(alg) = metadata.remove(META_SSE_ALG) else {
        return Ok(None);
    };
    if alg != SSE_ALGORITHM_KMS {
        return Err(s3s::s3_error!(
            InternalError,
            "unsupported stored SSE algorithm"
        ));
    }
    let kms_key_id = metadata
        .remove(META_SSE_KEY_ID)
        .ok_or_else(|| s3s::s3_error!(InternalError, "missing stored KMS key id"))?;
    let edek_b64 = metadata
        .remove(META_SSE_EDEK)
        .ok_or_else(|| s3s::s3_error!(InternalError, "missing stored KMS EDEK"))?;
    let nonce_b64 = metadata
        .remove(META_SSE_NONCE)
        .ok_or_else(|| s3s::s3_error!(InternalError, "missing stored KMS nonce"))?;
    let plain_len_str = metadata
        .remove(META_SSE_PLAIN_LEN)
        .ok_or_else(|| s3s::s3_error!(InternalError, "missing stored plaintext length"))?;
    let ctx_json = metadata.remove(META_SSE_CONTEXT);

    let edek = STANDARD
        .decode(edek_b64.as_bytes())
        .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored KMS EDEK"))?;
    let nonce_vec = STANDARD
        .decode(nonce_b64.as_bytes())
        .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored KMS nonce"))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored KMS nonce length"))?;
    let plain_len: u64 = plain_len_str
        .parse()
        .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored plaintext length"))?;
    let context = match ctx_json {
        Some(raw) if !raw.is_empty() => serde_json::from_str::<BTreeMap<String, String>>(&raw)
            .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored KMS context"))?,
        _ => BTreeMap::new(),
    };

    Ok(Some(StoredSseKmsMeta {
        kms_key_id,
        edek,
        nonce,
        plain_len,
        context,
    }))
}

pub(crate) async fn encrypt_sse_kms_payload(
    kms: &dyn SseKmsPort,
    bucket: &str,
    key: &str,
    spec: &SseKmsRequestSpec,
    plaintext: Vec<u8>,
    metadata: &mut BTreeMap<String, String>,
) -> S3Result<(Vec<u8>, String)> {
    let dk = kms
        .generate_data_key(spec.key_id.as_deref(), &spec.context)
        .await
        .map_err(map_kms_error)?;
    if dk.plaintext.len() != 32 {
        return Err(s3s::s3_error!(
            InternalError,
            "KMS returned invalid DEK length"
        ));
    }

    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce)
        .map_err(|_| s3s::s3_error!(InternalError, "entropy failure generating SSE nonce"))?;

    let mut buf = Zeroizing::new(plaintext);
    let plain_len = buf.len() as u64;
    let aad = build_object_aad(bucket, key, &dk.key_id);
    let unbound = UnboundKey::new(&AES_256_GCM, &dk.plaintext)
        .map_err(|_| s3s::s3_error!(InternalError, "invalid AES-256-GCM key"))?;
    let cipher = LessSafeKey::new(unbound);
    cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *buf,
        )
        .map_err(|_| s3s::s3_error!(InternalError, "SSE-KMS seal failed"))?;

    metadata.insert(META_SSE_ALG.into(), SSE_ALGORITHM_KMS.into());
    metadata.insert(META_SSE_KEY_ID.into(), dk.key_id.clone());
    metadata.insert(META_SSE_EDEK.into(), STANDARD.encode(&dk.ciphertext_blob));
    metadata.insert(META_SSE_NONCE.into(), STANDARD.encode(nonce));
    metadata.insert(META_SSE_PLAIN_LEN.into(), plain_len.to_string());
    if !spec.context.is_empty() {
        let json_ctx = serde_json::to_string(&spec.context)
            .map_err(|_| s3s::s3_error!(InternalError, "failed to encode KMS context"))?;
        metadata.insert(META_SSE_CONTEXT.into(), json_ctx);
    }

    Ok((std::mem::take(&mut *buf), dk.key_id))
}

pub(crate) async fn decrypt_sse_kms_payload(
    kms: &dyn SseKmsPort,
    bucket: &str,
    key: &str,
    meta: &StoredSseKmsMeta,
    ciphertext: &[u8],
) -> S3Result<Zeroizing<Vec<u8>>> {
    let dek = kms
        .decrypt(Some(&meta.kms_key_id), &meta.edek, &meta.context)
        .await
        .map_err(map_kms_error)?;
    if dek.len() != 32 {
        return Err(s3s::s3_error!(
            InternalError,
            "KMS returned invalid DEK length"
        ));
    }

    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let aad = build_object_aad(bucket, key, &meta.kms_key_id);
    let unbound = UnboundKey::new(&AES_256_GCM, &dek)
        .map_err(|_| s3s::s3_error!(InternalError, "invalid AES-256-GCM key"))?;
    let cipher = LessSafeKey::new(unbound);
    let plain_len = cipher
        .open_in_place(
            Nonce::assume_unique_for_key(meta.nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| s3s::s3_error!(InternalError, "SSE-KMS decryption/integrity check failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

fn build_object_aad(bucket: &str, key: &str, kms_key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + bucket.len() + key.len() + kms_key_id.len());
    aad.extend_from_slice(b"gamja-s3-kms-v1\0");
    aad.extend_from_slice(bucket.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kms_key_id.as_bytes());
    aad
}

fn map_kms_error(err: Error) -> s3s::S3Error {
    match err {
        Error::Unauthorized => s3s::s3_error!(AccessDenied, "KMS access denied"),
        Error::NotFound => s3s::s3_error!(InvalidArgument, "KMS key not found"),
        Error::InvalidArgument(msg) => s3s::s3_error!(InvalidArgument, "{msg}"),
        other => s3s::s3_error!(InternalError, "KMS error: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct MockKms {
        dek: [u8; 32],
        key_id: String,
    }

    #[async_trait::async_trait]
    impl SseKmsPort for MockKms {
        async fn generate_data_key(
            &self,
            key_id: Option<&str>,
            _context: &BTreeMap<String, String>,
        ) -> model::Result<GeneratedDataKey> {
            let mut blob = self.dek.to_vec();
            blob.reverse();
            Ok(GeneratedDataKey {
                key_id: key_id.unwrap_or(&self.key_id).to_owned(),
                plaintext: Zeroizing::new(self.dek.to_vec()),
                ciphertext_blob: blob,
            })
        }

        async fn decrypt(
            &self,
            _key_id: Option<&str>,
            ciphertext_blob: &[u8],
            _context: &BTreeMap<String, String>,
        ) -> model::Result<Zeroizing<Vec<u8>>> {
            let mut out = ciphertext_blob.to_vec();
            out.reverse();
            Ok(Zeroizing::new(out))
        }
    }

    #[tokio::test]
    async fn sse_kms_encrypt_decrypt_roundtrip_and_aad_binding() {
        let kms = Arc::new(MockKms {
            dek: [0x42; 32],
            key_id: "key-123".into(),
        });
        let spec = SseKmsRequestSpec {
            key_id: Some("alias/s3-prod".into()),
            context: BTreeMap::from([("tenant".into(), "acme".into())]),
        };
        let mut meta = BTreeMap::from([("custom".into(), "ok".into())]);
        let (cipher, resolved_kid) = encrypt_sse_kms_payload(
            kms.as_ref(),
            "my-bucket",
            "secrets/doc.txt",
            &spec,
            b"confidential-payload".to_vec(),
            &mut meta,
        )
        .await
        .expect("encrypt");
        assert_eq!(resolved_kid, "alias/s3-prod");
        assert_ne!(cipher, b"confidential-payload");

        let stored = strip_and_extract_sse_meta(&mut meta)
            .expect("strip")
            .expect("some sse");
        assert_eq!(meta.len(), 1);
        assert_eq!(meta.get("custom").map(String::as_str), Some("ok"));
        assert_eq!(stored.plain_len, 20);

        let plain = decrypt_sse_kms_payload(
            kms.as_ref(),
            "my-bucket",
            "secrets/doc.txt",
            &stored,
            &cipher,
        )
        .await
        .expect("decrypt");
        assert_eq!(&*plain, b"confidential-payload");

        assert!(
            decrypt_sse_kms_payload(
                kms.as_ref(),
                "other-bucket",
                "secrets/doc.txt",
                &stored,
                &cipher
            )
            .await
            .is_err()
        );
    }
}
