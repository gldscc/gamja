//! S3 `SSE-KMS` (`aws:kms`) envelope encryption primitives and port contract.
//!
//! `crates/s3` delegates `GenerateDataKey` / `Decrypt` to `SseKmsPort` (implemented
//! in `apps/gw-s3` over `transport::http_client::HttpClient` calling `gamja-id`
//! `TrentService.{GenerateDataKey, Decrypt}`), keeping `crates/s3` decoupled from HTTP transport.

use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::object_meta::SseKmsMetadata;
use model::Error;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use s3s::S3Result;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const SSE_ALGORITHM_KMS: &str = "aws:kms";
pub const HEADER_SSE: &str = "x-amz-server-side-encryption";
pub const HEADER_SSE_KEY_ID: &str = "x-amz-server-side-encryption-aws-kms-key-id";
pub const HEADER_SSE_CONTEXT: &str = "x-amz-server-side-encryption-context";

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

pub(crate) fn validate_stored_sse_kms(meta: &SseKmsMetadata) -> S3Result<()> {
    if meta.algorithm != SSE_ALGORITHM_KMS {
        return Err(s3s::s3_error!(
            InternalError,
            "unsupported stored SSE algorithm"
        ));
    }
    meta.validate()
        .map_err(|_| s3s::s3_error!(InternalError, "corrupt stored SSE-KMS metadata"))
}

/// Fixed plaintext chunk size for streaming authenticated SSE-KMS encryption (64 KiB).
pub const SSE_KMS_CHUNK_BYTES: usize = 64 * 1024;
/// AES-256-GCM authentication tag size appended to every encrypted chunk.
pub const SSE_KMS_TAG_BYTES: usize = 16;
/// Maximum ciphertext chunk size (`SSE_KMS_CHUNK_BYTES + SSE_KMS_TAG_BYTES`).
pub const SSE_KMS_CIPHER_CHUNK_BYTES: usize = SSE_KMS_CHUNK_BYTES + SSE_KMS_TAG_BYTES;

pub(crate) fn chunk_count(plaintext_len: u64) -> u64 {
    if plaintext_len == 0 {
        1
    } else {
        plaintext_len.div_ceil(SSE_KMS_CHUNK_BYTES as u64)
    }
}

pub(crate) fn expected_ciphertext_len(plaintext_len: u64) -> S3Result<u64> {
    let chunks = chunk_count(plaintext_len);
    chunks
        .checked_mul(SSE_KMS_TAG_BYTES as u64)
        .and_then(|tags| plaintext_len.checked_add(tags))
        .ok_or_else(|| s3s::s3_error!(InternalError, "SSE-KMS ciphertext size overflow"))
}

/// Chunked AES-256-GCM cipher for bounded-memory streaming SSE-KMS encryption and decryption.
pub(crate) struct SseKmsChunkCipher {
    cipher: LessSafeKey,
    base_nonce: [u8; 12],
    aad_prefix: Vec<u8>,
    plaintext_len: u64,
    total_chunks: u64,
}

impl SseKmsChunkCipher {
    fn from_dek(
        dek: &[u8],
        base_nonce: [u8; 12],
        bucket: &str,
        key: &str,
        kms_key_id: &str,
        plaintext_len: u64,
    ) -> S3Result<Self> {
        if dek.len() != 32 {
            return Err(s3s::s3_error!(
                InternalError,
                "KMS returned invalid DEK length"
            ));
        }
        let unbound = UnboundKey::new(&AES_256_GCM, dek)
            .map_err(|_| s3s::s3_error!(InternalError, "invalid AES-256-GCM key"))?;
        Ok(Self {
            cipher: LessSafeKey::new(unbound),
            base_nonce,
            aad_prefix: build_object_aad_prefix(bucket, key, kms_key_id),
            plaintext_len,
            total_chunks: chunk_count(plaintext_len),
        })
    }

    pub(crate) async fn open_encrypt(
        kms: &dyn SseKmsPort,
        bucket: &str,
        key: &str,
        spec: &SseKmsRequestSpec,
        plaintext_len: u64,
    ) -> S3Result<(Self, SseKmsMetadata)> {
        let dk = kms
            .generate_data_key(spec.key_id.as_deref(), &spec.context)
            .await
            .map_err(map_kms_error)?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|_| s3s::s3_error!(InternalError, "entropy failure generating SSE nonce"))?;
        let chunk_cipher =
            Self::from_dek(&dk.plaintext, nonce, bucket, key, &dk.key_id, plaintext_len)?;
        let sse_meta = SseKmsMetadata {
            algorithm: SSE_ALGORITHM_KMS.to_owned(),
            encrypted_data_key: dk.ciphertext_blob,
            encryption_context: spec.context.clone(),
            key_id: dk.key_id,
            nonce,
            plaintext_len,
        };
        Ok((chunk_cipher, sse_meta))
    }

    pub(crate) async fn open_decrypt(
        kms: &dyn SseKmsPort,
        bucket: &str,
        key: &str,
        meta: &SseKmsMetadata,
    ) -> S3Result<Self> {
        validate_stored_sse_kms(meta)?;
        let dek = kms
            .decrypt(
                Some(&meta.key_id),
                &meta.encrypted_data_key,
                &meta.encryption_context,
            )
            .await
            .map_err(map_kms_error)?;
        Self::from_dek(
            &dek,
            meta.nonce,
            bucket,
            key,
            &meta.key_id,
            meta.plaintext_len,
        )
    }

    pub(crate) fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    pub(crate) fn total_chunks(&self) -> u64 {
        self.total_chunks
    }

    pub(crate) fn expected_plaintext_chunk_len(&self, chunk_index: u64) -> usize {
        if self.plaintext_len == 0 {
            return 0;
        }
        let start = chunk_index * SSE_KMS_CHUNK_BYTES as u64;
        let remaining = self.plaintext_len.saturating_sub(start);
        remaining.min(SSE_KMS_CHUNK_BYTES as u64) as usize
    }

    pub(crate) fn expected_cipher_chunk_len(&self, chunk_index: u64) -> usize {
        self.expected_plaintext_chunk_len(chunk_index) + SSE_KMS_TAG_BYTES
    }

    pub(crate) fn cipher_chunk_offset(chunk_index: u64) -> u64 {
        chunk_index * SSE_KMS_CIPHER_CHUNK_BYTES as u64
    }

    pub(crate) fn range_chunk_bounds(range: &std::ops::Range<u64>) -> Option<(u64, u64)> {
        if range.is_empty() {
            return None;
        }
        let first = range.start / SSE_KMS_CHUNK_BYTES as u64;
        let last = (range.end - 1) / SSE_KMS_CHUNK_BYTES as u64;
        Some((first, last))
    }

    fn chunk_nonce(&self, chunk_index: u64) -> Nonce {
        let mut nonce = self.base_nonce;
        let ctr = chunk_index.to_be_bytes();
        for (slot, byte) in nonce[4..12].iter_mut().zip(ctr) {
            *slot ^= byte;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    fn chunk_aad(&self, chunk_index: u64, is_final: bool) -> Vec<u8> {
        let mut aad = Vec::with_capacity(self.aad_prefix.len() + 17);
        aad.extend_from_slice(&self.aad_prefix);
        aad.extend_from_slice(&self.plaintext_len.to_be_bytes());
        aad.extend_from_slice(&chunk_index.to_be_bytes());
        aad.push(u8::from(is_final));
        aad
    }

    pub(crate) fn seal_chunk_in_place(
        &self,
        chunk_index: u64,
        is_final: bool,
        buf: &mut Vec<u8>,
    ) -> S3Result<()> {
        let aad = self.chunk_aad(chunk_index, is_final);
        self.cipher
            .seal_in_place_append_tag(self.chunk_nonce(chunk_index), Aad::from(aad), buf)
            .map_err(|_| s3s::s3_error!(InternalError, "SSE-KMS seal failed"))
    }

    pub(crate) fn open_chunk_in_place(
        &self,
        chunk_index: u64,
        is_final: bool,
        buf: &mut Vec<u8>,
    ) -> S3Result<usize> {
        let aad = self.chunk_aad(chunk_index, is_final);
        let plain_len = self
            .cipher
            .open_in_place(self.chunk_nonce(chunk_index), Aad::from(aad), buf)
            .map_err(|_| {
                s3s::s3_error!(InternalError, "SSE-KMS decryption/integrity check failed")
            })?
            .len();
        buf.truncate(plain_len);
        Ok(plain_len)
    }
}

pub(crate) async fn encrypt_sse_kms_payload(
    kms: &dyn SseKmsPort,
    bucket: &str,
    key: &str,
    spec: &SseKmsRequestSpec,
    plaintext: Vec<u8>,
) -> S3Result<(Vec<u8>, SseKmsMetadata)> {
    let plaintext = Zeroizing::new(plaintext);
    let plaintext_len = plaintext.len() as u64;
    let (cipher, sse_meta) =
        SseKmsChunkCipher::open_encrypt(kms, bucket, key, spec, plaintext_len).await?;
    let total_cipher_len = expected_ciphertext_len(plaintext_len)? as usize;
    let mut out = Vec::with_capacity(total_cipher_len);
    let mut scratch = Zeroizing::new(Vec::with_capacity(SSE_KMS_CIPHER_CHUNK_BYTES));
    for chunk_idx in 0..cipher.total_chunks() {
        let start = (chunk_idx as usize) * SSE_KMS_CHUNK_BYTES;
        let end = (start + SSE_KMS_CHUNK_BYTES).min(plaintext.len());
        scratch.clear();
        scratch.extend_from_slice(&plaintext[start..end]);
        cipher.seal_chunk_in_place(
            chunk_idx,
            chunk_idx + 1 == cipher.total_chunks(),
            &mut scratch,
        )?;
        out.extend_from_slice(&scratch);
    }
    Ok((out, sse_meta))
}

#[cfg(test)]
pub(crate) async fn decrypt_sse_kms_payload(
    kms: &dyn SseKmsPort,
    bucket: &str,
    key: &str,
    meta: &SseKmsMetadata,
    ciphertext: &[u8],
) -> S3Result<Zeroizing<Vec<u8>>> {
    let cipher = SseKmsChunkCipher::open_decrypt(kms, bucket, key, meta).await?;
    let expected = expected_ciphertext_len(meta.plaintext_len)?;
    if ciphertext.len() as u64 != expected {
        return Err(s3s::s3_error!(
            InternalError,
            "SSE-KMS ciphertext length mismatch"
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(meta.plaintext_len as usize));
    let mut scratch = Zeroizing::new(Vec::with_capacity(SSE_KMS_CIPHER_CHUNK_BYTES));
    for chunk_idx in 0..cipher.total_chunks() {
        let offset = SseKmsChunkCipher::cipher_chunk_offset(chunk_idx) as usize;
        let c_len = cipher.expected_cipher_chunk_len(chunk_idx);
        scratch.clear();
        scratch.extend_from_slice(&ciphertext[offset..offset + c_len]);
        cipher.open_chunk_in_place(
            chunk_idx,
            chunk_idx + 1 == cipher.total_chunks(),
            &mut scratch,
        )?;
        out.extend_from_slice(&scratch);
    }
    Ok(out)
}

fn build_object_aad_prefix(bucket: &str, key: &str, kms_key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + bucket.len() + key.len() + kms_key_id.len());
    aad.extend_from_slice(b"gamja-s3-kms-v2\0");
    aad.extend_from_slice(bucket.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kms_key_id.as_bytes());
    aad.push(0);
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
        let (cipher, stored) = encrypt_sse_kms_payload(
            kms.as_ref(),
            "my-bucket",
            "secrets/doc.txt",
            &spec,
            b"confidential-payload".to_vec(),
        )
        .await
        .expect("encrypt");
        assert_eq!(stored.key_id, "alias/s3-prod");
        assert_eq!(stored.algorithm, SSE_ALGORITHM_KMS);
        assert_eq!(stored.plaintext_len, 20);
        assert_eq!(
            stored.encryption_context.get("tenant").map(String::as_str),
            Some("acme")
        );
        assert_ne!(cipher, b"confidential-payload");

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

    #[tokio::test]
    async fn sse_kms_multi_chunk_streaming_range_and_tamper_rejection() {
        let kms = Arc::new(MockKms {
            dek: [0x99; 32],
            key_id: "key-stream".into(),
        });
        let spec = SseKmsRequestSpec {
            key_id: Some("alias/stream".into()),
            context: BTreeMap::from([("env".into(), "test".into())]),
        };
        // 3.25 chunks (208 KiB) to span multiple 64 KiB chunk boundaries.
        let plain_len = SSE_KMS_CHUNK_BYTES * 3 + 16_384;
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let (ciphertext, meta) = encrypt_sse_kms_payload(
            kms.as_ref(),
            "stream-bucket",
            "big/object.bin",
            &spec,
            plaintext.clone(),
        )
        .await
        .expect("encrypt multi-chunk");
        assert_eq!(
            ciphertext.len() as u64,
            expected_ciphertext_len(plain_len as u64).unwrap()
        );

        // Full roundtrip succeeds.
        let decrypted = decrypt_sse_kms_payload(
            kms.as_ref(),
            "stream-bucket",
            "big/object.bin",
            &meta,
            &ciphertext,
        )
        .await
        .expect("decrypt multi-chunk");
        assert_eq!(&*decrypted, &plaintext);

        // Cross-chunk range decryption touches only chunks [1..=2] in O(1) buffer space.
        let range = (SSE_KMS_CHUNK_BYTES as u64 + 123)..(SSE_KMS_CHUNK_BYTES as u64 * 2 + 456);
        let (first_chunk, last_chunk) = SseKmsChunkCipher::range_chunk_bounds(&range).unwrap();
        assert_eq!((first_chunk, last_chunk), (1, 2));
        let cipher =
            SseKmsChunkCipher::open_decrypt(kms.as_ref(), "stream-bucket", "big/object.bin", &meta)
                .await
                .unwrap();
        let mut scratch = Vec::with_capacity(SSE_KMS_CIPHER_CHUNK_BYTES);
        let mut range_out = Vec::new();
        for idx in first_chunk..=last_chunk {
            scratch.clear();
            let off = SseKmsChunkCipher::cipher_chunk_offset(idx) as usize;
            let len = cipher.expected_cipher_chunk_len(idx);
            scratch.extend_from_slice(&ciphertext[off..off + len]);
            let p_len = cipher
                .open_chunk_in_place(idx, idx + 1 == cipher.total_chunks(), &mut scratch)
                .unwrap();
            let c_start = idx * SSE_KMS_CHUNK_BYTES as u64;
            let s = range.start.saturating_sub(c_start) as usize;
            let e = range.end.saturating_sub(c_start).min(p_len as u64) as usize;
            range_out.extend_from_slice(&scratch[s..e]);
        }
        assert_eq!(
            range_out,
            plaintext[range.start as usize..range.end as usize]
        );

        // Tamper in middle chunk must fail closed.
        let mut tampered = ciphertext.clone();
        tampered[SSE_KMS_CIPHER_CHUNK_BYTES + 42] ^= 0x01;
        assert!(
            decrypt_sse_kms_payload(
                kms.as_ref(),
                "stream-bucket",
                "big/object.bin",
                &meta,
                &tampered
            )
            .await
            .is_err()
        );

        // Swapping chunk 0 and chunk 1 must fail closed due to chunk_index AAD/nonce binding.
        let mut swapped = ciphertext.clone();
        let (c0, rest) = swapped.split_at_mut(SSE_KMS_CIPHER_CHUNK_BYTES);
        c0.swap_with_slice(&mut rest[..SSE_KMS_CIPHER_CHUNK_BYTES]);
        assert!(
            decrypt_sse_kms_payload(
                kms.as_ref(),
                "stream-bucket",
                "big/object.bin",
                &meta,
                &swapped
            )
            .await
            .is_err()
        );

        // Altering metadata plaintext_len must fail closed even on a non-final range read
        // (chunk 0 alone, without touching the final chunk).
        let mut tampered_meta = meta.clone();
        tampered_meta.plaintext_len = (plain_len - 4096) as u64;
        let tampered_cipher = SseKmsChunkCipher::open_decrypt(
            kms.as_ref(),
            "stream-bucket",
            "big/object.bin",
            &tampered_meta,
        )
        .await
        .unwrap();
        let mut chunk0 = ciphertext[..SSE_KMS_CIPHER_CHUNK_BYTES].to_vec();
        assert!(
            tampered_cipher
                .open_chunk_in_place(0, false, &mut chunk0)
                .is_err()
        );
    }
}
