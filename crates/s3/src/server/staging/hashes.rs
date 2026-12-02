//! Incremental request-body digest computation (MD5, SHA-256, CRC32, and optional S3 checksums).

use std::future::Future;

use md5::{Digest, Md5};
use s3s::S3Result;
use sha2::Sha256;

use super::StagedBody;
use crate::server::{internal, md5_batch};

pub(super) struct BodyHashes {
    md5: UploadMd5,
    sha256: UploadSha256,
    crc32: crc32fast::Hasher,
    pub(super) additional: Option<s3s::checksum::ChecksumHasher>,
}

enum UploadMd5 {
    Scalar(Md5),
    Batched(md5_batch::Batched),
}

// A signed single-chunk body's SHA-256 is checked by s3s while polling its body.
enum UploadSha256 {
    Compute(Sha256),
    VerifyOnRead([u8; 32]),
}

impl BodyHashes {
    pub(super) fn new(
        headers: &http::HeaderMap,
        wire_digest: Option<[u8; 32]>,
        batch_charge: Option<Box<dyn Send>>,
    ) -> Self {
        use contracts::headers::amz;
        use s3s::crypto::Checksum as _;
        let wanted = |name: &str, algorithm: &str| {
            headers.contains_key(name)
                || headers
                    .get(amz::TRAILER)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.split(',').any(|part| part.trim() == name))
                || headers
                    .get(amz::SDK_CHECKSUM_ALGORITHM)
                    .is_some_and(|value| value == algorithm)
                || headers
                    .get(amz::CHECKSUM_ALGORITHM)
                    .is_some_and(|value| value == algorithm)
        };
        let crc32c = wanted(amz::CHECKSUM_CRC32C, "CRC32C").then(s3s::crypto::Crc32c::new);
        let crc64nvme =
            wanted(amz::CHECKSUM_CRC64NVME, "CRC64NVME").then(s3s::crypto::Crc64Nvme::new);
        let additional =
            (crc32c.is_some() || crc64nvme.is_some()).then(|| s3s::checksum::ChecksumHasher {
                crc32c,
                crc64nvme,
                ..Default::default()
            });
        Self {
            md5: match batch_charge {
                Some(charge) => UploadMd5::Batched(md5_batch::Batched::new(charge)),
                None => UploadMd5::Scalar(Md5::new()),
            },
            sha256: match wire_digest {
                Some(digest) => UploadSha256::VerifyOnRead(digest),
                None => UploadSha256::Compute(Sha256::new()),
            },
            crc32: crc32fast::Hasher::new(),
            additional,
        }
    }

    pub(super) async fn update(
        &mut self,
        bytes: &[u8],
        queue: &md5_batch::Queue,
        prepare: impl Future<Output = S3Result<()>>,
    ) -> S3Result<()> {
        if let UploadSha256::Compute(hasher) = &mut self.sha256 {
            hasher.update(bytes);
        }
        self.crc32.update(bytes);
        if let Some(additional) = &mut self.additional {
            additional.update(bytes);
        }
        match &mut self.md5 {
            UploadMd5::Scalar(md5) => {
                md5.update(bytes);
                prepare.await
            }
            UploadMd5::Batched(md5) => md5.update(bytes, queue, prepare).await.map_err(internal)?,
        }
    }

    pub(super) fn finish(self, staged: &mut StagedBody) -> S3Result<usize> {
        let (digest, parallel_bytes) = match self.md5 {
            UploadMd5::Scalar(md5) => (md5.finalize().into(), 0),
            UploadMd5::Batched(md5) => md5.finish().map_err(internal)?,
        };
        staged.md5 = digest;
        staged.sha256 = match self.sha256 {
            UploadSha256::Compute(hasher) => hasher.finalize().into(),
            UploadSha256::VerifyOnRead(digest) => digest,
        };
        staged.crc32 = self.crc32.finalize();
        if let Some(additional) = self.additional {
            let extra = additional.finalize();
            staged.crc32c = extra.checksum_crc32c;
            staged.crc64nvme = extra.checksum_crc64nvme;
        }
        Ok(parallel_bytes)
    }
}
