use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use futures_util::StreamExt;
use md5::{Digest, Md5};
use s3s::{S3Result, dto::StreamingBlob, stream::ByteStream};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;

use crate::Gateway;

pub(crate) struct Quota {
    used: AtomicU64,
    limit: u64,
}

impl Quota {
    pub fn open(path: &Path, limit: u64) -> model::Result<Self> {
        fn count(path: &Path, depth: usize) -> std::io::Result<u64> {
            if depth > 3 {
                return Err(std::io::Error::other("invalid S3 workspace nesting"));
            }
            let mut bytes = 0u64;
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_symlink() {
                    return Err(std::io::Error::other("symlinks forbidden in S3 workspace"));
                }
                let size = if kind.is_dir() {
                    count(&entry.path(), depth + 1)?
                } else {
                    entry.metadata()?.len()
                };
                bytes = bytes
                    .checked_add(size)
                    .ok_or_else(|| std::io::Error::other("spool size overflow"))?;
            }
            Ok(bytes)
        }
        let used = count(path, 0)?;
        if used > limit {
            return Err(model::Error::ResourceExhausted(
                "S3 spool already exceeds configured quota".to_owned(),
            ));
        }
        Ok(Self {
            used: AtomicU64::new(used),
            limit,
        })
    }
    pub fn reserve(&self, bytes: u64) -> S3Result<()> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|value| *value <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| s3s::s3_error!(SlowDown, "Spool quota exhausted"))
    }
    pub fn release(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
    pub fn remove(&self, path: &Path) -> S3Result<()> {
        match fs::metadata(path) {
            Ok(metadata) => {
                fs::remove_file(path).map_err(internal)?;
                self.release(metadata.len());
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(internal(error)),
        }
    }
    pub fn save_json(&self, path: &Path, value: &impl serde::Serialize) -> S3Result<()> {
        let bytes = serde_json::to_vec(value).map_err(internal)?;
        if bytes.len() > 64 * 1024 {
            return Err(s3s::s3_error!(InvalidRequest, "Metadata too large"));
        }
        let previous = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        self.reserve(bytes.len() as u64)?;
        let mut published = false;
        let result = (|| {
            let mut temporary =
                tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(internal)?;
            temporary.write_all(&bytes).map_err(internal)?;
            temporary.as_file().sync_all().map_err(internal)?;
            temporary.persist(path).map_err(internal)?;
            published = true;
            sync_dir(path.parent().unwrap())
        })();
        match result {
            Ok(()) => {
                self.release(previous);
                Ok(())
            }
            Err(error) => {
                self.release(if published {
                    previous
                } else {
                    bytes.len() as u64
                });
                Err(error)
            }
        }
    }
}

pub(crate) struct Spool {
    pub file: Option<tempfile::NamedTempFile>,
    pub bytes: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub crc32: u32,
    pub crc32c: Option<String>,
    pub crc64nvme: Option<String>,
    quota: Arc<Quota>,
}

pub(crate) enum SpoolReader {
    Empty,
    File(fs::File),
}
impl Read for SpoolReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Empty => Ok(0),
            Self::File(file) => file.read(output),
        }
    }
}

impl Spool {
    fn empty(quota: Arc<Quota>) -> Self {
        Self {
            file: None,
            bytes: 0,
            md5: [0; 16],
            sha256: [0; 32],
            crc32: 0,
            crc32c: None,
            crc64nvme: None,
            quota,
        }
    }
    pub fn new(path: &Path, quota: Arc<Quota>) -> S3Result<Self> {
        let mut spool = Self::empty(quota);
        spool.file = Some(tempfile::NamedTempFile::new_in(path).map_err(internal)?);
        Ok(spool)
    }
    pub fn reader(&self) -> S3Result<SpoolReader> {
        match &self.file {
            Some(file) => file.reopen().map(SpoolReader::File).map_err(internal),
            None if self.bytes == 0 => Ok(SpoolReader::Empty),
            None => Err(s3s::s3_error!(InternalError, "Missing nonempty spool")),
        }
    }
    pub fn persist(mut self, path: &Path) -> S3Result<()> {
        let previous = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if self.file.is_none() {
            if self.bytes != 0 {
                return Err(s3s::s3_error!(InternalError, "Missing nonempty spool"));
            }
            // Reference multipart keeps real data files, including durable empty parts.
            let file = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(internal)?;
            self.file = Some(file);
        }
        let file = self.file.take().unwrap();
        file.as_file().sync_all().map_err(internal)?;
        file.persist(path).map_err(internal)?;
        self.bytes = 0;
        self.quota.release(previous);
        sync_dir(path.parent().unwrap())
    }
    pub fn reserve_output(&mut self, length: u64) -> S3Result<()> {
        self.quota.reserve(length)?;
        self.bytes = length;
        Ok(())
    }
    /// Transfer the existing local charge to a durable native reservation; the transient file still drops.
    pub fn handoff(&mut self) {
        self.bytes = 0;
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        drop(self.file.take());
        self.quota.release(self.bytes);
    }
}

impl Gateway {
    pub(crate) async fn spool_body(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
    ) -> S3Result<Spool> {
        use s3s::crypto::Checksum as _;
        let wanted = |name: &str, algorithm: &str| {
            headers.contains_key(name)
                || headers
                    .get("x-amz-trailer")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.split(',').any(|part| part.trim() == name))
                || headers
                    .get("x-amz-sdk-checksum-algorithm")
                    .is_some_and(|value| value == algorithm)
        };
        let mut checksums = s3s::checksum::ChecksumHasher {
            crc32c: wanted("x-amz-checksum-crc32c", "CRC32C").then(s3s::crypto::Crc32c::new),
            crc64nvme: wanted("x-amz-checksum-crc64nvme", "CRC64NVME")
                .then(s3s::crypto::Crc64Nvme::new),
            ..Default::default()
        };
        let known_empty = body
            .as_ref()
            .is_none_or(|body| body.remaining_length().exact() == Some(0));
        let mut spool = if known_empty {
            Spool::empty(self.state.quota.clone())
        } else {
            let state = self.state.clone();
            self.blocking(move || {
                Spool::new(
                    &state.config.multipart_dir.join("temporary"),
                    state.quota.clone(),
                )
            })
            .await?
        };
        let mut file = spool
            .file
            .as_ref()
            .map(|file| {
                file.reopen()
                    .map(tokio::fs::File::from_std)
                    .map_err(internal)
            })
            .transpose()?;
        let mut md5 = Md5::new();
        let mut sha256 = Sha256::new();
        let mut crc32 = crc32fast::Hasher::new();
        if let Some(mut body) = body {
            while let Some(chunk) = body.next().await {
                let chunk =
                    chunk.map_err(|_| s3s::s3_error!(InvalidRequest, "Invalid request body"))?;
                let length = chunk.len() as u64;
                if length != 0 && known_empty {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                let next = spool
                    .bytes
                    .checked_add(length)
                    .filter(|next| *next <= self.state.config.max_object_bytes)
                    .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
                self.state.quota.reserve(length)?;
                spool.bytes = next;
                if let Some(file) = &mut file {
                    file.write_all(&chunk).await.map_err(internal)?;
                }
                md5.update(&chunk);
                sha256.update(&chunk);
                crc32.update(&chunk);
                checksums.update(&chunk);
            }
        }
        if let Some(file) = &mut file {
            // Complete pending writes for the next reader; ObjectService owns durable publication.
            file.flush().await.map_err(internal)?;
        }
        spool.md5 = md5.finalize().into();
        spool.sha256 = sha256.finalize().into();
        spool.crc32 = crc32.finalize();
        let extra = checksums.finalize();
        spool.crc32c = extra.checksum_crc32c;
        spool.crc64nvme = extra.checksum_crc64nvme;
        Ok(spool)
    }
}

pub(crate) fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> S3Result<T> {
    let file = fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            s3s::s3_error!(NoSuchUpload)
        } else {
            internal(error)
        }
    })?;
    if file.metadata().map_err(internal)?.len() > 64 * 1024 {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid persisted S3 metadata"
        ));
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(internal)?;
    serde_json::from_slice(&bytes).map_err(internal)
}
pub(crate) fn sync_dir(path: &Path) -> S3Result<()> {
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(internal)
}
pub(crate) fn internal(_error: impl std::fmt::Display) -> s3s::S3Error {
    s3s::s3_error!(InternalError)
}
pub(crate) fn random_id() -> S3Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(internal)?;
    Ok(hex::encode(bytes))
}
pub(crate) fn safe_id(id: &str) -> S3Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(())
}
