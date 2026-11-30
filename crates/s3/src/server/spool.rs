use std::{
    fs,
    future::Future,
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

use super::md5_batch;
use crate::Gateway;

mod preparation;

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
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }
    pub fn remove(&self, path: &Path) -> S3Result<()> {
        match fs::metadata(path) {
            Ok(metadata) => match fs::remove_file(path) {
                Ok(()) => {
                    self.release(metadata.len());
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(internal(error)),
            },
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
        let parent = path.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
        let mut published = false;
        let result = (|| {
            let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(internal)?;
            temporary.write_all(&bytes).map_err(internal)?;
            temporary.as_file().sync_all().map_err(internal)?;
            temporary.persist(path).map_err(internal)?;
            published = true;
            sync_dir(parent)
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

pub(super) struct BodyHashes {
    md5: UploadMd5,
    sha256: UploadSha256,
    crc32: crc32fast::Hasher,
    additional: Option<s3s::checksum::ChecksumHasher>,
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
    fn new(
        headers: &http::HeaderMap,
        wire_digest: Option<[u8; 32]>,
        batch_charge: Option<Box<dyn Send>>,
    ) -> Self {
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
                || headers
                    .get("x-amz-checksum-algorithm")
                    .is_some_and(|value| value == algorithm)
        };
        let crc32c = wanted("x-amz-checksum-crc32c", "CRC32C").then(s3s::crypto::Crc32c::new);
        let crc64nvme =
            wanted("x-amz-checksum-crc64nvme", "CRC64NVME").then(s3s::crypto::Crc64Nvme::new);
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

    pub(super) fn finish(self, spool: &mut Spool) -> S3Result<usize> {
        let (digest, parallel_bytes) = match self.md5 {
            UploadMd5::Scalar(md5) => (md5.finalize().into(), 0),
            UploadMd5::Batched(md5) => md5.finish().map_err(internal)?,
        };
        spool.md5 = digest;
        spool.sha256 = match self.sha256 {
            UploadSha256::Compute(hasher) => hasher.finalize().into(),
            UploadSha256::VerifyOnRead(digest) => digest,
        };
        spool.crc32 = self.crc32.finalize();
        if let Some(additional) = self.additional {
            let extra = additional.finalize();
            spool.crc32c = extra.checksum_crc32c;
            spool.crc64nvme = extra.checksum_crc64nvme;
        }
        Ok(parallel_bytes)
    }
}

pub(crate) enum SpoolBacking {
    Empty,
    File(tempfile::NamedTempFile),
    Buffered(PutBuffer),
    Prepared(Box<dyn contracts::puts::PreparingPut>),
}

pub(crate) struct Spool {
    backing: SpoolBacking,
    pub bytes: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub crc32: u32,
    pub crc32c: Option<String>,
    pub crc64nvme: Option<String>,
    quota: Arc<Quota>,
}

enum PutMemory {
    Generic(Box<dyn Send>),
    Native(Box<dyn std::any::Any + Send>),
    Owner(contracts::puts::BufferedPut),
}

pub(crate) struct PutBuffer {
    data: Vec<u8>,
    expected: u64,
    memory: PutMemory,
}

impl PutBuffer {
    fn with_capacity(length: usize, memory: PutMemory) -> Option<Self> {
        let mut data = Vec::new();
        data.try_reserve_exact(length).ok()?;
        if data.capacity() > length {
            return None;
        }
        Some(Self {
            data,
            expected: length as u64,
            memory,
        })
    }

    pub(crate) fn publish(
        self,
        storage: &dyn contracts::ObjectService,
        dataset: model::DatasetId,
        key: &str,
        condition: model::ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<model::ObjectInfo> {
        match self.memory {
            PutMemory::Generic(_memory) => {
                storage.put_object_bytes(dataset, key, &self.data, condition, metadata)
            }
            PutMemory::Native(memory) => storage.put_verified_buffered(
                dataset,
                key,
                contracts::puts::VerifiedBufferedPut::new(
                    self.data,
                    self.expected as usize,
                    memory,
                )?,
                condition,
                metadata,
            ),
            PutMemory::Owner(plan) => plan.publish(self.data, condition, metadata),
        }
    }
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
    fn with_backing(quota: Arc<Quota>, backing: SpoolBacking) -> Self {
        Self {
            backing,
            bytes: 0,
            md5: [0; 16],
            sha256: [0; 32],
            crc32: 0,
            crc32c: None,
            crc64nvme: None,
            quota,
        }
    }
    fn empty(quota: Arc<Quota>) -> Self {
        Self::with_backing(quota, SpoolBacking::Empty)
    }
    pub fn new(path: &Path, quota: Arc<Quota>) -> S3Result<Self> {
        let file = tempfile::NamedTempFile::new_in(path).map_err(internal)?;
        Ok(Self::with_backing(quota, SpoolBacking::File(file)))
    }
    pub fn reader(&self) -> S3Result<SpoolReader> {
        match &self.backing {
            SpoolBacking::File(file) => file.reopen().map(SpoolReader::File).map_err(internal),
            SpoolBacking::Empty if self.bytes == 0 => Ok(SpoolReader::Empty),
            _ => Err(s3s::s3_error!(InternalError, "Missing nonempty spool")),
        }
    }
    pub(crate) fn file_mut(&mut self) -> Option<&mut fs::File> {
        match &mut self.backing {
            SpoolBacking::File(file) => Some(file.as_file_mut()),
            _ => None,
        }
    }
    pub(crate) fn take_buffered(&mut self) -> Option<PutBuffer> {
        match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::Buffered(buffer) => Some(buffer),
            other => {
                self.backing = other;
                None
            }
        }
    }
    pub(crate) fn take_prepared(&mut self) -> Option<Box<dyn contracts::puts::PreparingPut>> {
        match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::Prepared(put) => Some(put),
            other => {
                self.backing = other;
                None
            }
        }
    }
    pub fn persist(mut self, path: &Path) -> S3Result<()> {
        let parent = path.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
        let previous = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let file = match std::mem::replace(&mut self.backing, SpoolBacking::Empty) {
            SpoolBacking::File(file) => file,
            // Reference multipart keeps real data files, including durable empty parts.
            SpoolBacking::Empty if self.bytes == 0 => {
                tempfile::NamedTempFile::new_in(parent).map_err(internal)?
            }
            _ => return Err(s3s::s3_error!(InternalError, "Missing nonempty spool")),
        };
        file.as_file().sync_all().map_err(internal)?;
        file.persist(path).map_err(internal)?;
        self.bytes = 0;
        self.quota.release(previous);
        sync_dir(parent)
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
        self.backing = SpoolBacking::Empty;
        self.quota.release(self.bytes);
    }
}

enum PlannedBacking {
    Auto,
    Buffered(PutBuffer),
    Prepared {
        expected: u64,
        put: Box<dyn contracts::puts::PreparingPut>,
    },
}

enum ReceiveSink {
    Empty,
    Buffered(PutBuffer),
    File(tokio::fs::File),
    Prepared {
        expected: u64,
        input: preparation::Preparation,
    },
}

impl Gateway {
    pub(crate) async fn spool_body(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
    ) -> S3Result<Spool> {
        self.receive_body(body, headers, PlannedBacking::Auto, None)
            .await
    }

    /// A known-size ordinary PUT can retain its immutable body under the owner budget.
    /// Choose the backing before polling the request so a fallback never replays input.
    pub(crate) async fn receive_put(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
        object: (model::DatasetId, &str),
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<Spool> {
        let (dataset, key) = object;
        let expected_len = declared.or_else(|| {
            body.as_ref()
                .and_then(|stream| stream.remaining_length().exact())
                .and_then(|length| i64::try_from(length).ok())
        });
        let bounded = expected_len
            .and_then(|length| usize::try_from(length).ok())
            .filter(|&length| {
                length != 0
                    && length <= contracts::MAX_BUFFERED_PUT_BYTES
                    && length as u64 <= self.state.config.max_object_bytes
            });
        let prepared = if let Some(length) = bounded {
            self.state
                .storage
                .clone()
                .prepare_put(dataset, key, length)
                .map_err(crate::object::storage_error)?
                .map(|put| (length, put))
        } else {
            None
        };
        use contracts::puts::PutPreparation;
        let planned = match prepared {
            Some((length, PutPreparation::Ingest(put))) => PlannedBacking::Prepared {
                expected: length as u64,
                put,
            },
            Some((length, PutPreparation::Buffered(plan))) => {
                if !plan.matches(dataset, key, length) {
                    return Err(crate::object::storage_error(model::Error::Corruption(
                        "prepared PUT belongs to another request".into(),
                    )));
                }
                PutBuffer::with_capacity(length, PutMemory::Owner(plan))
                    .map_or(PlannedBacking::Auto, PlannedBacking::Buffered)
            }
            None => bounded
                .and_then(|length| {
                    let memory = match &self.state.config.put_memory_reserve {
                        Some(reserve) => PutMemory::Native(reserve(length).ok()?),
                        None => PutMemory::Generic(
                            self.state.config.memory_reserve.as_ref()?(length).ok()?,
                        ),
                    };
                    PutBuffer::with_capacity(length, memory)
                })
                .map_or(PlannedBacking::Auto, PlannedBacking::Buffered),
        };
        self.receive_body(body, headers, planned, wire_digest).await
    }

    async fn receive_body(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        planned: PlannedBacking,
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<Spool> {
        let trace = crate::object::put_trace();
        let request_trace = crate::server::request_trace();
        let mut socket_wait = std::time::Duration::ZERO;
        let mut hash_time = std::time::Duration::ZERO;
        let digest_activity = match &planned {
            PlannedBacking::Prepared { expected, .. } if *expected >= md5_batch::WINDOW as u64 => {
                Some(self.state.md5_queue.begin_body())
            }
            _ => None,
        };
        let batch_charge = digest_activity
            .as_ref()
            .filter(|activity| activity.has_peer())
            .and_then(|_| self.state.config.memory_reserve.as_ref()?(md5_batch::WINDOW).ok());
        let md5_batched = batch_charge.is_some();
        let mut hashes = BodyHashes::new(headers, wire_digest, batch_charge);
        let known_empty = body
            .as_ref()
            .is_none_or(|body| body.remaining_length().exact() == Some(0));
        let multithread = tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        let (mut spool, mut sink) = match planned {
            PlannedBacking::Buffered(buf) => (
                Spool::empty(self.state.quota.clone()),
                ReceiveSink::Buffered(buf),
            ),
            PlannedBacking::Prepared { expected, put } => {
                let charge = (multithread && expected >= (2 * preparation::QUEUE_BYTES) as u64)
                    .then(|| {
                        self.state.config.memory_reserve.as_ref()?(preparation::QUEUE_BYTES).ok()
                    })
                    .flatten();
                (
                    Spool::empty(self.state.quota.clone()),
                    ReceiveSink::Prepared {
                        expected,
                        input: preparation::Preparation::new(put, charge, trace),
                    },
                )
            }
            PlannedBacking::Auto if known_empty => {
                (Spool::empty(self.state.quota.clone()), ReceiveSink::Empty)
            }
            PlannedBacking::Auto => {
                let state = self.state.clone();
                let spool = self
                    .blocking(move || {
                        Spool::new(
                            &state.config.multipart_dir.join("temporary"),
                            state.quota.clone(),
                        )
                    })
                    .await?;
                let file = match &spool.backing {
                    SpoolBacking::File(file) => file
                        .reopen()
                        .map(tokio::fs::File::from_std)
                        .map_err(internal)?,
                    _ => return Err(s3s::s3_error!(InternalError, "Missing spool file")),
                };
                (spool, ReceiveSink::File(file))
            }
        };
        let mut ingress = super::request::body_ingress();
        let spilling = matches!(sink, ReceiveSink::File(_));
        // A file write can outlive a single tokio::fs poll. Keep its original
        // admission order and both leases through the final flush.
        if spilling && let Some(ingress) = &mut ingress {
            std::future::poll_fn(|cx| ingress.poll_permit(cx)).await?;
        }
        let _spill_slot = if spilling {
            super::request::storage_slot().await?
        } else {
            None
        };
        if let Some(mut body) = body {
            loop {
                let started = trace.then(std::time::Instant::now);
                let receiving = request_trace
                    .as_ref()
                    .map(|trace| trace.span(model::io::trace::Stage::Receive));
                let next = if !spilling && let Some(ingress) = &mut ingress {
                    std::future::poll_fn(|cx| ingress.poll(cx, |cx| body.poll_next_unpin(cx)))
                        .await?
                } else {
                    body.next().await
                };
                drop(receiving);
                if let Some(started) = started {
                    socket_wait += started.elapsed();
                }
                let Some(chunk) = next else { break };
                let chunk =
                    chunk.map_err(|_| s3s::s3_error!(InvalidRequest, "Invalid request body"))?;
                if chunk.is_empty() {
                    continue;
                }
                let length = chunk.len() as u64;
                if length != 0 && known_empty {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                let next = spool
                    .bytes
                    .checked_add(length)
                    .filter(|next| *next <= self.state.config.max_object_bytes)
                    .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
                let expected_limit = match &sink {
                    ReceiveSink::Buffered(buf) => Some(buf.expected),
                    ReceiveSink::Prepared { expected, .. } => Some(*expected),
                    ReceiveSink::Empty | ReceiveSink::File(_) => None,
                };
                if expected_limit.is_some_and(|expected| next > expected) {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                self.state.quota.reserve(length)?;
                spool.bytes = next;
                if let ReceiveSink::Prepared { input, .. } = &mut sink {
                    input.handle_size(chunk.len()).await?;
                }
                let started = trace.then(std::time::Instant::now);
                let mut preparing = std::time::Duration::ZERO;
                hashes
                    .update(&chunk, &self.state.md5_queue, async {
                        if let ReceiveSink::Prepared { input, .. } = &mut sink {
                            preparing = input.feed(&chunk).await?;
                        }
                        Ok(())
                    })
                    .await?;
                if let Some(started) = started {
                    hash_time += started.elapsed().saturating_sub(preparing);
                }
                match &mut sink {
                    ReceiveSink::Buffered(buf) => buf.data.extend_from_slice(&chunk),
                    ReceiveSink::File(file) => file.write_all(&chunk).await.map_err(internal)?,
                    ReceiveSink::Prepared { .. } | ReceiveSink::Empty => {}
                }
            }
        }
        if let ReceiveSink::File(file) = &mut sink {
            // Complete pending writes for the next reader; ObjectService owns durable publication.
            file.flush().await.map_err(internal)?;
        }
        let md5_parallel_bytes = hashes.finish(&mut spool)?;
        drop(digest_activity);
        match sink {
            ReceiveSink::Empty | ReceiveSink::File(_) => {}
            ReceiveSink::Buffered(buf) => spool.backing = SpoolBacking::Buffered(buf),
            ReceiveSink::Prepared { input, .. } => {
                let ((put, service), wait, parallel) = input.finish().await?;
                if trace {
                    eprintln!(
                        "s3_wire prepared request={} bytes={} socket_us={} prepare_us={} hash_us={} prepare_queue_us={} parallel_prepare={} md5_batched={} md5_parallel_bytes={}",
                        request_trace.as_ref().map_or(0, |trace| trace.id()),
                        spool.bytes,
                        socket_wait.as_micros(),
                        service.as_micros(),
                        hash_time.as_micros(),
                        wait.as_micros(),
                        u8::from(parallel),
                        u8::from(md5_batched),
                        md5_parallel_bytes
                    );
                }
                spool.backing = SpoolBacking::Prepared(put);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_release_saturates_at_zero_instead_of_underflow() {
        let dir = tempfile::tempdir().unwrap();
        let quota = Quota::open(dir.path(), 1_000).unwrap();

        quota.reserve(100).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 100);

        quota.release(500);
        assert_eq!(quota.used.load(Ordering::Acquire), 0);

        // Subsequent reserve up to full limit must succeed instead of failing with SlowDown.
        quota.reserve(1_000).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 1_000);
    }

    #[test]
    fn quota_remove_handles_missing_and_concurrent_deleted_file_without_double_release() {
        let dir = tempfile::tempdir().unwrap();
        let quota = Quota::open(dir.path(), 1_000).unwrap();

        let file_a = dir.path().join("part-a.bin");
        let file_b = dir.path().join("part-b.bin");

        quota.reserve(200).unwrap();
        fs::write(&file_a, vec![b'a'; 200]).unwrap();

        quota.reserve(100).unwrap();
        fs::write(&file_b, vec![b'b'; 100]).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 300);

        // First remove deletes file A and releases its 200 bytes.
        quota.remove(&file_a).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 100);

        // Removing the missing file again must succeed without releasing 200 bytes a second time.
        quota.remove(&file_a).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 100);

        // Removing a file already deleted by a concurrent cleanup must return Ok(())
        // without double-releasing or eroding file B's 100 bytes.
        let file_c = dir.path().join("part-c.bin");
        quota.reserve(200).unwrap();
        fs::write(&file_c, vec![b'c'; 200]).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 300);
        fs::remove_file(&file_c).unwrap();
        quota.release(200);
        quota.remove(&file_c).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 100);

        quota.remove(&file_b).unwrap();
        assert_eq!(quota.used.load(Ordering::Acquire), 0);

        // Concurrent removals of the same file must return Ok(()) without u64::MAX underflow
        // and leave the full quota reservable afterwards.
        let race_file = dir.path().join("race.bin");
        for _ in 0..20 {
            quota.reserve(200).unwrap();
            fs::write(&race_file, vec![b'x'; 200]).unwrap();

            std::thread::scope(|scope| {
                let first = scope.spawn(|| quota.remove(&race_file));
                let second = scope.spawn(|| quota.remove(&race_file));
                first.join().unwrap().unwrap();
                second.join().unwrap().unwrap();
            });

            assert_eq!(quota.used.load(Ordering::Acquire), 0);
        }
        quota.reserve(1_000).unwrap();
    }

    #[tokio::test]
    async fn body_hashes_preserve_contracts_and_skip_unrequested_extra_checksums() {
        let dir = tempfile::tempdir().unwrap();
        let quota = Arc::new(Quota::open(dir.path(), 1_000_000).unwrap());
        let queue = md5_batch::Queue::default();
        let payload = b"gamja-s3-spool-checksum-contract";

        // 1. Unrequested CRC32C/CRC64NVME + wire SigV4 SHA-256 skips SHA-256 hashing & extra hashers.
        let wire_digest = [0x42u8; 32];
        let headers = http::HeaderMap::new();
        let mut hashes = BodyHashes::new(&headers, Some(wire_digest), None);
        assert!(hashes.additional.is_none());
        hashes
            .update(payload, &queue, async { Ok(()) })
            .await
            .unwrap();
        let mut spool = Spool::empty(quota.clone());
        hashes.finish(&mut spool).unwrap();
        assert_eq!(spool.md5, <[u8; 16]>::from(Md5::digest(payload)));
        assert_eq!(spool.sha256, wire_digest);
        assert_eq!(spool.crc32, crc32fast::hash(payload));
        assert!(spool.crc32c.is_none());
        assert!(spool.crc64nvme.is_none());

        // 2. Requested CRC32C/CRC64NVME and non-wire SHA-256 compute all requested digests.
        let mut req_headers = http::HeaderMap::new();
        req_headers.insert("x-amz-trailer", "x-amz-checksum-crc32c".parse().unwrap());
        req_headers.insert("x-amz-checksum-algorithm", "CRC64NVME".parse().unwrap());
        let mut hashes = BodyHashes::new(&req_headers, None, None);
        assert!(hashes.additional.is_some());
        hashes
            .update(&payload[..10], &queue, async { Ok(()) })
            .await
            .unwrap();
        hashes
            .update(&payload[10..], &queue, async { Ok(()) })
            .await
            .unwrap();
        let mut spool = Spool::empty(quota);
        hashes.finish(&mut spool).unwrap();
        assert_eq!(spool.md5, <[u8; 16]>::from(Md5::digest(payload)));
        assert_eq!(spool.sha256, <[u8; 32]>::from(Sha256::digest(payload)));
        assert_eq!(spool.crc32, crc32fast::hash(payload));
        assert!(spool.crc32c.is_some());
        assert!(spool.crc64nvme.is_some());
    }

    #[test]
    fn put_buffer_pre_reserves_exact_capacity_without_reallocation() {
        let len = 64 * 1024;
        let mut buf = PutBuffer::with_capacity(len, PutMemory::Generic(Box::new(()))).unwrap();
        assert_eq!(buf.data.capacity(), len);
        let initial_ptr = buf.data.as_ptr();
        for _ in 0..64 {
            buf.data.extend_from_slice(&[0xAB; 1024]);
        }
        assert_eq!(buf.data.len(), len);
        assert_eq!(buf.data.capacity(), len);
        assert_eq!(buf.data.as_ptr(), initial_ptr);
    }
}
