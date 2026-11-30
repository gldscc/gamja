use std::future::Future;

use futures_util::StreamExt;
use md5::{Digest, Md5};
use s3s::{S3Result, dto::StreamingBlob, stream::ByteStream};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;

use super::{PutBuffer, PutMemory, Spool, SpoolBacking, internal, preparation};
use crate::{Gateway, server::md5_batch};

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
        let planned = self.plan_put_backing(expected_len, dataset, key)?;
        self.receive_body(body, headers, planned, wire_digest).await
    }

    fn plan_put_backing(
        &self,
        expected_len: Option<i64>,
        dataset: model::DatasetId,
        key: &str,
    ) -> S3Result<PlannedBacking> {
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
        Ok(match prepared {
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
        })
    }

    async fn open_receive_sink(
        &self,
        planned: PlannedBacking,
        known_empty: bool,
        trace: bool,
    ) -> S3Result<(Spool, ReceiveSink)> {
        let multithread = tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        Ok(match planned {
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
        })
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
        let (mut spool, mut sink) = self.open_receive_sink(planned, known_empty, trace).await?;
        let mut ingress = super::super::request::body_ingress();
        let spilling = matches!(sink, ReceiveSink::File(_));
        // A file write can outlive a single tokio::fs poll. Keep its original
        // admission order and both leases through the final flush.
        if spilling && let Some(ingress) = &mut ingress {
            std::future::poll_fn(|cx| ingress.poll_permit(cx)).await?;
        }
        let _spill_slot = if spilling {
            super::super::request::storage_slot().await?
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
