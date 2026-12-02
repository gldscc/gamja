//! Streaming HTTP body reception into `PreparingPut`, reserved `PutBuffer`, or bounded temp-file spill.

use futures_util::StreamExt;
use s3s::{S3Result, dto::StreamingBlob, stream::ByteStream};
use tokio::io::AsyncWriteExt;

use super::{
    PutBuffer, PutMemory, StagedBacking, StagedBody, hashes::BodyHashes, preparation,
    reserve_buffered,
};
use crate::{
    Gateway,
    server::{internal, md5_batch},
};

enum PlannedBacking {
    SpillOrEmpty,
    Buffered(PutBuffer),
    Prepared {
        expected: u64,
        put: Box<dyn contracts::puts::PreparingPut>,
    },
}

enum ReceiveSink {
    Empty,
    Buffered(PutBuffer),
    Spill(tokio::fs::File),
    Prepared {
        expected: u64,
        input: preparation::Preparation,
    },
}

impl Gateway {
    /// Stage a multipart upload part into bounded memory when a reservation is available,
    /// falling back to bounded temp-file spill for large or unreserved parts.
    pub(crate) async fn receive_part(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
    ) -> S3Result<StagedBody> {
        let expected_len = resolve_expected_len(declared, body.as_ref());
        let planned = self.plan_part_backing(expected_len);
        self.receive_body(body, headers, planned, expected_len, None)
            .await
    }

    /// Stage a single-PUT body under the owner/gateway memory budget when possible.
    /// Choose the backing before polling the request so a fallback never replays input.
    pub(crate) async fn receive_put(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
        object: (model::DatasetId, &str),
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<StagedBody> {
        let (dataset, key) = object;
        let expected_len = resolve_expected_len(declared, body.as_ref());
        let planned = self.plan_put_backing(expected_len, dataset, key)?;
        self.receive_body(body, headers, planned, expected_len, wire_digest)
            .await
    }

    fn plan_part_backing(&self, expected_len: Option<i64>) -> PlannedBacking {
        expected_len
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| reserve_buffered(&self.state.config, length, false))
            .map_or(PlannedBacking::SpillOrEmpty, PlannedBacking::Buffered)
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
                    && length as u64 <= self.state.config.limits.max_object_bytes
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
                    .map_or(PlannedBacking::SpillOrEmpty, PlannedBacking::Buffered)
            }
            None => bounded
                .and_then(|length| reserve_buffered(&self.state.config, length, true))
                .map_or(PlannedBacking::SpillOrEmpty, PlannedBacking::Buffered),
        })
    }

    async fn open_receive_sink(
        &self,
        planned: PlannedBacking,
        known_empty: bool,
        trace: bool,
    ) -> S3Result<(StagedBody, ReceiveSink)> {
        let multithread = tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        Ok(match planned {
            PlannedBacking::Buffered(buf) => (
                StagedBody::empty(self.state.quota.clone()),
                ReceiveSink::Buffered(buf),
            ),
            PlannedBacking::Prepared { expected, put } => {
                let charge = (multithread && expected >= (2 * preparation::QUEUE_BYTES) as u64)
                    .then(|| {
                        self.state.config.admission.memory_reserve.as_ref()?(
                            preparation::QUEUE_BYTES,
                        )
                        .ok()
                    })
                    .flatten();
                (
                    StagedBody::empty(self.state.quota.clone()),
                    ReceiveSink::Prepared {
                        expected,
                        input: preparation::Preparation::new(put, charge, trace),
                    },
                )
            }
            PlannedBacking::SpillOrEmpty if known_empty => (
                StagedBody::empty(self.state.quota.clone()),
                ReceiveSink::Empty,
            ),
            PlannedBacking::SpillOrEmpty => {
                let state = self.state.clone();
                let staged = self
                    .blocking(move || {
                        StagedBody::new_spill(
                            &state.config.multipart.multipart_dir.join("temporary"),
                            state.quota.clone(),
                        )
                    })
                    .await?;
                let file = match &staged.backing {
                    StagedBacking::Spill(file) => file
                        .reopen()
                        .map(tokio::fs::File::from_std)
                        .map_err(internal)?,
                    _ => return Err(s3s::s3_error!(InternalError, "Missing spill file")),
                };
                (staged, ReceiveSink::Spill(file))
            }
        })
    }

    async fn receive_body(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        planned: PlannedBacking,
        expected_len: Option<i64>,
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<StagedBody> {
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
            .and_then(|_| {
                self.state.config.admission.memory_reserve.as_ref()?(md5_batch::WINDOW).ok()
            });
        let md5_batched = batch_charge.is_some();
        let mut hashes = BodyHashes::new(headers, wire_digest, batch_charge);
        let known_empty = expected_len == Some(0)
            || body
                .as_ref()
                .is_none_or(|body| body.remaining_length().exact() == Some(0));
        let (mut staged, mut sink) = self.open_receive_sink(planned, known_empty, trace).await?;
        let mut ingress = super::super::request::body_ingress();
        let spilling = matches!(sink, ReceiveSink::Spill(_));
        // A spill-file write can outlive a single tokio::fs poll. Keep its original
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
                if known_empty {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                let next = staged
                    .bytes
                    .checked_add(length)
                    .filter(|next| *next <= self.state.config.limits.max_object_bytes)
                    .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
                let expected_limit = match &sink {
                    ReceiveSink::Buffered(buf) => Some(buf.expected),
                    ReceiveSink::Prepared { expected, .. } => Some(*expected),
                    ReceiveSink::Empty | ReceiveSink::Spill(_) => None,
                };
                if expected_limit.is_some_and(|expected| next > expected) {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                self.state.quota.reserve(length)?;
                staged.bytes = next;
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
                    ReceiveSink::Spill(file) => file.write_all(&chunk).await.map_err(internal)?,
                    ReceiveSink::Prepared { .. } | ReceiveSink::Empty => {}
                }
            }
        }
        if let ReceiveSink::Spill(file) = &mut sink {
            // Complete pending writes for the next reader; ObjectService owns durable publication.
            file.flush().await.map_err(internal)?;
        }
        let md5_parallel_bytes = hashes.finish(&mut staged)?;
        drop(digest_activity);
        match sink {
            ReceiveSink::Empty | ReceiveSink::Spill(_) => {}
            ReceiveSink::Buffered(buf) => {
                if staged.bytes != buf.expected {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                staged.backing = StagedBacking::Buffered(buf);
            }
            ReceiveSink::Prepared { expected, input } => {
                if staged.bytes != expected {
                    return Err(s3s::s3_error!(IncompleteBody));
                }
                let ((put, service), wait, parallel) = input.finish().await?;
                if trace {
                    model::log::info(
                        "s3_wire",
                        "prepared",
                        &[
                            model::log::Field::u64(
                                "request",
                                request_trace.as_ref().map_or(0, |trace| trace.id()),
                            ),
                            model::log::Field::u64("bytes", staged.bytes),
                            model::log::Field::u128("socket_us", socket_wait.as_micros()),
                            model::log::Field::u128("prepare_us", service.as_micros()),
                            model::log::Field::u128("hash_us", hash_time.as_micros()),
                            model::log::Field::u128("prepare_queue_us", wait.as_micros()),
                            model::log::Field::u64("parallel_prepare", u64::from(parallel)),
                            model::log::Field::u64("md5_batched", u64::from(md5_batched)),
                            model::log::Field::usize("md5_parallel_bytes", md5_parallel_bytes),
                        ],
                    );
                }
                staged.backing = StagedBacking::Prepared(put);
            }
        }
        Ok(staged)
    }
}

fn resolve_expected_len(declared: Option<i64>, body: Option<&StreamingBlob>) -> Option<i64> {
    declared.or_else(|| {
        body.and_then(|stream| stream.remaining_length().exact())
            .and_then(|length| i64::try_from(length).ok())
    })
}
