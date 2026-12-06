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
                        input: preparation::Preparation::new(put, charge),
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
        let request_trace = crate::server::request_trace();
        let (_digest_activity, mut hashes, _md5_batched) =
            self.begin_body_hashes(&planned, headers, wire_digest);
        let known_empty = expected_len == Some(0)
            || body
                .as_ref()
                .is_none_or(|body| body.remaining_length().exact() == Some(0));
        let (mut staged, mut sink) = self.open_receive_sink(planned, known_empty).await?;
        self.stream_body_chunks(
            body,
            &mut sink,
            &mut staged,
            &mut hashes,
            known_empty,
            request_trace.as_ref(),
        )
        .await?;
        hashes.finish(&mut staged)?;
        finalize_receive_sink(sink, &mut staged).await?;
        Ok(staged)
    }

    fn begin_body_hashes(
        &self,
        planned: &PlannedBacking,
        headers: &http::HeaderMap,
        wire_digest: Option<[u8; 32]>,
    ) -> (Option<md5_batch::BodyActivity<'_>>, BodyHashes, bool) {
        let digest_activity = match planned {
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
        let hashes = BodyHashes::new(headers, wire_digest, batch_charge);
        (digest_activity, hashes, md5_batched)
    }

    async fn stream_body_chunks(
        &self,
        body: Option<StreamingBlob>,
        sink: &mut ReceiveSink,
        staged: &mut StagedBody,
        hashes: &mut BodyHashes,
        known_empty: bool,
        request_trace: Option<&std::sync::Arc<model::io::trace::Trace>>,
    ) -> S3Result<()> {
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
                let receiving =
                    request_trace.map(|trace| trace.span(model::io::trace::Stage::Receive));
                let next = if !spilling && let Some(ingress) = &mut ingress {
                    std::future::poll_fn(|cx| ingress.poll(cx, |cx| body.poll_next_unpin(cx)))
                        .await?
                } else {
                    body.next().await
                };
                drop(receiving);
                let Some(chunk) = next else { break };
                let chunk =
                    chunk.map_err(|_| s3s::s3_error!(InvalidRequest, "Invalid request body"))?;
                if chunk.is_empty() {
                    continue;
                }
                self.process_body_chunk(&chunk, sink, staged, hashes, known_empty)
                    .await?;
            }
        }
        if let ReceiveSink::Spill(file) = sink {
            // Complete pending writes for the next reader; ObjectService owns durable publication.
            file.flush().await.map_err(internal)?;
        }
        Ok(())
    }

    async fn process_body_chunk(
        &self,
        chunk: &bytes::Bytes,
        sink: &mut ReceiveSink,
        staged: &mut StagedBody,
        hashes: &mut BodyHashes,
        known_empty: bool,
    ) -> S3Result<()> {
        if known_empty {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        let length = chunk.len() as u64;
        let next = staged
            .bytes
            .checked_add(length)
            .filter(|next| *next <= self.state.config.limits.max_object_bytes)
            .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
        let expected_limit = match sink {
            ReceiveSink::Buffered(buf) => Some(buf.expected),
            ReceiveSink::Prepared { expected, .. } => Some(*expected),
            ReceiveSink::Empty | ReceiveSink::Spill(_) => None,
        };
        if expected_limit.is_some_and(|expected| next > expected) {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        self.state.quota.reserve(length)?;
        staged.bytes = next;
        if let ReceiveSink::Prepared { input, .. } = sink {
            input.handle_size(chunk.len()).await?;
        }
        hashes
            .update(chunk, &self.state.md5_queue, async {
                if let ReceiveSink::Prepared { input, .. } = sink {
                    input.feed(chunk).await?;
                }
                Ok(())
            })
            .await?;
        match sink {
            ReceiveSink::Buffered(buf) => buf.data.extend_from_slice(chunk),
            ReceiveSink::Spill(file) => file.write_all(chunk).await.map_err(internal)?,
            ReceiveSink::Prepared { .. } | ReceiveSink::Empty => {}
        }
        Ok(())
    }
}

async fn finalize_receive_sink(sink: ReceiveSink, staged: &mut StagedBody) -> S3Result<()> {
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
            let put = input.finish().await?;
            staged.backing = StagedBacking::Prepared(put);
        }
    }
    Ok(())
}

fn resolve_expected_len(declared: Option<i64>, body: Option<&StreamingBlob>) -> Option<i64> {
    declared.or_else(|| {
        body.and_then(|stream| stream.remaining_length().exact())
            .and_then(|length| i64::try_from(length).ok())
    })
}
