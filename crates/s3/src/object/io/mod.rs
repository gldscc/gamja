use super::{condition_matches, encode_meta, now, publish_object, read_meta, storage_error};
use crate::{
    Gateway,
    server::{StagedBody, internal, staging::reserve_buffered},
};
use contracts::object_meta::ObjectMeta;
use model::io::trace::read_failure;
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{
    S3Result,
    dto::{ETag, ETagCondition, StreamingBlob},
};
use std::io::Write;
struct InlineBytesStream {
    bytes: Option<bytes::Bytes>,
    _charge: parking_lot::Mutex<Box<dyn Send>>,
}

impl futures_util::Stream for InlineBytesStream {
    type Item = std::io::Result<bytes::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::task::Poll::Ready(self.bytes.take().map(Ok))
    }
}

pub(crate) struct OpenedRead {
    pub(crate) read: contracts::shard::ReadReply,
    permit: tokio::sync::OwnedSemaphorePermit,
}

pub(crate) struct GetReadRequest {
    pub(crate) dataset: DatasetId,
    pub(crate) key: String,
    pub(crate) range: Option<s3s::dto::Range>,
    pub(crate) if_match: Option<ETagCondition>,
    pub(crate) if_none_match: Option<ETagCondition>,
}

pub(crate) enum GetReadBody {
    Inline {
        bytes: bytes::Bytes,
        charge: Option<Box<dyn Send>>,
    },
    Stream(Box<OpenedRead>),
}

pub(crate) struct PreparedGet {
    pub(crate) meta: ObjectMeta,
    pub(crate) full_size: u64,
    pub(crate) range: std::ops::Range<u64>,
    pub(crate) body: GetReadBody,
}

impl Gateway {
    /// Opens a `GetObject` read and, for bounded bodies (`<= stream_buffer_bytes` or empty),
    /// completes the payload copy inside the same blocking worker hop to eliminate a second
    /// `spawn_blocking` dispatch and `frame_channel` allocation.
    pub(crate) async fn open_get(&self, req: GetReadRequest) -> S3Result<PreparedGet> {
        let permit = self.acquire_worker(true).await?;
        let storage = self.state.storage.clone();
        let inline_limit = self.state.config.limits.stream_buffer_bytes as u64;
        let memory_reserve = self.state.config.admission.memory_reserve.clone();
        crate::server::storage_task(move || {
            let request = contracts::shard::ReadRequest {
                dataset: req.dataset,
                key: &req.key,
                expected_version: None,
            };
            let read = contracts::shard::read(&storage, request)
                .inspect_err(|error| read_failure("s3_read_select", 0, 0, error))
                .map_err(storage_error)?;
            let meta = read_meta(&read.object)?;
            let etag = ETag::Strong(meta.etag.clone());
            if req
                .if_match
                .as_ref()
                .is_some_and(|condition| !condition_matches(condition, &etag))
            {
                return Err(s3s::s3_error!(PreconditionFailed));
            }
            if req
                .if_none_match
                .as_ref()
                .is_some_and(|condition| condition_matches(condition, &etag))
            {
                return Err(s3s::s3_error!(NotModified));
            }
            let full_size = read.object.size;
            let range = match req.range {
                Some(range) => range
                    .check(full_size)
                    .map_err(|_| s3s::s3_error!(InvalidRange))?,
                None => 0..full_size,
            };
            let length = range.end - range.start;
            if length == 0 {
                return Ok(PreparedGet {
                    meta,
                    full_size,
                    range,
                    body: GetReadBody::Inline {
                        bytes: bytes::Bytes::new(),
                        charge: None,
                    },
                });
            }
            if length <= inline_limit
                && let Ok(len_usize) = usize::try_from(length)
            {
                let charge = match memory_reserve.as_ref() {
                    Some(reserve) => Some(
                        reserve(len_usize)
                            .inspect_err(|error| {
                                read_failure("s3_output_reservation", length, 0, error);
                            })
                            .map_err(storage_error)?,
                    ),
                    None => None,
                };
                let mut buf = Vec::with_capacity(len_usize);
                let mut writer = LimitedWriter {
                    inner: &mut buf,
                    remaining: length,
                };
                if let Err(error) = read.body.copy(range.start, length, &mut writer) {
                    read_failure(
                        "s3_read_body",
                        length,
                        length.saturating_sub(writer.remaining),
                        &error,
                    );
                    return Err(storage_error(error));
                }
                if writer.remaining != 0 {
                    return Err(s3s::s3_error!(
                        InternalError,
                        "Storage returned truncated data"
                    ));
                }
                drop(permit);
                return Ok(PreparedGet {
                    meta,
                    full_size,
                    range,
                    body: GetReadBody::Inline {
                        bytes: bytes::Bytes::from(buf),
                        charge,
                    },
                });
            }
            Ok(PreparedGet {
                meta,
                full_size,
                range,
                body: GetReadBody::Stream(Box::new(OpenedRead { read, permit })),
            })
        })
        .await
        .map_err(|_| s3s::s3_error!(InternalError))?
    }

    pub(crate) fn finish_get_body(
        &self,
        body: GetReadBody,
        offset: u64,
        length: u64,
    ) -> S3Result<StreamingBlob> {
        match body {
            GetReadBody::Inline {
                bytes,
                charge: None,
            } => Ok(StreamingBlob::from(bytes)),
            GetReadBody::Inline {
                bytes,
                charge: Some(charge),
            } => Ok(StreamingBlob::wrap(InlineBytesStream {
                bytes: Some(bytes),
                _charge: parking_lot::Mutex::new(charge),
            })),
            GetReadBody::Stream(opened) => self.stream_read_body(*opened, offset, length),
        }
    }

    #[cfg(test)]
    pub(crate) async fn open_with_meta(
        &self,
        dataset: DatasetId,
        key: String,
    ) -> S3Result<(OpenedRead, ObjectMeta)> {
        let permit = self.acquire_worker(true).await?;
        let storage = self.state.storage.clone();
        crate::server::storage_task(move || {
            let request = contracts::shard::ReadRequest {
                dataset,
                key: &key,
                expected_version: None,
            };
            let read = contracts::shard::read(&storage, request)
                .inspect_err(|error| read_failure("s3_read_select", 0, 0, error))
                .map_err(storage_error)?;
            let meta = read_meta(&read.object)?;
            Ok((OpenedRead { read, permit }, meta))
        })
        .await
        .map_err(|_| s3s::s3_error!(InternalError))?
    }
    pub(crate) fn stream_read_body(
        &self,
        opened: OpenedRead,
        offset: u64,
        length: u64,
    ) -> S3Result<StreamingBlob> {
        let frames = opened.read.body.supports_frames();
        let (mut writer, receiver) = streaming::frame_channel(
            streaming::Config {
                buffer_bytes: self.state.config.limits.stream_buffer_bytes,
                buffer_count: self.state.config.limits.stream_buffer_count,
            },
            length,
            self.state.config.admission.memory_reserve.as_ref(),
        )
        .inspect_err(|error| read_failure("s3_output_reservation", length, 0, error))
        .map_err(storage_error)?;
        let OpenedRead { read, permit } = opened;
        let body = read.body;
        let producer = writer
            .hold_until_last_frame(Box::new(permit))
            .map_err(storage_error)?;
        crate::server::storage_task(move || {
            let _producer = producer;
            let mut writer = writer;
            let result = if frames {
                body.frames(offset, length, &mut writer)
            } else {
                body.copy(
                    offset,
                    length,
                    &mut contracts::frames::CopyWriter(&mut writer),
                )
            };
            if let Err(error) = &result {
                read_failure(
                    "s3_read_body",
                    length,
                    length.saturating_sub(writer.remaining_bytes()),
                    error,
                );
            }
            writer.finish(result.map_err(|_| std::io::Error::other("owned Storage read failed")));
        });
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        Ok(StreamingBlob::wrap(stream))
    }
    pub(crate) async fn head_with_meta(
        &self,
        dataset: DatasetId,
        key: String,
    ) -> S3Result<(ObjectInfo, ObjectMeta)> {
        let state = self.state.clone();
        self.blocking(move || {
            let object = state
                .storage
                .head_object(dataset, &key)
                .map_err(storage_error)?;
            let meta = read_meta(&object)?;
            Ok((object, meta))
        })
        .await
    }

    pub(crate) async fn put_staged(
        &self,
        dataset: DatasetId,
        key: String,
        mut staged: StagedBody,
        mut metadata: ObjectMeta,
        expected: ObjectCondition,
    ) -> S3Result<ObjectInfo> {
        if let Some(session) = staged.take_prepared() {
            metadata.modified = now();
            let input = contracts::puts::VerifiedPut {
                condition: expected,
                metadata: encode_meta(&metadata)?,
                hold: Box::new((staged, crate::server::hold_request())),
            };
            return session.publish(input, self).await.map_err(storage_error);
        }
        let state = self.state.clone();
        let waiting = super::put_trace().then(std::time::Instant::now);
        self.blocking(move || {
            if let Some(waiting) = waiting {
                model::log::info(
                    "s3_wire",
                    "worker",
                    &[
                        model::log::Field::u64("bytes", staged.bytes),
                        model::log::Field::u128("wait_us", waiting.elapsed().as_micros()),
                    ],
                );
            }
            if let Some(bytes) = staged.take_buffered() {
                metadata.modified = now();
                return bytes
                    .publish(
                        state.storage.as_ref(),
                        dataset,
                        &key,
                        expected,
                        &encode_meta(&metadata)?,
                    )
                    .map_err(storage_error);
            }
            let mut reader = staged.reader()?;
            publish_object(&state, dataset, &key, &mut reader, &mut metadata, expected)
        })
        .await
    }

    pub(crate) async fn download_staged(
        &self,
        object: ObjectInfo,
        offset: u64,
        length: u64,
    ) -> S3Result<StagedBody> {
        let state = self.state.clone();
        self.blocking(move || {
            if length == 0 {
                state
                    .storage
                    .get_range(&object, offset, 0, &mut std::io::sink())
                    .map_err(storage_error)?;
                return Ok(StagedBody::empty(state.quota.clone()));
            }
            if let Some(mut buffer) = usize::try_from(length)
                .ok()
                .and_then(|size| reserve_buffered(&state.config, size, true))
            {
                let mut staged = StagedBody::empty(state.quota.clone());
                staged.reserve_output(length)?;
                let mut writer = LimitedWriter {
                    inner: &mut buffer.data,
                    remaining: length,
                };
                state
                    .storage
                    .get_range(&object, offset, length, &mut writer)
                    .map_err(storage_error)?;
                if writer.remaining != 0 {
                    return Err(s3s::s3_error!(
                        InternalError,
                        "Storage returned truncated data"
                    ));
                }
                staged.set_buffered(buffer);
                return Ok(staged);
            }
            let mut staged = StagedBody::new_spill(
                &state.config.multipart.multipart_dir.join("temporary"),
                state.quota.clone(),
            )?;
            staged.reserve_output(length)?;
            let mut writer = LimitedWriter {
                inner: staged
                    .spill_file_mut()
                    .ok_or_else(|| s3s::s3_error!(InternalError, "Missing download spill file"))?,
                remaining: length,
            };
            state
                .storage
                .get_range(&object, offset, length, &mut writer)
                .map_err(storage_error)?;
            if writer.remaining != 0 {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Storage returned truncated data"
                ));
            }
            writer.inner.flush().map_err(internal)?;
            Ok(staged)
        })
        .await
    }

    pub(crate) async fn check_write_condition(
        &self,
        dataset: DatasetId,
        key: &str,
        if_match: Option<&ETagCondition>,
        if_none: Option<&ETagCondition>,
    ) -> S3Result<ObjectCondition> {
        if if_match.is_none() && if_none.is_none() {
            return Ok(ObjectCondition::Any);
        }
        match self.head_with_meta(dataset, key.to_owned()).await {
            Ok((object, meta)) => {
                let etag = ETag::Strong(meta.etag);
                if if_match.is_some_and(|condition| !condition_matches(condition, &etag))
                    || if_none.is_some_and(|condition| condition_matches(condition, &etag))
                {
                    return Err(s3s::s3_error!(PreconditionFailed));
                }
                Ok(ObjectCondition::Version(object.version))
            }
            Err(error) if error.code() == &s3s::S3ErrorCode::NoSuchKey => {
                if if_match.is_some() {
                    Err(s3s::s3_error!(PreconditionFailed))
                } else {
                    Ok(ObjectCondition::Missing)
                }
            }
            Err(error) => Err(error),
        }
    }
}

struct LimitedWriter<'a, W: Write> {
    inner: &'a mut W,
    remaining: u64,
}

impl<W: Write> Write for LimitedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("storage exceeded requested range"));
        }
        let count = self.inner.write(bytes)?;
        self.remaining -= count as u64;
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests;
