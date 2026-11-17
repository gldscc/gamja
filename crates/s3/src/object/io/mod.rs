use super::{ObjectMeta, condition_matches, publish_object, read_meta, storage_error};
use crate::{
    Gateway,
    server::{Spool, spool::internal},
};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{
    S3Result,
    dto::{ETag, ETagCondition, StreamingBlob},
};
use std::io::Write;
impl Gateway {
    pub(crate) async fn stream_object(
        &self,
        object: ObjectInfo,
        offset: u64,
        length: u64,
    ) -> S3Result<StreamingBlob> {
        let permit = self.acquire_worker(true).await?;
        if self.state.storage.verified_frames(&object).is_some() {
            let (mut writer, receiver) = streaming::frame_channel(
                streaming::Config {
                    buffer_bytes: self.state.config.stream_buffer_bytes,
                    buffer_count: self.state.config.stream_buffer_count,
                },
                length,
                self.state.config.memory_reserve.as_ref(),
            )
            .map_err(storage_error)?;
            let producer = writer
                .hold_until_last_frame(Box::new(permit))
                .map_err(storage_error)?;
            let storage = self.state.storage.clone();
            tokio::task::spawn_blocking(move || {
                let _producer = producer;
                let mut writer = writer;
                let result = storage
                    .verified_frames(&object)
                    .ok_or(model::Error::InvalidArgument("verified source unavailable"))
                    .and_then(|source| {
                        source.get_range_frames(&object, offset, length, &mut writer)
                    });
                writer.finish(
                    result.map_err(|_| std::io::Error::other("verified Storage read failed")),
                );
            });
            let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
                receiver.recv().await.map(|item| (item, receiver))
            });
            return Ok(StreamingBlob::wrap(stream));
        }
        let (mut writer, receiver) = streaming::channel(
            streaming::Config {
                buffer_bytes: self.state.config.stream_buffer_bytes,
                buffer_count: self.state.config.stream_buffer_count,
            },
            length,
            self.state.config.memory_reserve.as_ref(),
        )
        .map_err(storage_error)?;
        let storage = self.state.storage.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let result = storage.get_range(&object, offset, length, &mut writer);
            writer.finish(result.map_err(|_| std::io::Error::other("Storage read failed")));
            drop(storage);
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

    pub(crate) async fn put_spool(
        &self,
        dataset: DatasetId,
        key: String,
        spool: Spool,
        mut metadata: ObjectMeta,
        expected: ObjectCondition,
    ) -> S3Result<ObjectInfo> {
        let state = self.state.clone();
        self.blocking(move || {
            let mut reader = spool.reader()?;
            publish_object(&state, dataset, &key, &mut reader, &mut metadata, expected)
        })
        .await
    }

    pub(crate) async fn download_spool(
        &self,
        object: ObjectInfo,
        offset: u64,
        length: u64,
    ) -> S3Result<Spool> {
        let state = self.state.clone();
        self.blocking(move || {
            let mut spool = Spool::new(
                &state.config.multipart_dir.join("temporary"),
                state.quota.clone(),
            )?;
            spool.reserve_output(length)?;
            let mut writer = LimitedWriter {
                inner: spool.file.as_mut().unwrap().as_file_mut(),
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
            Ok(spool)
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

struct LimitedWriter<'a> {
    inner: &'a mut std::fs::File,
    remaining: u64,
}

impl Write for LimitedWriter<'_> {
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
