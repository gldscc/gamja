use crate::{
    server::Gateway,
    wire::{self, Error, Reply, Result},
};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
mod read;
pub(crate) fn channel(
    state: &crate::server::State,
    length: u64,
) -> Result<(streaming::Writer, streaming::Receiver)> {
    streaming::channel(
        streaming::Config {
            buffer_bytes: state.config.stream_buffer_bytes,
            buffer_count: state.config.stream_buffer_count,
        },
        length,
        state.config.memory_reserve.as_ref(),
    )
    .map_err(Into::into)
}
impl Gateway {
    pub(crate) async fn object_reply(
        &self,
        object: model::ObjectInfo,
        media: String,
        digest: String,
        head: bool,
        range: Option<(u64, u64)>,
    ) -> Result<Reply> {
        let (offset, length) = range.unwrap_or((0, object.size));
        let mut response = response_headers(object.size, &media, &digest, range);
        if !head && length > 0 {
            let permit = self
                .state
                .workers
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::busy())?;
            if self.state.objects.verified_frames(&object).is_some() {
                let (mut writer, rx) = streaming::frame_channel(
                    streaming::Config {
                        buffer_bytes: self.state.config.stream_buffer_bytes,
                        buffer_count: self.state.config.stream_buffer_count,
                    },
                    length,
                    self.state.config.memory_reserve.as_ref(),
                )?;
                let producer = writer.hold_until_last_frame(Box::new(permit))?;
                let objects = self.state.objects.clone();
                tokio::task::spawn_blocking(move || {
                    let _producer = producer;
                    let mut writer = writer;
                    let result = objects
                        .verified_frames(&object)
                        .ok_or(model::Error::InvalidArgument("verified source unavailable"))
                        .and_then(|source| {
                            source.get_range_frames(&object, offset, length, &mut writer)
                        });
                    writer.finish(result.map_err(|_| {
                        std::io::Error::other("registry verified content read failed")
                    }));
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|value| (value.map(Frame::data), rx))
                });
                *response.body_mut() = StreamBody::new(stream).boxed_unsync();
                return Ok(response);
            }
            let (mut writer, rx) = channel(&self.state, length)?;
            let objects = self.state.objects.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let objects = objects;
                let result = objects.get_range(&object, offset, length, &mut writer);
                writer.finish(
                    result.map_err(|_| std::io::Error::other("registry content read failed")),
                );
            });
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|value| (value.map(Frame::data), rx))
            });
            *response.body_mut() = StreamBody::new(stream).boxed_unsync();
        }
        Ok(response)
    }
    pub(crate) async fn blob(
        &self,
        repo: String,
        digest: String,
        method: http::Method,
        headers: http::HeaderMap,
    ) -> Result<Reply> {
        if headers.get_all("range").iter().count() > 1 {
            return Err(Error::new(416, "SIZE_INVALID", "ambiguous range"));
        }
        if method == http::Method::DELETE {
            let repo_del = repo.clone();
            let digest_del = digest.clone();
            let deleted_cdc = self
                .work(move |state| {
                    let _repo = state.repositories[super::server::shard(&repo_del)]
                        .lock()
                        .map_err(|_| Error::busy())?;
                    crate::cdc::delete_blob(&state, &repo_del, &digest_del)
                })
                .await?;
            if deleted_cdc {
                return Ok(wire::empty(202));
            }
            let key = wire::blob_key(&repo, &digest);
            let object = self
                .work(move |state| {
                    state
                        .objects
                        .head_object(state.config.dataset, &key)
                        .map_err(|error| {
                            if matches!(error, model::Error::NotFound) {
                                Error::missing_blob()
                            } else {
                                error.into()
                            }
                        })
                })
                .await?;
            let key = wire::blob_key(&repo, &digest);
            self.work(move |state| {
                let _repo = state.repositories[super::server::shard(&repo)]
                    .lock()
                    .map_err(|_| Error::busy())?;
                state.objects.delete_object(
                    state.config.dataset,
                    &key,
                    model::ObjectCondition::Version(object.version),
                )?;
                Ok(())
            })
            .await?;
            return Ok(wire::empty(202));
        }

        let repo_cdc = repo.clone();
        let digest_cdc = digest.clone();
        if let Some((total, chunks)) = self
            .work(move |state| crate::cdc::load_blob(&state, &repo_cdc, &digest_cdc))
            .await?
        {
            let range = wire::range(headers.get("range"), total).map_err(|mut error| {
                error.range = Some(format!("bytes */{total}"));
                error
            })?;
            return self
                .cdc_reply(
                    total,
                    chunks,
                    "application/octet-stream".into(),
                    digest,
                    method == http::Method::HEAD,
                    range,
                )
                .await;
        }

        if method == http::Method::GET {
            let opened = self
                .open_object(wire::blob_key(&repo, &digest))
                .await
                .map_err(|error| {
                    if error.status == 404 {
                        Error::missing_blob()
                    } else {
                        error
                    }
                })?;
            let range = wire::range(headers.get("range"), opened.read.object.size).map_err(
                |mut error| {
                    error.range = Some(format!("bytes */{}", opened.read.object.size));
                    error
                },
            )?;
            return self.owned_object_reply(
                opened,
                "application/octet-stream".into(),
                digest,
                range,
            );
        }
        let key = wire::blob_key(&repo, &digest);
        let object = self
            .work(move |state| {
                state
                    .objects
                    .head_object(state.config.dataset, &key)
                    .map_err(|error| {
                        if matches!(error, model::Error::NotFound) {
                            Error::missing_blob()
                        } else {
                            error.into()
                        }
                    })
            })
            .await?;
        let range = wire::range(headers.get("range"), object.size).map_err(|mut error| {
            error.range = Some(format!("bytes */{}", object.size));
            error
        })?;
        self.object_reply(
            object,
            "application/octet-stream".into(),
            digest,
            method == http::Method::HEAD,
            range,
        )
        .await
    }

    async fn cdc_reply(
        &self,
        total: u64,
        chunks: Vec<crate::cdc::CdcChunkSpan>,
        media: String,
        digest: String,
        head: bool,
        range: Option<(u64, u64)>,
    ) -> Result<Reply> {
        let (offset, length) = range.unwrap_or((0, total));
        let mut response = response_headers(total, &media, &digest, range);
        if !head && length > 0 {
            let permit = self
                .state
                .workers
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::busy())?;
            let (mut writer, rx) = channel(&self.state, length)?;
            let objects = self.state.objects.clone();
            let dataset = self.state.config.dataset;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let result = crate::cdc::stream_range(
                    objects.as_ref(),
                    dataset,
                    &chunks,
                    total,
                    offset,
                    length,
                    &mut writer,
                );
                writer.finish(
                    result.map_err(|_| std::io::Error::other("registry CDC range read failed")),
                );
            });
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|value| (value.map(Frame::data), rx))
            });
            *response.body_mut() = StreamBody::new(stream).boxed_unsync();
        }
        Ok(response)
    }
}

fn response_headers(total: u64, media: &str, digest: &str, range: Option<(u64, u64)>) -> Reply {
    let (offset, length) = range.unwrap_or((0, total));
    let mut response = wire::empty(if range.is_some() { 206 } else { 200 });
    wire::header(&mut response, "content-type", media);
    wire::header(&mut response, "docker-content-digest", digest);
    wire::header(&mut response, "content-length", &length.to_string());
    wire::header(&mut response, "accept-ranges", "bytes");
    if range.is_some() {
        wire::header(
            &mut response,
            "content-range",
            &format!("bytes {}-{}/{}", offset, offset + length - 1, total),
        );
    }
    response
}
