use crate::{
    server::Gateway,
    wire::{self, Error, Reply, Result},
};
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
/// A HEAD response advertises the selected representation without opening a body stream.
pub(crate) fn head_object_reply(
    total: u64,
    media: &str,
    digest: &str,
    range: Option<(u64, u64)>,
) -> Reply {
    response_headers(total, media, digest, range)
}

impl Gateway {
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
                let _repo = state.lock_repository(&repo);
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
        Ok(head_object_reply(
            object.size,
            "application/octet-stream",
            &digest,
            range,
        ))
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
