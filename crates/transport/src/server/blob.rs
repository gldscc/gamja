use super::{ResponseBody, ServerState, limits, reply_error, work};
use crate::wire::{self, Decoder, Encoder};
use contracts::BlobPort;
use hyper::{Request, Response, body::Incoming};
use model::{Error, io::Class};
use std::sync::Arc;

pub(super) async fn prepare(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    work::upload_class(
        request.into_body(),
        &state,
        Class::Other,
        35,
        move |input| {
            let mut prefix = [0u8; 35];
            input.read_exact(&mut prefix)?;
            let (command, mut d) = Decoder::request(&prefix)?;
            if command != wire::PREPARE {
                return Err(Error::InvalidArgument("invalid Blob prepare command"));
            }
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            let receipt = service.prepare(dataset, operation, input)?;
            let mut e = Encoder::response();
            e.receipt(&receipt);
            e.finish()
        },
    )
    .await
}

pub(super) async fn apply(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), &state, Class::Other, move |bytes| {
        let (command, mut d) = Decoder::request(bytes)?;
        if command != wire::APPLY {
            return Err(Error::InvalidArgument("invalid Blob decision command"));
        }
        let decision = d.decision()?;
        d.finish()?;
        service.apply_decision(&decision)?;
        Encoder::response().finish()
    })
    .await
}

pub(super) async fn read(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(&state, Class::Other, wire::MAX_MESSAGE).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(e) => return reply_error(e),
    };
    let parsed = (|| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if command != wire::RANGE {
            return Err(Error::InvalidArgument("invalid Blob range command"));
        }
        let receipt = d.receipt()?;
        let offset = d.u64()?;
        let length = d.u64()?;
        d.finish()?;
        if length > state.config.max_stream_bytes
            || offset
                .checked_add(length)
                .is_none_or(|end| end > receipt.logical_bytes)
        {
            return Err(Error::InvalidArgument("invalid Blob range"));
        }
        Ok((receipt, offset, length))
    })();
    let (receipt, offset, length) = match parsed {
        Ok(range) => range,
        Err(e) => return reply_error(e),
    };
    work::stream(permit, length, move |output| {
        service.read_range(&receipt, offset, length, output)
    })
}
