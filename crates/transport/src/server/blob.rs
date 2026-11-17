use super::{ResponseBody, ServerState, limits, reply_error, response};
use crate::wire::{self, Decoder, Encoder};
use bytes::Bytes;
use contracts::BlobPort;
use http_body_util::{BodyExt, StreamBody};
use hyper::{Request, Response, body::Incoming};
use model::Error;
use std::{
    io::{self, Read, Write},
    sync::Arc,
};
use tokio_stream::StreamExt;

pub(super) async fn prepare(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let permit = match state.workers.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return reply_error(Error::ResourceExhausted("RPC workers are busy".into())),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    let mut input = limits::InputReader::new(receiver);
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut prefix = [0u8; 35];
        input.read_exact(&mut prefix)?;
        let (command, mut d) = Decoder::request(&prefix)?;
        if command != wire::PREPARE {
            return Err(Error::InvalidArgument("invalid Blob prepare command"));
        }
        let dataset = d.dataset()?;
        let operation = d.operation()?;
        d.finish()?;
        let receipt = service.prepare(dataset, operation, &mut input)?;
        let mut e = Encoder::response();
        e.receipt(&receipt);
        e.finish()
    });
    let pump = limits::pump(
        request.into_body(),
        sender,
        state.config.max_stream_bytes + 35,
        state.config.request_timeout,
    );
    let (_, result) = tokio::join!(pump, task);
    match result {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(error)) => reply_error(upload_error(error)),
        Err(_) => reply_error(Error::Backend(Box::new(io::Error::other(
            "RPC worker failed",
        )))),
    }
}

pub(super) async fn apply(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let permit = match state.workers.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return reply_error(Error::ResourceExhausted("RPC workers are busy".into())),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (command, mut d) = Decoder::request(&bytes)?;
        if command != wire::APPLY {
            return Err(Error::InvalidArgument("invalid Blob decision command"));
        }
        let decision = d.decision()?;
        d.finish()?;
        service.apply_decision(&decision)?;
        Encoder::response().finish()
    })
    .await;
    match result {
        Ok(Ok(b)) => response(200, b),
        Ok(Err(e)) => reply_error(e),
        Err(_) => reply_error(Error::Backend(Box::new(io::Error::other(
            "RPC worker failed",
        )))),
    }
}

pub(super) async fn read(
    request: Request<Incoming>,
    service: Arc<dyn BlobPort + Send + Sync>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let permit = match state.workers.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return reply_error(Error::ResourceExhausted("RPC workers are busy".into())),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(b) => b,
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
        Ok(v) => v,
        Err(e) => return reply_error(e),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if sender.blocking_send(wire::stream::prefix()).is_err() {
            return;
        }
        let mut output = StreamWriter {
            sender: sender.clone(),
            written: 0,
            expected: length,
        };
        let result = service
            .read_range(&receipt, offset, length, &mut output)
            .and_then(|_| {
                if output.written == length {
                    Ok(())
                } else {
                    Err(Error::Corruption(
                        "backend range returned wrong length".into(),
                    ))
                }
            });
        let _ = sender.blocking_send(wire::stream::terminal(result));
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(receiver)
        .map(|bytes| Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(bytes)));
    let body = StreamBody::new(stream).boxed_unsync();
    let mut response = Response::new(body);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-stream"),
    );
    response
}
struct StreamWriter {
    sender: tokio::sync::mpsc::Sender<Bytes>,
    written: u64,
    expected: u64,
}
fn upload_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            Error::ResourceExhausted("upload exceeds RPC server stream limit".into())
        }
        Error::Io(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut
            ) =>
        {
            Error::OutcomeUnknown(
                "upload stream interrupted; retry or query operation decision".into(),
            )
        }
        error => error,
    }
}
impl Write for StreamWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self
            .written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("range length overflow"))?;
        if end > self.expected {
            return Err(io::Error::other("backend range exceeds requested length"));
        }
        for chunk in bytes.chunks(wire::FRAME_BYTES) {
            self.sender
                .blocking_send(wire::stream::data(chunk))
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "RPC receiver disconnected")
                })?;
        }
        self.written = end;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
