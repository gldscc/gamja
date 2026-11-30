//! The bounded blocking handoff used by the owner protocols.
use super::{
    ResponseBody, ServerState,
    limits::{self, InboundBody},
    reply_error, response,
};
use crate::wire;
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hyper::Response;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Operation, Stage, Trace},
    },
};
use std::{
    io::{self, Read, Write},
    sync::Arc,
};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};

pub(crate) struct Work {
    _worker: OwnedSemaphorePermit,
    credit: Option<contracts::admission::Credit>,
    memory: Vec<Box<dyn Send + Sync>>,
    bytes: usize,
    class: Class,
    pub(super) trace: Option<Arc<Trace>>,
}

impl Work {
    pub(crate) fn extend(&mut self, state: &ServerState, bytes: usize) -> Result<()> {
        let delta = bytes.saturating_sub(self.bytes);
        if delta == 0 {
            return Ok(());
        }
        if let Some(credit) = &mut self.credit {
            credit.extend_bytes(bytes)?;
        }
        if let Some(reserve) = &state.config.memory_reserve {
            self.memory.push(reserve(delta)?);
        }
        self.bytes = bytes;
        Ok(())
    }
}

pub(crate) async fn admit_class(state: &ServerState, class: Class, bytes: usize) -> Result<Work> {
    let trace = Trace::begin(class, Operation::Other);
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    let credit = match &state.config.node_credits {
        Some(credits) => Some(
            credits
                .acquire_async(class, bytes, deadline)
                .await?
                .observe(trace.as_ref()),
        ),
        None => None,
    };
    if let Some(trace) = &trace {
        trace.mark(Stage::BytesAdmitted);
        trace.mark(Stage::Admitted);
    }
    let worker = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceExhausted("RPC workers are busy".into()))?;
    let memory = state
        .config
        .memory_reserve
        .as_ref()
        .map(|reserve| reserve(bytes))
        .transpose()?;
    Ok(Work {
        _worker: worker,
        credit,
        memory: memory.into_iter().collect(),
        bytes,
        class,
        trace,
    })
}

pub(crate) async fn message_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    dispatch: impl FnOnce(&[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match prepare_message_bytes(body, state, class, wire::MAX_MESSAGE).await
    {
        Ok(message) => message,
        Err(error) => return reply_error(error),
    };
    run_message(prepared, move || dispatch(&bytes)).await
}

pub(super) struct PreparedMessage {
    permit: Work,
    queued: Option<trace::Span>,
}

impl PreparedMessage {
    pub(super) fn new(permit: Work) -> Self {
        let queued = permit
            .trace
            .as_ref()
            .map(|trace| trace.span(Stage::StorageQueue));
        Self { permit, queued }
    }

    pub(super) fn trace(&self) -> Option<&Arc<Trace>> {
        self.permit.trace.as_ref()
    }

    pub(super) fn observe_worker_start(&mut self) {
        let first = self.queued.take().is_some();
        if let Some(trace) = self.trace()
            && first
        {
            trace.mark(Stage::WorkerStart);
        }
    }

    pub(super) fn observe_worker_done(&self) {
        if let Some(trace) = self.trace() {
            trace.mark(Stage::WorkerDone);
        }
    }

    pub(super) fn execute<T>(&mut self, dispatch: impl FnOnce() -> T) -> T {
        self.observe_worker_start();
        let result = trace::with_trace(self.permit.trace.clone(), || {
            let _storage = self.trace().map(|trace| trace.span(Stage::Storage));
            model::io::with_class(self.permit.class, dispatch)
        });
        self.observe_worker_done();
        result
    }
}

pub(super) async fn prepare_message_bytes(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Bytes)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = read_body_bytes(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}

/// Collect an [`InboundBody`] as [`Bytes`] without copying when it arrives in a single frame.
async fn read_body_bytes(
    mut body: InboundBody,
    limit: usize,
    timeout: std::time::Duration,
) -> Result<Bytes> {
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body.size_hint_upper().and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let limit = declared.unwrap_or(limit);
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;
    while let Some(chunk) = tokio::time::timeout_at(deadline, body.next_chunk())
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC request body timed out".into()))?
    {
        let data = chunk?;
        if data.is_empty() {
            continue;
        }
        if let Some(vec) = &mut acc {
            append_bounded_chunk(vec, &data, limit)?;
        } else if let Some(prev) = first.take() {
            let total = prev
                .len()
                .checked_add(data.len())
                .ok_or_else(|| Error::ResourceExhausted("RPC request body exceeds limit".into()))?;
            if total > limit {
                return Err(Error::ResourceExhausted(
                    "RPC request body exceeds limit".into(),
                ));
            }
            let mut vec = Vec::with_capacity(declared.unwrap_or(limit.min(4096)).max(total));
            vec.extend_from_slice(&prev);
            vec.extend_from_slice(&data);
            acc = Some(vec);
        } else if data.len() > limit {
            return Err(Error::ResourceExhausted(
                "RPC request body exceeds limit".into(),
            ));
        } else {
            first = Some(data);
        }
    }
    if let Some(vec) = acc {
        Ok(Bytes::from(vec))
    } else {
        Ok(first.unwrap_or_default())
    }
}

fn append_bounded_chunk(vec: &mut Vec<u8>, data: &[u8], limit: usize) -> Result<()> {
    if data.len() > limit.saturating_sub(vec.len()) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let total = vec.len() + data.len();
    if total > vec.capacity() {
        let capacity = vec.capacity().saturating_mul(2).clamp(total, limit);
        vec.try_reserve_exact(capacity - vec.len())
            .map_err(|_| Error::ResourceExhausted("RPC body allocation failed".into()))?;
    }
    vec.extend_from_slice(data);
    Ok(())
}

pub(super) async fn prepare_message_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
) -> Result<(PreparedMessage, Vec<u8>)> {
    prepare_message_bounded(body, state, class, wire::MAX_MESSAGE).await
}

pub(super) async fn prepare_message_bounded(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Vec<u8>)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = limits::body(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}

pub(super) async fn run_message(
    prepared: PreparedMessage,
    dispatch: impl FnOnce() -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    run_message_then(prepared, dispatch, |result| result).await
}

pub(super) async fn run_message_then<T: Send + 'static>(
    mut prepared: PreparedMessage,
    dispatch: impl FnOnce() -> Result<T> + Send + 'static,
    finished: impl FnOnce(Result<T>) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let trace = prepared.trace().cloned();
    let result = tokio::task::spawn_blocking(move || {
        let result = prepared.execute(dispatch);
        drop(prepared);
        finished(result)
    })
    .await;
    observed_reply(finish(result), trace.as_ref())
}

pub(super) fn observed_reply(
    mut response: Response<ResponseBody>,
    trace: Option<&Arc<Trace>>,
) -> Response<ResponseBody> {
    if let Some(trace) = trace {
        trace.set_status(u32::from(response.status().as_u16()));
        trace.mark(Stage::ReplyReady);
    }
    trace_header(&mut response, trace.map(Arc::as_ref));
    response
}

fn trace_header(response: &mut Response<ResponseBody>, trace: Option<&Trace>) {
    if let Some(trace) = trace {
        response.headers_mut().insert(
            trace::RESPONSE_ID_HEADER,
            hyper::header::HeaderValue::from(trace.id()),
        );
    }
}

pub(crate) async fn upload_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    prefix_limit: usize,
    dispatch: impl FnOnce(&mut dyn Read) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let permit = match admit_class(state, class, prefix_limit + 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    let (sender, receiver) = mpsc::channel(2);
    let task = tokio::task::spawn_blocking(move || {
        let _hold = &permit;
        model::io::with_class(permit.class, || {
            dispatch(&mut limits::InputReader::new(receiver))
        })
        .map_err(upload_error)
    });
    let (_, result) = tokio::join!(
        limits::pump(
            body,
            sender,
            state.config.max_stream_bytes + prefix_limit as u64,
            state.config.request_timeout
        ),
        task
    );
    finish(result)
}

pub(crate) async fn upload_prefixed_class(
    prefixed: Bytes,
    body: InboundBody,
    state: &ServerState,
    class: Class,
    prefix_limit: usize,
    max_body_bytes: u64,
    dispatch: impl FnOnce(&mut dyn Read) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let permit = match admit_class(state, class, prefix_limit + 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    let (sender, receiver) = mpsc::channel(2);
    let task = tokio::task::spawn_blocking(move || {
        let _hold = &permit;
        model::io::with_class(permit.class, || {
            dispatch(&mut limits::InputReader::new(receiver))
        })
        .map_err(upload_error)
    });
    let timeout = state.config.request_timeout;
    let pump = async move {
        let mut sent = 0u64;
        for chunk in prefixed.chunks(wire::FRAME_BYTES) {
            sent = match sent.checked_add(chunk.len() as u64) {
                Some(n) if n <= max_body_bytes => n,
                _ => {
                    let _ = sender
                        .send(limits::Input::Failed(io::ErrorKind::FileTooLarge))
                        .await;
                    return;
                }
            };
            if sender
                .send(limits::Input::Data(Bytes::copy_from_slice(chunk)))
                .await
                .is_err()
            {
                return;
            }
        }
        limits::pump(body, sender, max_body_bytes - sent, timeout).await;
    };
    let (_, result) = tokio::join!(pump, task);
    finish(result)
}

fn finish(
    result: std::result::Result<Result<Vec<u8>>, tokio::task::JoinError>,
) -> Response<ResponseBody> {
    match result {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(e)) => reply_error(e),
        Err(_) => reply_error(Error::Backend(Box::new(io::Error::other(
            "RPC worker failed",
        )))),
    }
}

pub(crate) fn stream(
    permit: Work,
    length: u64,
    read: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |_| {
        copy_stream(sender, length, true, |output| read(output))
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

/// Stream up to `max_length` bytes (`0..=max_length`) framed in `GAMJAB01`.
pub(crate) fn stream_bounded(
    permit: Work,
    max_length: u64,
    read: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |_| {
        copy_stream(sender, max_length, false, |output| read(output))
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

struct RetainedFrame {
    bytes: Vec<u8>,
    _permit: Arc<Work>,
}

impl AsRef<[u8]> for RetainedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn single_frame_stream(
    permit: Work,
    length: usize,
    read: impl FnOnce(&mut [u8]) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |work| {
        copy_stream(sender, length as u64, true, |output| {
            let bytes = wire::stream::fill_frame(length, read)?;
            // Hyper may retain the frame past the lifetime of the response body.
            output.send_frame(Bytes::from_owner(RetainedFrame {
                bytes,
                _permit: work.clone(),
            }))?;
            output.remaining = 0;
            Ok(())
        })
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

const STREAM_FRAMES: usize = 2;

fn spawn_stream(
    permit: Work,
    read: impl FnOnce(&Arc<Work>) -> Option<(mpsc::Sender<Bytes>, Result<()>)> + Send + 'static,
) -> Arc<Work> {
    let permit = Arc::new(permit);
    let executing = permit.clone();
    let queued = permit
        .trace
        .as_ref()
        .map(|trace| trace.span(Stage::StorageQueue));
    if let Some(trace) = &permit.trace {
        trace.blocking_submitted();
    }
    tokio::task::spawn_blocking(move || {
        let _hold = &executing;
        drop(queued);
        if let Some(trace) = &executing.trace {
            trace.blocking_started();
            trace.mark(Stage::WorkerStart);
        }
        let result = trace::with_trace(executing.trace.clone(), || {
            let _storage = executing
                .trace
                .as_ref()
                .map(|trace| trace.span(Stage::Storage));
            model::io::with_class(executing.class, || read(&executing))
        });
        if let Some(trace) = &executing.trace {
            let ok = result.as_ref().is_some_and(|(_, result)| result.is_ok());
            trace.set_status(if ok { 200 } else { 500 });
            trace.mark(Stage::WorkerDone);
            trace.mark(Stage::ReplyReady);
        }
        if let Some((sender, result)) = result {
            let _ = sender.blocking_send(wire::stream::terminal(result));
        }
    });
    permit
}

fn copy_stream(
    sender: mpsc::Sender<Bytes>,
    length: u64,
    exact: bool,
    read: impl FnOnce(&mut Output<'_>) -> Result<()>,
) -> Option<(mpsc::Sender<Bytes>, Result<()>)> {
    if sender.blocking_send(wire::stream::prefix()).is_err() {
        return None;
    }
    let mut output = Output {
        sender: &sender,
        remaining: length,
    };
    let result = read(&mut output).and_then(|()| {
        if !exact || output.remaining == 0 {
            Ok(())
        } else {
            Err(Error::Corruption(
                "backend range returned wrong length".into(),
            ))
        }
    });
    Some((sender, result))
}

fn stream_response(
    permit: Arc<Work>,
    stream: impl Stream<Item = Bytes> + Send + 'static,
) -> Response<ResponseBody> {
    let trace = permit.trace.clone();
    let stream = stream.map(move |bytes| {
        let _hold = &permit;
        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(bytes))
    });
    let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-stream"),
    );
    trace_header(&mut response, trace.as_deref());
    response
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
            Error::OutcomeUnknown("upload stream interrupted; query operation decision".into())
        }
        error => error,
    }
}

struct Output<'a> {
    sender: &'a mpsc::Sender<Bytes>,
    remaining: u64,
}
impl Output<'_> {
    fn send_frame(&self, frame: Bytes) -> io::Result<()> {
        self.sender
            .blocking_send(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RPC receiver disconnected"))
    }
}

impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("backend range exceeds requested length"));
        }
        for chunk in bytes.chunks(wire::FRAME_BYTES) {
            self.send_frame(wire::stream::data(chunk))?;
        }
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn read_body_bytes_preserves_zero_copy_single_frame_and_multi_chunk_integrity() {
        // 0-byte Mux body
        let (_tx0, rx0) = mpsc::channel(1);
        let empty = read_body_bytes(
            InboundBody::Mux {
                declared_len: Some(0),
                rx: rx0,
                eof: true,
            },
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(empty.is_empty());

        // Single-frame Mux body: zero-copy pointer preservation (no Bytes -> Vec<u8> copy)
        let original = Bytes::from(vec![0xABu8; 4096]);
        let expected_ptr = original.as_ptr();
        let (tx1, rx1) = mpsc::channel(2);
        tx1.send(Ok(original)).await.unwrap();
        drop(tx1);
        let single = read_body_bytes(
            InboundBody::Mux {
                declared_len: Some(4096),
                rx: rx1,
                eof: false,
            },
            8192,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(single.len(), 4096);
        assert_eq!(single.as_ptr(), expected_ptr);

        // Multi-chunk Mux body concatenates cleanly and respects bounds
        let (tx2, rx2) = mpsc::channel(4);
        tx2.send(Ok(Bytes::from_static(b""))).await.unwrap();
        tx2.send(Ok(Bytes::from_static(b"hello "))).await.unwrap();
        tx2.send(Ok(Bytes::from_static(b"world!"))).await.unwrap();
        drop(tx2);
        let multi = read_body_bytes(
            InboundBody::Mux {
                declared_len: None,
                rx: rx2,
                eof: false,
            },
            64,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(multi, Bytes::from_static(b"hello world!"));

        // Exceeding limit fails with ResourceExhausted
        let (tx3, rx3) = mpsc::channel(2);
        tx3.send(Ok(Bytes::from(vec![1u8; 32]))).await.unwrap();
        tx3.send(Ok(Bytes::from(vec![2u8; 33]))).await.unwrap();
        drop(tx3);
        let over = read_body_bytes(
            InboundBody::Mux {
                declared_len: None,
                rx: rx3,
                eof: false,
            },
            64,
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(over, Err(Error::ResourceExhausted(_))));
    }
}
