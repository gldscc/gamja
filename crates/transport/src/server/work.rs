//! The bounded blocking handoff used by the owner protocols.
use super::{Backend, ResponseBody, ResponseChunk, ServerState, limits, reply_error, response};
use crate::wire;
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Response,
    body::{Body, Incoming},
};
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

mod whole;
pub(super) use whole::open_stream;

pub(super) struct Work {
    _worker: OwnedSemaphorePermit,
    _intake: Option<OwnedSemaphorePermit>,
    credit: Option<contracts::admission::Credit>,
    execution: Option<contracts::admission::Credit>,
    staged: bool,
    memory: Vec<Box<dyn Send + Sync>>,
    bytes: usize,
    class: Class,
    pub(super) trace: Option<Arc<Trace>>,
    deadline: tokio::time::Instant,
}

impl Work {
    pub(super) async fn start(&mut self, state: &ServerState) -> Result<()> {
        if let Some(ticket) = self.execution_ticket(state) {
            self.execution = Some(ticket.acquire().await?);
        }
        Ok(())
    }

    fn execution_ticket(&self, state: &ServerState) -> Option<ExecutionTicket> {
        self.staged.then(|| ExecutionTicket {
            credits: state.config.node_credits.as_ref().unwrap().clone(),
            class: self.class,
            deadline: self.deadline,
            trace: self.trace.clone(),
        })
    }

    pub(super) fn extend(&mut self, state: &ServerState, bytes: usize) -> Result<()> {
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

pub(super) struct ExecutionTicket {
    credits: Arc<contracts::admission::Credits>,
    class: Class,
    deadline: tokio::time::Instant,
    trace: Option<Arc<Trace>>,
}

impl ExecutionTicket {
    pub(super) async fn acquire(self) -> Result<contracts::admission::Credit> {
        let waiting = self.trace.as_ref().map(|trace| trace.span(Stage::SlotWait));
        let credit = self
            .credits
            .acquire_async(self.class, 0, self.deadline)
            .await?;
        drop(waiting);
        if let Some(trace) = &self.trace {
            trace.mark(Stage::Admitted);
        }
        Ok(credit.observe(self.trace.as_ref()))
    }
}

fn request_class(state: &ServerState) -> Class {
    match &state.backend {
        Backend::Block(..) => Class::Block,
        Backend::Objects(..) => Class::S3,
        _ => Class::Other,
    }
}

pub(super) async fn admit(state: &ServerState, bytes: usize) -> Result<Work> {
    admit_message(state, bytes, request_class(state), false).await
}

async fn admit_message(
    state: &ServerState,
    bytes: usize,
    class: Class,
    defer_execution: bool,
) -> Result<Work> {
    let trace = Trace::begin(class, Operation::Other);
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    // Keep the strict class launch bound even if an intake holds only byte credits.
    let intake = if class == Class::Block
        && let Some(intake) = &state.block_intake
    {
        Some(
            tokio::time::timeout_at(deadline, intake.clone().acquire_owned())
                .await
                .ok()
                .and_then(std::result::Result::ok)
                .ok_or_else(|| Error::ResourceExhausted("Block intake is busy".into()))?,
        )
    } else {
        None
    };
    let staged = state
        .config
        .node_credits
        .as_ref()
        .is_some_and(|node| node.staged() || defer_execution)
        && class == Class::Block;
    let credit = match &state.config.node_credits {
        Some(credits) => Some(
            if staged {
                credits.reserve_bytes_async(class, bytes, deadline).await?
            } else {
                credits.acquire_async(class, bytes, deadline).await?
            }
            .observe(trace.as_ref()),
        ),
        None => None,
    };
    if let Some(trace) = &trace {
        trace.mark(Stage::BytesAdmitted);
        if !staged {
            trace.mark(Stage::Admitted);
        }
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
        _intake: intake,
        credit,
        execution: None,
        staged,
        memory: memory.into_iter().collect(),
        bytes,
        class,
        trace,
        deadline,
    })
}

pub(super) async fn message(
    body: Incoming,
    state: &ServerState,
    dispatch: impl FnOnce(&[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    owned_message(body, state, move |bytes| dispatch(&bytes)).await
}

pub(super) async fn owned_message(
    body: Incoming,
    state: &ServerState,
    dispatch: impl FnOnce(Vec<u8>) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    dispatch_message(body, state, request_class(state), dispatch).await
}

pub(super) async fn message_in_class(
    body: Incoming,
    state: &ServerState,
    class: Class,
    dispatch: impl FnOnce(&[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    dispatch_message(body, state, class, move |bytes| dispatch(&bytes)).await
}

async fn dispatch_message(
    body: Incoming,
    state: &ServerState,
    class: Class,
    dispatch: impl FnOnce(Vec<u8>) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match prepare_message_in_class(body, state, class, false).await {
        Ok(message) => message,
        Err(error) => return reply_error(error),
    };
    run_message(prepared, move || dispatch(bytes)).await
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

    pub(super) async fn start(&mut self, state: &ServerState) -> Result<()> {
        self.permit.start(state).await
    }

    pub(super) fn execution_ticket(&self, state: &ServerState) -> Option<ExecutionTicket> {
        self.permit.execution_ticket(state)
    }

    pub(super) fn expired(&self) -> bool {
        tokio::time::Instant::now() >= self.permit.deadline
    }

    pub(super) fn execute<T>(&mut self, dispatch: impl FnOnce() -> T) -> T {
        let first = self.queued.take().is_some();
        if let Some(trace) = self.trace()
            && first
        {
            trace.mark(Stage::WorkerStart);
        }
        let result = trace::with_trace(self.permit.trace.clone(), || {
            let _storage = self.trace().map(|trace| trace.span(Stage::Storage));
            model::io::with_class(self.permit.class, dispatch)
        });
        if let Some(trace) = self.trace() {
            trace.mark(Stage::WorkerDone);
        }
        result
    }
}

pub(super) async fn prepare_message(
    body: Incoming,
    state: &ServerState,
    defer_execution: bool,
) -> Result<(PreparedMessage, Vec<u8>)> {
    prepare_message_in_class(body, state, request_class(state), defer_execution).await
}

async fn prepare_message_in_class(
    body: Incoming,
    state: &ServerState,
    class: Class,
    defer_execution: bool,
) -> Result<(PreparedMessage, Vec<u8>)> {
    let charged = body
        .size_hint()
        .upper()
        .unwrap_or(wire::MAX_MESSAGE as u64)
        .min(wire::MAX_MESSAGE as u64) as usize;
    let permit = admit_message(state, charged, class, defer_execution).await?;
    let bytes = limits::body(body, wire::MAX_MESSAGE, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    let mut prepared = PreparedMessage::new(permit);
    if !defer_execution {
        prepared.start(state).await?;
    }
    Ok((prepared, bytes))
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

pub(super) async fn upload(
    body: Incoming,
    state: &ServerState,
    prefix_limit: usize,
    dispatch: impl FnOnce(&mut dyn Read) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let permit = match admit(state, prefix_limit + 4 * wire::FRAME_BYTES).await {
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

pub(super) fn stream(
    permit: Work,
    length: u64,
    read: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |_| {
        copy_stream(sender, None, length, |output| read(output))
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
        copy_stream(sender, None, length as u64, |output| {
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

enum StreamFinish {
    Copy(mpsc::Sender<Bytes>, Result<()>),
    Owned(
        streaming::FrameWriter,
        streaming::ProducerCompletion,
        Result<()>,
    ),
}

fn spawn_stream(
    mut permit: Work,
    read: impl FnOnce(&Arc<Work>) -> Option<StreamFinish> + Send + 'static,
) -> Arc<Work> {
    let execution = permit.execution.take();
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
            let ok = match &result {
                Some(StreamFinish::Copy(_, result) | StreamFinish::Owned(_, _, result)) => {
                    result.is_ok()
                }
                None => false,
            };
            trace.set_status(if ok { 200 } else { 500 });
            trace.mark(Stage::WorkerDone);
            trace.mark(Stage::ReplyReady);
        }
        drop(execution);
        match result {
            Some(StreamFinish::Copy(sender, result)) => {
                let _ = sender.blocking_send(wire::stream::terminal(result));
            }
            Some(StreamFinish::Owned(writer, _producer, result)) => {
                writer.finish(result.map_err(io::Error::other));
            }
            None => {}
        }
    });
    permit
}

fn copy_stream(
    sender: mpsc::Sender<Bytes>,
    prefix: Option<Bytes>,
    length: u64,
    read: impl FnOnce(&mut Output<'_>) -> Result<()>,
) -> Option<StreamFinish> {
    if prefix.is_some_and(|prefix| sender.blocking_send(prefix).is_err())
        || sender.blocking_send(wire::stream::prefix()).is_err()
    {
        return None;
    }
    let mut output = Output {
        sender: &sender,
        remaining: length,
    };
    let result = read(&mut output).and_then(|()| {
        if output.remaining == 0 {
            Ok(())
        } else {
            Err(Error::Corruption(
                "backend range returned wrong length".into(),
            ))
        }
    });
    Some(StreamFinish::Copy(sender, result))
}

fn stream_response<T: Into<ResponseChunk> + Send + 'static>(
    permit: Arc<Work>,
    stream: impl Stream<Item = T> + Send + 'static,
) -> Response<ResponseBody> {
    let trace = permit.trace.clone();
    let stream = stream.map(move |bytes| {
        let _hold = &permit;
        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(bytes.into()))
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
