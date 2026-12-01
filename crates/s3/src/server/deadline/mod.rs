//! Per-request watchdogs include body/backpressure and transport flush, never connection age.
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use model::{
    MutexExt,
    io::trace::{RESPONSE_ID_HEADER, Stage, Trace},
};
use s3s::Body;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
    time::Instant,
};
#[derive(Clone)]
pub(super) struct Deadlines {
    state: Arc<Mutex<Pending>>,
    changed: watch::Sender<Option<Instant>>,
    timeout: Duration,
}
#[derive(Default)]
struct Pending {
    tokens: VecDeque<Arc<Token>>,
    overflow: Option<Instant>,
    served: bool,
    retiring: bool,
    closed: bool,
}
pub(super) struct Token {
    ended: AtomicBool,
    pub(super) at: Instant,
    permit: Mutex<Option<(tokio::sync::OwnedSemaphorePermit, Option<SlotTiming>)>>,
    io: Mutex<Option<Arc<super::request::RequestIo>>>,
    trace: Option<Arc<Trace>>,
}
pub(super) struct SlotTiming {
    pub admitted: Instant,
    pub queued: Duration,
    pub handler: Duration,
    pub status: u16,
}
pub(super) struct ConnectionGuard(Deadlines);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}
impl Deadlines {
    pub(super) fn new(timeout: Duration) -> Self {
        let (changed, _) = watch::channel(None);
        Self {
            state: Arc::new(Mutex::new(Pending::default())),
            changed,
            timeout,
        }
    }
    pub(super) fn begin(&self, trace: Option<Arc<Trace>>) -> Arc<Token> {
        let mut state = self.state.lock_or_recover();
        let now = Instant::now();
        state.served = true;
        // HTTP/1 has one service future; retain its preceding unflushed response too.
        // Excess pipelining fails closed rather than replacing an earlier watchdog.
        let full = state.tokens.len() >= 2;
        let token = Arc::new(Token {
            ended: AtomicBool::new(false),
            at: if full { now } else { now + self.timeout },
            permit: Mutex::new(None),
            io: Mutex::new(None),
            trace,
        });
        if full {
            state.overflow = Some(now);
        } else {
            state.tokens.push_back(token.clone());
        }
        self.changed.send_replace(
            state
                .overflow
                .or_else(|| state.tokens.front().map(|token| token.at)),
        );
        token
    }
    fn flushed(&self) {
        let mut state = self.state.lock_or_recover();
        while state
            .tokens
            .front()
            .is_some_and(|token| token.ended.load(Ordering::Acquire))
        {
            if let Some(token) = state.tokens.pop_front() {
                token.release(true);
            }
        }
        self.changed.send_replace(
            state
                .overflow
                .or_else(|| state.tokens.front().map(|token| token.at)),
        );
    }
    pub(super) fn connection_guard(&self) -> ConnectionGuard {
        ConnectionGuard(self.clone())
    }
    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.state.lock_or_recover().closed
    }
    pub(super) fn is_retiring(&self) -> bool {
        self.state.lock_or_recover().retiring
    }
    pub(super) fn retire(&self) {
        let mut state = self.state.lock_or_recover();
        if state.retiring {
            return;
        }
        state.retiring = true;
        let at = state
            .overflow
            .or_else(|| state.tokens.front().map(|token| token.at));
        self.changed.send_replace(at);
    }
    pub(super) async fn retired(&self) {
        let mut changed = self.changed.subscribe();
        loop {
            {
                let state = self.state.lock_or_recover();
                // A pressure notification never discards a connection's first request or active body.
                if state.closed || state.retiring && state.served && state.tokens.is_empty() {
                    return;
                }
            }
            if changed.changed().await.is_err() {
                return;
            }
        }
    }
    fn close(&self) {
        let mut state = self.state.lock_or_recover();
        state.closed = true;
        for token in state.tokens.drain(..) {
            token.release(false);
        }
        state.overflow = None;
        self.changed.send_replace(None);
    }
    pub(super) async fn expired(&self) {
        let mut changed = self.changed.subscribe();
        loop {
            let deadline = *changed.borrow_and_update();
            if let Some(at) = deadline {
                tokio::select! {_ = tokio::time::sleep_until(at)=>{if *changed.borrow()==Some(at){return;}},result=changed.changed()=>{if result.is_err(){return;}}}
            } else if changed.changed().await.is_err() {
                return;
            }
        }
    }
}
impl Token {
    pub(super) fn hold_io(&self, io: Arc<super::request::RequestIo>) {
        *self.io.lock_or_recover() = Some(io);
    }

    fn release(&self, flushed: bool) {
        if flushed && let Some(trace) = &self.trace {
            trace.mark(Stage::ReplySent);
        }
        self.io.lock_or_recover().take();
        if let Some((permit, timing)) = self.permit.lock_or_recover().take() {
            drop(permit);
            if let Some(timing) = timing {
                model::log::info(
                    "s3_slot",
                    "released",
                    &[
                        model::log::Field::u64("status", u64::from(timing.status)),
                        model::log::Field::u64("flushed", u64::from(flushed)),
                        model::log::Field::u128("slot_us", timing.admitted.elapsed().as_micros()),
                        model::log::Field::u128("admission_us", timing.queued.as_micros()),
                        model::log::Field::u128("handler_us", timing.handler.as_micros()),
                    ],
                );
            }
        }
    }
}
pub(super) struct Io {
    socket: TcpStream,
    deadlines: Deadlines,
}
impl Io {
    pub(super) fn new(socket: TcpStream, deadlines: Deadlines) -> Self {
        Self { socket, deadlines }
    }
}
impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_read(cx, buffer)
    }
}
impl AsyncWrite for Io {
    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write_vectored(cx, buffers)
    }
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.socket).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.deadlines.flushed();
        }
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}
pub(super) struct ResponseBody {
    inner: Pin<Box<Body>>,
    token: Arc<Token>,
}
impl ResponseBody {
    pub(super) fn wrap(
        mut response: http::Response<Body>,
        token: Arc<Token>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        timing: Option<SlotTiming>,
    ) -> http::Response<Self> {
        if let Some(trace) = &token.trace {
            trace.set_status(u32::from(response.status().as_u16()));
            trace.mark(Stage::ReplyReady);
            if let Ok(value) = http::HeaderValue::from_str(&trace.id().to_string()) {
                response.headers_mut().insert(RESPONSE_ID_HEADER, value);
            }
        }
        response.map(|inner| Self::new(inner, token, permit, timing))
    }

    pub(super) fn new(
        inner: Body,
        token: Arc<Token>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        timing: Option<SlotTiming>,
    ) -> Self {
        *token.permit.lock_or_recover() = permit.map(|permit| (permit, timing));
        Self {
            inner: Box::pin(inner),
            token,
        }
    }
}
impl HttpBody for ResponseBody {
    type Data = bytes::Bytes;
    type Error = <Body as HttpBody>::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = this.inner.as_mut().poll_frame(cx);
        if matches!(result, Poll::Ready(None) | Poll::Ready(Some(Err(_))))
            || this.inner.is_end_stream()
        {
            this.token.ended.store(true, Ordering::Release);
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        let ended = self.inner.is_end_stream();
        if ended {
            self.token.ended.store(true, Ordering::Release);
        }
        ended
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
impl Drop for ResponseBody {
    fn drop(&mut self) {
        self.token.ended.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn deadlines_preserve_watchdogs_flush_permits_close_and_retirement() {
        let d = Deadlines::new(Duration::from_secs(1));
        let (first, second) = (d.begin(None), d.begin(None));
        assert_eq!(*d.changed.borrow(), Some(first.at));
        first.ended.store(true, Ordering::Release);
        d.flushed();
        assert_eq!(*d.changed.borrow(), Some(second.at));
        let (_t3, _t4) = (d.begin(None), d.begin(None));
        assert_eq!(d.state.lock().unwrap().tokens.len(), 2);
        tokio::time::timeout(Duration::from_millis(50), d.expired())
            .await
            .unwrap();

        let d = Deadlines::new(Duration::from_secs(1));
        d.retire();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), d.retired())
                .await
                .is_err()
        );
        let guard = d.connection_guard();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let tok = d.begin(None);
        d.flushed();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), d.retired())
                .await
                .is_err()
        );
        let body = ResponseBody::new(
            Body::empty(),
            tok,
            Some(slots.clone().acquire_owned().await.unwrap()),
            None,
        );
        assert!(body.is_end_stream());
        drop(body);
        assert_eq!(slots.available_permits(), 0);
        d.flushed();
        assert_eq!(slots.available_permits(), 1);
        tokio::time::timeout(Duration::from_millis(50), d.retired())
            .await
            .unwrap();

        let body = ResponseBody::new(
            Body::from("pending".to_owned()),
            d.begin(None),
            Some(slots.clone().acquire_owned().await.unwrap()),
            None,
        );
        drop(guard);
        assert_eq!(slots.available_permits(), 1);
        drop(body);
        assert!(d.is_closed());
    }
}
