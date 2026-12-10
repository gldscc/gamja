//! Per-request (per-HTTP/2-stream) watchdog: one deadline bounds admission, the request body,
//! the handler, and the streamed response body; the admission permit and request I/O lease
//! are released exactly when the response body ends, fails, or its stream is reset.
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use model::io::trace::{RESPONSE_ID_HEADER, Stage, Trace};
use parking_lot::Mutex;
use s3s::Body;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

pub(super) struct Token {
    pub(super) at: Instant,
    permit: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    io: Mutex<Option<Arc<super::request::RequestIo>>>,
    trace: Option<Arc<Trace>>,
}

impl Token {
    pub(super) fn begin(timeout: Duration, trace: Option<Arc<Trace>>) -> Arc<Self> {
        Arc::new(Self {
            at: Instant::now() + timeout,
            permit: Mutex::new(None),
            io: Mutex::new(None),
            trace,
        })
    }

    pub(super) fn hold_io(&self, io: Arc<super::request::RequestIo>) {
        *self.io.lock() = Some(io);
    }

    fn release(&self, completed: bool) {
        if completed && let Some(trace) = &self.trace {
            trace.mark(Stage::ReplySent);
        }
        self.io.lock().take();
        drop(self.permit.lock().take());
    }
}

/// Shared slot for the wrapped body: the deadline watchdog drops it on expiry so the
/// producer (storage read task, request I/O lease) unwinds even while hyper never polls the
/// body again (a client that stopped reading blocks the HTTP/1.1 write or the HTTP/2 stream
/// window, and hyper only polls a body it can send).
type InnerBody = Arc<Mutex<Option<Pin<Box<Body>>>>>;

/// Response body that owns its request [`Token`]: once the request deadline passes, an
/// independent watchdog drops the wrapped body and releases the token whether or not the
/// body is still being polled, and the next poll fails with `TimedOut` (resetting only this
/// stream). The token is released on end, failure, drop, or expiry.
pub(super) struct ResponseBody {
    inner: InnerBody,
    expiry: Pin<Box<Sleep>>,
    watchdog: tokio::task::AbortHandle,
    token: Arc<Token>,
    done: bool,
}

impl ResponseBody {
    pub(super) fn wrap(
        mut response: http::Response<Body>,
        token: Arc<Token>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> http::Response<Self> {
        if let Some(trace) = &token.trace {
            trace.set_status(u32::from(response.status().as_u16()));
            trace.mark(Stage::ReplyReady);
            if let Ok(value) = http::HeaderValue::from_str(&trace.id().to_string()) {
                response.headers_mut().insert(RESPONSE_ID_HEADER, value);
            }
        }
        response.map(|inner| Self::new(inner, token, permit))
    }

    pub(super) fn new(
        inner: Body,
        token: Arc<Token>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Self {
        *token.permit.lock() = permit;
        let inner: InnerBody = Arc::new(Mutex::new(Some(Box::pin(inner))));
        let watchdog = {
            let inner = Arc::downgrade(&inner);
            let token = Arc::clone(&token);
            tokio::spawn(async move {
                tokio::time::sleep_until(token.at).await;
                if let Some(inner) = inner.upgrade() {
                    let expired = inner.lock().take();
                    drop(expired);
                }
                token.release(false);
            })
            .abort_handle()
        };
        Self {
            inner,
            expiry: Box::pin(tokio::time::sleep_until(token.at)),
            watchdog,
            token,
            done: false,
        }
    }

    fn finish(&mut self, completed: bool) {
        if !self.done {
            self.done = true;
            self.watchdog.abort();
            let inner = self.inner.lock().take();
            drop(inner);
            self.token.release(completed);
        }
    }

    fn timed_out(
        &mut self,
    ) -> Poll<Option<Result<Frame<bytes::Bytes>, <Body as HttpBody>::Error>>> {
        self.finish(false);
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "S3 request deadline exceeded",
        )
        .into())))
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
        if this.done {
            return Poll::Ready(None);
        }
        if this.expiry.as_mut().poll(cx).is_ready() {
            return this.timed_out();
        }
        let mut slot = this.inner.lock();
        let Some(inner) = slot.as_mut() else {
            drop(slot);
            return this.timed_out();
        };
        let result = inner.as_mut().poll_frame(cx);
        let ended = inner.is_end_stream();
        drop(slot);
        match &result {
            Poll::Ready(None) => this.finish(true),
            Poll::Ready(Some(Err(_))) => this.finish(false),
            Poll::Ready(Some(Ok(_))) if ended => this.finish(true),
            _ => {}
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.done
            || self
                .inner
                .lock()
                .as_ref()
                .is_some_and(|b| b.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        self.inner
            .lock()
            .as_ref()
            .map_or_else(SizeHint::default, |b| b.size_hint())
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn response_body_releases_permit_on_end_drop_and_deadline() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));

        // A fully streamed body releases the permit at end-of-stream.
        let body = ResponseBody::new(
            Body::from("done".to_owned()),
            Token::begin(Duration::from_secs(5), None),
            Some(slots.clone().acquire_owned().await.unwrap()),
        );
        assert_eq!(slots.available_permits(), 0);
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"done");
        assert_eq!(slots.available_permits(), 1);

        // A reset stream (body dropped mid-flight) releases the permit.
        let body = ResponseBody::new(
            Body::from("pending".to_owned()),
            Token::begin(Duration::from_secs(5), None),
            Some(slots.clone().acquire_owned().await.unwrap()),
        );
        assert_eq!(slots.available_permits(), 0);
        drop(body);
        assert_eq!(slots.available_permits(), 1);

        // An expired request deadline fails the stream and releases the permit.
        let mut body = ResponseBody::new(
            Body::from("late".to_owned()),
            Token::begin(Duration::from_millis(5), None),
            Some(slots.clone().acquire_owned().await.unwrap()),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        let frame = body.frame().await.unwrap();
        assert!(frame.is_err());
        assert_eq!(slots.available_permits(), 1);
        assert!(body.is_end_stream());
        assert!(body.frame().await.is_none());

        // A stalled reader never polls the body again: the watchdog still drops the producer
        // side and releases the permit at the deadline, and the next poll fails.
        let (held, closed) = tokio::sync::oneshot::channel::<()>();
        let mut body = ResponseBody::new(
            Body::http_body(Stalled(held)),
            Token::begin(Duration::from_millis(5), None),
            Some(slots.clone().acquire_owned().await.unwrap()),
        );
        assert_eq!(slots.available_permits(), 0);
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .unwrap_err();
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 1);
        assert!(body.frame().await.unwrap().is_err());
        assert!(body.frame().await.is_none());
    }

    /// Body that never yields a frame and holds `0` until dropped.
    struct Stalled(
        #[expect(dead_code, reason = "held only for its drop signal")]
        tokio::sync::oneshot::Sender<()>,
    );

    impl HttpBody for Stalled {
        type Data = bytes::Bytes;
        type Error = io::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }
}
