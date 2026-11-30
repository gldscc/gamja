use super::*;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Request,
    body::{Body, Frame, Incoming, SizeHint},
};
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
pub(crate) enum TreeGuard {
    Read {
        _guard: tokio::sync::OwnedRwLockReadGuard<()>,
    },
    Write {
        _guard: tokio::sync::OwnedRwLockWriteGuard<()>,
    },
}
pub(crate) struct Mutation {
    pub _tree: Option<TreeGuard>,
    pub _paths: Vec<tokio::sync::OwnedMutexGuard<()>>,
}
pub(super) struct Hold {
    pub scope: Arc<Scope>,
    pub _request: tokio::sync::OwnedSemaphorePermit,
}
impl Drop for Hold {
    fn drop(&mut self) {
        self.scope.cancel.store(true, Ordering::Release);
    }
}
pub(super) struct Held {
    pub inner: Pin<Box<dav_server::body::Body>>,
    pub _hold: Hold,
}
impl Body for Held {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        self.inner.as_mut().poll_frame(cx)
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
struct Checked {
    inner: Pin<Box<Incoming>>,
    seen: u64,
    expected: Option<u64>,
    max: u64,
    complete: Arc<AtomicBool>,
    failed: bool,
}
impl Body for Checked {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.failed {
            return Poll::Ready(None);
        }
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(bytes) = frame.data_ref() {
                    self.seen = self.seen.saturating_add(bytes.len() as u64);
                    if self.seen > self.max || self.expected.is_some_and(|n| self.seen > n) {
                        self.failed = true;
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "DAV body exceeds its length",
                        ))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.failed = true;
                Poll::Ready(Some(Err(io::Error::other(e))))
            }
            Poll::Ready(None) => {
                if self.expected.is_some_and(|n| n != self.seen) {
                    self.failed = true;
                    Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete DAV body",
                    ))))
                } else {
                    self.complete.store(true, Ordering::Release);
                    Poll::Ready(None)
                }
            }
        }
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
pub(super) async fn validated(
    request: Request<Incoming>,
    complete: Arc<AtomicBool>,
    put: bool,
    max: u64,
) -> Result<Request<UnsyncBoxBody<Bytes, io::Error>>> {
    let (parts, body) = request.into_parts();
    if put {
        if parts.headers.contains_key("content-range") {
            return Err(Error::InvalidArgument("partial DAV PUT is unsupported"));
        }
        let expected = parts
            .headers
            .get("content-length")
            .map(|v| {
                v.to_str()
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .ok_or(Error::InvalidArgument("invalid DAV length"))
            })
            .transpose()?;
        let checked = Checked {
            inner: Box::pin(body),
            seen: 0,
            expected,
            max,
            complete,
            failed: false,
        };
        Ok(Request::from_parts(parts, checked.boxed_unsync()))
    } else {
        let bytes = streaming::http::collect_limited_body(body, 64 * 1024)
            .await
            .map_err(|_| Error::InvalidArgument("DAV control body exceeds64KiB"))?;
        if bytes
            .windows(9)
            .any(|v| v.eq_ignore_ascii_case(b"<!DOCTYPE"))
            || bytes
                .windows(8)
                .any(|v| v.eq_ignore_ascii_case(b"<!ENTITY"))
        {
            return Err(Error::InvalidArgument(
                "XML document declarations are forbidden",
            ));
        }
        complete.store(true, Ordering::Release);
        Ok(Request::from_parts(
            parts,
            Full::new(bytes).map_err(|e| match e {}).boxed_unsync(),
        ))
    }
}
