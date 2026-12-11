use super::{HttpClientError, wire::is_stale_connection_error};
use bytes::Bytes;
use http::{HeaderMap, Method, Request};
use http_body_util::Full;
use hyper::client::conn::TrySendError;
use model::Error;
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

/// Tracks whether request bytes may have been handed to the connection, so
/// a deadline or send failure is classified by
/// [`HttpClientError::maybe_delivered`] correctly.
#[derive(Default)]
pub(super) struct SendPhase {
    written: AtomicBool,
}

impl SendPhase {
    pub(super) fn mark_written(&self) {
        self.written.store(true, Ordering::Release);
    }

    pub(super) fn mark_unsent(&self) {
        self.written.store(false, Ordering::Release);
    }

    pub(super) fn deadline_error(&self) -> HttpClientError {
        if self.written.load(Ordering::Acquire) {
            HttpClientError::Timeout
        } else {
            HttpClientError::Connect("deadline expired before the request was sent".into())
        }
    }

    pub(super) fn send_error(
        &self,
        mut err: TrySendError<Request<Full<Bytes>>>,
    ) -> HttpClientError {
        let unsent = err.take_message().is_some();
        self.send_error_from(unsent, &err.into_error())
    }

    pub(super) fn send_error_from(&self, unsent: bool, cause: &hyper::Error) -> HttpClientError {
        if unsent {
            self.mark_unsent();
            HttpClientError::Connect(format!(
                "connection closed before the request was sent: {cause}"
            ))
        } else {
            HttpClientError::Transport(cause.to_string())
        }
    }
}

/// Single authority for transparently resending a request after its reused
/// keep-alive connection failed.
///
/// A request hyper hands back was never written and is always safe to resend.
/// Otherwise the server may have received it, so per RFC 9110 section 9.2.2
/// only idempotent methods are resent, and only when the failure looks like a
/// connection the server had already closed.
pub(super) fn resend_after_reuse_failure(
    method: &Method,
    unsent: bool,
    cause: &hyper::Error,
) -> bool {
    unsent || (method_is_idempotent(method) && is_stale_connection_error(cause))
}

/// Idempotent request methods per RFC 9110 section 9.2.2.
pub(crate) fn method_is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE | Method::PUT | Method::DELETE
    )
}

/// The shared runtime could not run the request at all, so nothing was sent.
pub(super) fn runtime_error(err: Error) -> HttpClientError {
    match err {
        Error::OutcomeUnknown(_) => HttpClientError::Transport(err.to_string()),
        other => HttpClientError::Connect(other.to_string()),
    }
}

pub(super) fn response_requests_close_headers(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

pub(super) fn run_on_handle<F, T>(
    handle: &tokio::runtime::Handle,
    fut: F,
) -> std::result::Result<T, HttpClientError>
where
    F: Future<Output = std::result::Result<T, HttpClientError>> + Send + 'static,
    T: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Err(_) => handle.block_on(fut),
        Ok(cur) if cur.id() == handle.id() => {
            if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                Err(HttpClientError::Connect(
                    "cannot block synchronously on the current single-threaded Tokio runtime"
                        .into(),
                ))
            }
        }
        Ok(cur) => {
            // Sync-to-async completion bridge across distinct Tokio runtimes.
            #[allow(clippy::disallowed_methods)]
            let (tx, rx) = mpsc::sync_channel(1);
            handle.spawn(async move {
                let _ = tx.send(fut.await);
            });
            let recv = if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| rx.recv())
            } else {
                rx.recv()
            };
            recv.map_err(|_| HttpClientError::Transport("HTTP client task aborted".into()))?
        }
    }
}
