//! HTTP adapter for [`s3::notification::FunctionEventDispatcher`] targeting `gw-function`.
//!
//! - `validate_s3_trigger`: calls `POST /2015-03-31/functions/{arn}/invocations` with
//!   `X-Amz-Invocation-Type: DryRun` signed as service principal `s3.amazonaws.com` to verify
//!   function existence, same-namespace ownership, and resource-based policy permission.
//! - `dispatch_s3_event`: spawns a bounded, non-blocking background `InvocationType=Event`
//!   request so S3 object commits remain fast even if `gw-function` is slow or unreachable.

use async_trait::async_trait;
use auth::{
    Authority,
    authz::{ServiceInvocationClaims, sign_service_invocation_headers},
};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method,
    header::{CONTENT_TYPE, HOST},
};
use model::{Error, Result, encoding::uri_encode, time::now_secs};
use parking_lot::Mutex;
use s3::notification::FunctionEventDispatcher;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{
    Semaphore,
    mpsc::{self, error::TrySendError},
};
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpRequest, ParsedUrl, parse_http_url,
};

const S3_SERVICE_PRINCIPAL: &str = "s3.amazonaws.com";
const X_AMZ_INVOCATION_TYPE: &str = "x-amz-invocation-type";
const DEFAULT_MAX_INFLIGHT: usize = 64;
const DEFAULT_QUEUE_CAPACITY: usize = 4096;
const DEFAULT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_VALIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

struct QueuedEvent {
    function_arn: String,
    source_bucket_arn: String,
    source_namespace: String,
    payload_json: String,
}

/// Atomic counters tracking asynchronous S3 -> Function event dispatch health.
#[derive(Debug, Default)]
pub struct FunctionTriggerMetrics {
    pub dispatched: AtomicU64,
    pub failed: AtomicU64,
    pub dropped_saturated: AtomicU64,
}

/// Bounded, non-blocking HTTP dispatcher invoking `gw-function` on matching S3 object events.
///
/// Enqueues matching events onto a bounded channel so S3 writes return immediately while a
/// background coordinator bounds concurrent in-flight HTTP calls to `max_inflight`.
#[derive(Clone)]
pub struct HttpFunctionEventDispatcher {
    endpoint: ParsedUrl,
    client: HttpClient,
    authority: Arc<Authority>,
    max_inflight: usize,
    dispatch_timeout: Duration,
    validate_timeout: Duration,
    queue_tx: mpsc::Sender<QueuedEvent>,
    queue_rx: Arc<Mutex<Option<mpsc::Receiver<QueuedEvent>>>>,
    metrics: Arc<FunctionTriggerMetrics>,
}

impl HttpFunctionEventDispatcher {
    pub fn new(endpoint_url: &str, authority: Arc<Authority>) -> Result<Self> {
        Self::with_limits(
            endpoint_url,
            authority,
            DEFAULT_MAX_INFLIGHT,
            DEFAULT_QUEUE_CAPACITY,
        )
    }

    pub fn with_limits(
        endpoint_url: &str,
        authority: Arc<Authority>,
        max_inflight: usize,
        queue_capacity: usize,
    ) -> Result<Self> {
        let trimmed = endpoint_url.trim().trim_end_matches('/');
        let endpoint = parse_http_url(trimmed).map_err(|e| {
            Error::InvalidArgument(format!("invalid function_endpoint: {e}").into())
        })?;
        let client = HttpClient::new(HttpClientConfig::default())?;
        let (queue_tx, queue_rx) = mpsc::channel(queue_capacity.max(1));
        Ok(Self {
            endpoint,
            client,
            authority,
            max_inflight: max_inflight.max(1),
            dispatch_timeout: DEFAULT_DISPATCH_TIMEOUT,
            validate_timeout: DEFAULT_VALIDATE_TIMEOUT,
            queue_tx,
            queue_rx: Arc::new(Mutex::new(Some(queue_rx))),
            metrics: Arc::new(FunctionTriggerMetrics::default()),
        })
    }

    fn ensure_worker_started(&self) {
        let Some(mut rx) = self.queue_rx.lock().take() else {
            return;
        };
        let dispatcher = self.clone();
        let sem = Arc::new(Semaphore::new(self.max_inflight));
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                let dispatcher = dispatcher.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    dispatcher.send_queued_event(event).await;
                });
            }
        });
    }

    async fn send_queued_event(&self, event: QueuedEvent) {
        let req = match self.build_request(
            &event.function_arn,
            "Event",
            &event.source_bucket_arn,
            &event.source_namespace,
            Bytes::from(event.payload_json),
            self.dispatch_timeout,
        ) {
            Ok(req) => req,
            Err(err) => {
                self.metrics.failed.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gw-s3",
                    "s3 function event dispatch request build failed",
                    &[
                        model::log::Field::str("function_arn", &event.function_arn),
                        model::log::Field::str("source_bucket_arn", &event.source_bucket_arn),
                        model::log::Field::str("source_namespace", &event.source_namespace),
                        model::log::Field::str("error", &err),
                    ],
                );
                return;
            }
        };
        match self.client.send(req).await {
            Ok(resp) if resp.status.is_success() => {
                self.metrics.dispatched.fetch_add(1, Ordering::Relaxed);
            }
            Ok(resp) => {
                self.metrics.failed.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gw-s3",
                    "s3 function event dispatch rejected by gw-function",
                    &[
                        model::log::Field::str("function_arn", &event.function_arn),
                        model::log::Field::str("source_bucket_arn", &event.source_bucket_arn),
                        model::log::Field::str("source_namespace", &event.source_namespace),
                        model::log::Field::display("status", &resp.status.as_u16()),
                    ],
                );
            }
            Err(err) => {
                self.metrics.failed.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gw-s3",
                    "s3 function event dispatch failed",
                    &[
                        model::log::Field::str("function_arn", &event.function_arn),
                        model::log::Field::str("source_bucket_arn", &event.source_bucket_arn),
                        model::log::Field::str("source_namespace", &event.source_namespace),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
        }
    }

    pub fn metrics(&self) -> &Arc<FunctionTriggerMetrics> {
        &self.metrics
    }

    fn build_request(
        &self,
        function_arn: &str,
        invocation_type: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        body: Bytes,
        timeout: Duration,
    ) -> std::result::Result<HttpRequest, String> {
        let encoded_arn = uri_encode(function_arn.as_bytes());
        let path = format!("/2015-03-31/functions/{encoded_arn}/invocations");
        let url = format!("{}{}", self.endpoint.origin, path);
        let claims = ServiceInvocationClaims {
            service_principal: S3_SERVICE_PRINCIPAL.to_owned(),
            source_arn: source_bucket_arn.to_owned(),
            source_account: source_namespace.to_owned(),
        };
        let signed = sign_service_invocation_headers(
            &self.authority,
            "POST",
            &path,
            invocation_type,
            &claims,
            &body,
            now_secs(),
        )
        .map_err(|e| e.to_string())?;

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.endpoint.authority).map_err(|e| e.to_string())?,
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(X_AMZ_INVOCATION_TYPE),
            HeaderValue::from_str(invocation_type).map_err(|e| e.to_string())?,
        );
        for (name, val) in signed {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(&val).map_err(|e| e.to_string())?,
            );
        }
        Ok(HttpRequest {
            method: Method::POST,
            url,
            headers,
            body,
            timeout: Some(timeout),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
        })
    }
}

#[async_trait]
impl FunctionEventDispatcher for HttpFunctionEventDispatcher {
    async fn dispatch_s3_event(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        payload_json: String,
    ) -> std::result::Result<(), String> {
        self.ensure_worker_started();
        let event = QueuedEvent {
            function_arn: function_arn.to_owned(),
            source_bucket_arn: source_bucket_arn.to_owned(),
            source_namespace: source_namespace.to_owned(),
            payload_json,
        };
        match self.queue_tx.try_send(event) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.metrics
                    .dropped_saturated
                    .fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gw-s3",
                    "s3 function event dispatch dropped: queue capacity reached",
                    &[
                        model::log::Field::str("function_arn", function_arn),
                        model::log::Field::str("source_bucket_arn", source_bucket_arn),
                        model::log::Field::str("source_namespace", source_namespace),
                    ],
                );
                Err("function event dispatch queue is full".to_owned())
            }
            Err(TrySendError::Closed(_)) => {
                self.metrics.failed.fetch_add(1, Ordering::Relaxed);
                Err("function event dispatcher closed".to_owned())
            }
        }
    }

    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> std::result::Result<(), String> {
        let req = self.build_request(
            function_arn,
            "DryRun",
            source_bucket_arn,
            source_namespace,
            Bytes::from_static(b"{}"),
            self.validate_timeout,
        )?;
        let resp = self
            .client
            .send(req)
            .await
            .map_err(|e| format!("failed to contact gw-function for validation: {e}"))?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "gw-function rejected S3 trigger validation with HTTP {}",
                resp.status.as_u16()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::test_support::MemTable;

    async fn test_authority() -> Arc<Authority> {
        let client = contracts::table::PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        Authority::new(
            client,
            auth::Config::new("https://auth.example.test").unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn unreachable_endpoint_dispatch_is_non_blocking_and_records_failure() {
        // Bind and immediately drop a loopback listener so the port refuses connections fast.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let auth = test_authority().await;
        let dispatcher = HttpFunctionEventDispatcher::new(&format!("http://{addr}"), auth).unwrap();

        // Validation fails closed when gw-function is unreachable.
        assert!(
            dispatcher
                .validate_s3_trigger(
                    "arn:aws:lambda:us-east-1:root:function:fn1",
                    "arn:aws:s3:::bucket1",
                    "root",
                )
                .await
                .is_err()
        );

        // Event dispatch returns immediately (non-blocking) and logs/counts failure asynchronously.
        dispatcher
            .dispatch_s3_event(
                "arn:aws:lambda:us-east-1:root:function:fn1",
                "arn:aws:s3:::bucket1",
                "root",
                r#"{"Records":[]}"#.to_owned(),
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            while dispatcher.metrics().failed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("background dispatch should record failure");
        assert_eq!(dispatcher.metrics().dispatched.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn burst_exceeding_http_concurrency_limit_is_buffered_and_fully_delivered() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let inflight_now = Arc::new(AtomicUsize::new(0));
        let max_inflight_seen = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(AtomicUsize::new(0));

        let srv_inflight = Arc::clone(&inflight_now);
        let srv_max = Arc::clone(&max_inflight_seen);
        let srv_recv = Arc::clone(&received);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
                let cur = Arc::clone(&srv_inflight);
                let max = Arc::clone(&srv_max);
                let recv = Arc::clone(&srv_recv);
                tokio::spawn(async move {
                    let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    max.fetch_max(active, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    recv.fetch_add(1, Ordering::SeqCst);
                    cur.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let auth = test_authority().await;
        let max_inflight = 4;
        let burst = 24;
        let dispatcher = HttpFunctionEventDispatcher::with_limits(
            &format!("http://{addr}"),
            auth,
            max_inflight,
            128,
        )
        .unwrap();

        for idx in 0..burst {
            dispatcher
                .dispatch_s3_event(
                    "arn:aws:lambda:us-east-1:root:function:fn1",
                    "arn:aws:s3:::bucket1",
                    "root",
                    format!(r#"{{"Records":[{{"seq":{idx}}}]}}"#),
                )
                .await
                .expect("burst event should be buffered rather than dropped");
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            while dispatcher.metrics().dispatched.load(Ordering::Relaxed) < burst as u64 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all buffered burst events should be delivered");

        server.abort();
        assert_eq!(received.load(Ordering::SeqCst), burst);
        assert!(
            max_inflight_seen.load(Ordering::SeqCst) <= max_inflight,
            "in-flight HTTP calls exceeded concurrency limit"
        );
        assert_eq!(
            dispatcher
                .metrics()
                .dropped_saturated
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(dispatcher.metrics().failed.load(Ordering::Relaxed), 0);
    }
}
