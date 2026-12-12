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
use contracts::events::TraceEventPublisher;
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method,
    header::{CONTENT_TYPE, HOST},
};
use model::{Error, Result, encoding::uri_encode, time::now_secs};
use parking_lot::Mutex;
use s3::notification::{FunctionEventDispatcher, S3DispatchTrace};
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
use transport::http_client::{HttpRequest, ParsedUrl, parse_http_url};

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
    trace: Option<S3DispatchTrace>,
}

/// Atomic counters tracking asynchronous S3 -> Function event dispatch health.
#[derive(Debug, Default)]
pub struct FunctionTriggerMetrics {
    pub dispatched: AtomicU64,
    pub failed: AtomicU64,
    pub dropped_saturated: AtomicU64,
}

struct DispatchClient {
    endpoint: ParsedUrl,
    client: ClusterHttpClient,
    authority: Arc<Authority>,
    dispatch_timeout: Duration,
    validate_timeout: Duration,
    metrics: Arc<FunctionTriggerMetrics>,
    publisher: Arc<dyn TraceEventPublisher>,
}

/// Bounded, non-blocking HTTP dispatcher invoking `gw-function` on matching S3 object events.
///
/// Enqueues matching events onto a bounded channel so S3 writes return immediately while a
/// background coordinator bounds concurrent in-flight HTTP calls to `max_inflight`.
#[derive(Clone)]
pub struct HttpFunctionEventDispatcher {
    inner: Arc<DispatchClient>,
    max_inflight: usize,
    queue_tx: mpsc::Sender<QueuedEvent>,
    queue_rx: Arc<Mutex<Option<mpsc::Receiver<QueuedEvent>>>>,
    #[cfg(test)]
    worker_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl HttpFunctionEventDispatcher {
    pub fn new(
        endpoint_url: &str,
        authority: Arc<Authority>,
        tls: Option<ClusterTlsSlot>,
        publisher: Arc<dyn TraceEventPublisher>,
    ) -> Result<Self> {
        Self::with_limits(
            endpoint_url,
            authority,
            tls,
            publisher,
            DEFAULT_MAX_INFLIGHT,
            DEFAULT_QUEUE_CAPACITY,
        )
    }

    pub fn with_limits(
        endpoint_url: &str,
        authority: Arc<Authority>,
        tls: Option<ClusterTlsSlot>,
        publisher: Arc<dyn TraceEventPublisher>,
        max_inflight: usize,
        queue_capacity: usize,
    ) -> Result<Self> {
        let trimmed = endpoint_url.trim().trim_end_matches('/');
        let endpoint = parse_http_url(trimmed).map_err(|e| {
            Error::InvalidArgument(format!("invalid function_endpoint: {e}").into())
        })?;
        let client = ClusterHttpClient::new(tls, ClusterHttpClientConfig::default());
        let probe: http::Uri = format!("{}/", endpoint.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid function_endpoint".into()))?;
        client.check_endpoint(&probe)?;
        let (queue_tx, queue_rx) = mpsc::channel(queue_capacity.max(1));
        Ok(Self {
            inner: Arc::new(DispatchClient {
                endpoint,
                client,
                authority,
                dispatch_timeout: DEFAULT_DISPATCH_TIMEOUT,
                validate_timeout: DEFAULT_VALIDATE_TIMEOUT,
                metrics: Arc::new(FunctionTriggerMetrics::default()),
                publisher,
            }),
            max_inflight: max_inflight.max(1),
            queue_tx,
            queue_rx: Arc::new(Mutex::new(Some(queue_rx))),
            #[cfg(test)]
            worker_handle: Arc::new(Mutex::new(None)),
        })
    }

    fn ensure_worker_started(&self) {
        let Some(mut rx) = self.queue_rx.lock().take() else {
            return;
        };
        let client = Arc::clone(&self.inner);
        let sem = Arc::new(Semaphore::new(self.max_inflight));
        let handle = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    let _permit = permit;
                    client.send_queued_event(event).await;
                });
            }
        });
        #[cfg(test)]
        {
            *self.worker_handle.lock() = Some(handle);
        }
        #[cfg(not(test))]
        drop(handle);
    }

    pub fn metrics(&self) -> &Arc<FunctionTriggerMetrics> {
        &self.inner.metrics
    }

    #[cfg(test)]
    fn take_worker_handle(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.worker_handle.lock().take()
    }
}

impl DispatchClient {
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
        match self.client.send_signed(req).await {
            Ok(resp) if resp.status.is_success() => {
                if let Some(trace) = event.trace {
                    self.publisher.publish(trace.accepted());
                }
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
        trace: Option<S3DispatchTrace>,
    ) -> std::result::Result<(), String> {
        self.ensure_worker_started();
        let event = QueuedEvent {
            function_arn: function_arn.to_owned(),
            source_bucket_arn: source_bucket_arn.to_owned(),
            source_namespace: source_namespace.to_owned(),
            payload_json,
            trace,
        };
        match self.queue_tx.try_send(event) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.inner
                    .metrics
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
                self.inner.metrics.failed.fetch_add(1, Ordering::Relaxed);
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
        let req = self.inner.build_request(
            function_arn,
            "DryRun",
            source_bucket_arn,
            source_namespace,
            Bytes::from_static(b"{}"),
            self.inner.validate_timeout,
        )?;
        let resp = self
            .inner
            .client
            .send_signed(req)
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
mod tests;
