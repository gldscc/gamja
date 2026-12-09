use async_trait::async_trait;
use auth::Authority;
use contracts::ObjectService;
use function::{
    FunctionError, FunctionResult, FunctionService,
    ports::{AsyncInvocationQueue, InternalCallResponse},
    runtime::{
        AuthorityRoleAssumer, HttpInternalPlatformBridge, InternalGatewayEndpoint,
        InternalGatewayTransport, SandboxWorkerSpec, V8FunctionRuntime,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http_body_util::Full;
use model::{DatasetId, Error, Result};
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest};

use crate::FunctionGatewayConfig;

pub type GatewayService =
    FunctionService<PlatformFunctionMetadataStore, ObjectCodeBundleStore, V8FunctionRuntime>;

pub fn build_service(
    config: &FunctionGatewayConfig,
    metadata: PlatformFunctionMetadataStore,
    objects: Arc<dyn ObjectService>,
    authority: Arc<Authority>,
    worker: SandboxWorkerSpec,
    async_queue: Arc<dyn AsyncInvocationQueue>,
    cluster_tls: Option<ClusterTlsSlot>,
) -> Result<Arc<GatewayService>> {
    let policy = config.runtime_policy();
    let bundles = ObjectCodeBundleStore::new(objects, DatasetId::SYSTEM, policy.code_cache_bytes);
    let endpoints = &config.internal_gateways;
    // gw-s3 keeps its in-cluster HTTP listener until #647; gw-sqs/gw-table serve cluster mTLS.
    let s3: Arc<dyn InternalGatewayTransport> =
        Arc::new(HttpClient::new(HttpClientConfig::default())?);
    let cluster_client = ClusterHttpClient::new(
        cluster_tls,
        ClusterHttpClientConfig {
            request_timeout: Duration::from_secs(config.request_timeout_seconds),
            max_response_bytes: config.max_payload_bytes,
            ..ClusterHttpClientConfig::default()
        },
    );
    let cluster: Arc<dyn InternalGatewayTransport> =
        Arc::new(ClusterGatewayTransport(cluster_client.clone()));
    // Fail closed at startup: `https://` with cluster mTLS, loopback `http://` only without it.
    let mtls_endpoint = |url: &Option<String>| -> Result<Option<InternalGatewayEndpoint>> {
        url.as_ref()
            .map(|url| {
                let uri: http::Uri = url
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid internal gateway URL".into()))?;
                cluster_client.check_endpoint(&uri)?;
                Ok(InternalGatewayEndpoint::new(
                    url.clone(),
                    Arc::clone(&cluster),
                ))
            })
            .transpose()
    };
    let bridge = HttpInternalPlatformBridge::new(
        config.region.clone(),
        endpoints
            .s3_endpoint
            .clone()
            .map(|url| InternalGatewayEndpoint::new(url, s3)),
        mtls_endpoint(&endpoints.sqs_endpoint)?,
        mtls_endpoint(&endpoints.table_endpoint)?,
        config.max_payload_bytes,
    )
    .map_err(startup_error)?;
    let runtime = V8FunctionRuntime::with_egress_policy(
        config.region.clone(),
        policy.clone(),
        Arc::new(AuthorityRoleAssumer::new(authority)),
        Arc::new(bridge),
        worker,
        config.egress.policy(),
    )
    .map_err(startup_error)?;
    FunctionService::new(
        &config.region,
        policy,
        metadata,
        bundles,
        runtime,
        async_queue,
    )
    .map(Arc::new)
}

/// `gw-sqs` / `gw-table` internal calls over the shared cluster mTLS HTTP/2 peer client.
struct ClusterGatewayTransport(ClusterHttpClient);

#[async_trait]
impl InternalGatewayTransport for ClusterGatewayTransport {
    async fn send(&self, req: HttpRequest) -> FunctionResult<InternalCallResponse> {
        let mut builder = http::Request::builder()
            .method(req.method)
            .uri(req.url.as_str());
        // The signed `host` equals the URI authority; HTTP/2 carries it as `:authority`.
        let mut headers = req.headers;
        headers.remove(http::header::HOST);
        if let Some(h) = builder.headers_mut() {
            *h = headers;
        }
        let request = builder
            .body(Full::new(req.body))
            .map_err(|_| FunctionError::Service("invalid internal gateway request".into()))?;
        let send = self.0.send(request);
        let response = match req.timeout {
            Some(timeout) => tokio::time::timeout(timeout, send)
                .await
                .map_err(|_| FunctionError::Service("internal gateway request timed out".into()))?,
            None => send.await,
        }
        .map_err(|e| FunctionError::Service(format!("internal gateway request failed: {e}")))?;
        let (parts, body) = response.into_parts();
        Ok(InternalCallResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }
}

pub(super) fn startup_error(error: FunctionError) -> Error {
    Error::backend(error)
}

pub(super) fn spawn_cleanup(
    service: std::sync::Arc<GatewayService>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while !*stop.borrow() {
            if let Err(error) = service.reconcile_pending_cleanups().await {
                model::log::warn(
                    "gamja-gw-function",
                    "background code cleanup failed",
                    &[model::log::Field::str("error", error.detail())],
                );
            }
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        }
    })
}
