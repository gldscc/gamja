use auth::Authority;
use contracts::ObjectService;
use function::{
    FunctionError, FunctionService,
    ports::AsyncInvocationQueue,
    runtime::{
        AuthorityRoleAssumer, HttpInternalPlatformBridge, SandboxWorkerSpec, V8FunctionRuntime,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;
use transport::http_client::{HttpClient, HttpClientConfig};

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
) -> Result<Arc<GatewayService>> {
    let policy = config.runtime_policy();
    let bundles = ObjectCodeBundleStore::new(objects, DatasetId::SYSTEM, policy.code_cache_bytes);
    let endpoints = &config.internal_gateways;
    let bridge = HttpInternalPlatformBridge::new(
        config.region.clone(),
        endpoints.s3_endpoint.clone(),
        endpoints.sqs_endpoint.clone(),
        endpoints.table_endpoint.clone(),
        HttpClient::new(HttpClientConfig::default())?,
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
