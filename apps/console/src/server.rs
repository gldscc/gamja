//! Live stateless `gamja-console` runtime: `:8080` HTTP console/IAM + `:9090` probes/metrics.

use crate::{
    admin::{
        AdminGuard, AdminOpExecuteRequest, AdminOpPreviewRequest, shield::ConsoleShieldService,
    },
    auth_ops::{ConsoleAuthService, DEFAULT_AUTH_SYNC_INTERVAL, ExternalAuthSyncHandle},
    autopilot_proxy::AutopilotProxy,
    config::ConsoleConfig,
    console_http::{ConsoleAsset, ConsoleHttpHandler, ConsoleUi},
    ops_proxy::OpsProxyService,
    provider::{ClusterProvider, ConsoleUsageProvider, TelemetryPeerReloader},
    registry_view::RemoteRegistryView,
    router::{ConsoleHttpServer, RouterConfig, start_router},
    uploads::RemoteUploads,
    user_ops::{UserEndpointsResponse, UserOpsService},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage, new_file_share_storage},
};
use contracts::{ObjectService, files::FilesPort};
use dashboard::{Dashboard, Settings as DashboardSettings};
use gateway_kit::{capture_error, remaining_drain, shutdown_runtime_async, start_gateway_metrics};
use model::{DatasetId, Error, Result};
use serde::Serialize;
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    ActiveBootstrapMode, BootstrapConfig, BootstrapHandle, DirectPeerPool, MetricsServerHandle,
};

struct ConsoleApp {
    dashboard: Arc<Dashboard>,
    provider: Arc<ClusterProvider>,
    admin: Arc<AdminGuard>,
}

fn spawn_json_blocking<T, F>(
    worker_label: &'static str,
    task: F,
) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'static>>
where
    T: Serialize,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    Box::pin(async move {
        tokio::task::spawn_blocking(move || {
            let reply = task()?;
            serde_json::to_vec(&reply).map_err(Error::backend)
        })
        .await
        .map_err(|_| Error::ResourceExhausted(worker_label.into()))?
    })
}

impl ConsoleUi for ConsoleApp {
    fn preview_placement(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.preview_placement(bytes)
    }

    fn command(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.command(bytes)
    }

    fn asset(&self, path: &str) -> Option<ConsoleAsset> {
        self.dashboard.asset(path)
    }

    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.snapshot()
    }

    fn cluster_snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let provider = Arc::clone(&self.provider);
        spawn_json_blocking("cluster snapshot worker failed", move || {
            provider.cluster_view()
        })
    }

    fn audit_log(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        spawn_json_blocking("audit list worker failed", move || {
            admin.list_audit(after_seq, limit)
        })
    }

    fn preview_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        spawn_json_blocking("admin op preview worker failed", move || {
            let req: AdminOpPreviewRequest = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid admin op preview JSON".into()))?;
            admin.preview(&actor, &session_id, req)
        })
    }

    fn execute_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        let provider = Arc::clone(&self.provider);
        spawn_json_blocking("admin op execute worker failed", move || {
            let req: AdminOpExecuteRequest = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid admin op execute JSON".into()))?;
            let reply = admin.execute(&actor, &session_id, req)?;
            provider.invalidate_cluster_view_cache();
            Ok(reply)
        })
    }

    fn quiesce(&self, timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        self.dashboard.quiesce(timeout)
    }
}

/// Running stateless `gamja-console` server handle.
pub struct ConsoleNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    auth_sync: Option<ExternalAuthSyncHandle>,
    router: Option<ConsoleHttpServer>,
    console_ui: Option<Arc<dyn ConsoleUi>>,
    authority: Option<Arc<auth::Authority>>,
    uploads_engine: Option<s3::Gateway>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

struct StorageBackends {
    tables: contracts::table::PlatformTableClient,
    catalog: Arc<dyn contracts::containers::Directory>,
    user_objects: Arc<dyn ObjectService>,
    web_parts: Arc<dyn ObjectService>,
    bucket_storage: Arc<RemoteBucketStorage>,
    file_share_storage: Arc<RemoteFileShareStorage>,
    registry_view: Option<Arc<RemoteRegistryView>>,
    usage_provider: Arc<ConsoleUsageProvider>,
}

fn build_storage_backends(
    pool: &transport::AgentPool,
    config: &ConsoleConfig,
) -> Result<StorageBackends> {
    let tables = pool.platform_tables();
    let catalog: Arc<dyn contracts::containers::Directory> = Arc::new(pool.pooled_catalog());
    let user_objects: Arc<dyn ObjectService> = Arc::new(pool.pooled_objects(None, Some("user"))?);
    let web_parts: Arc<dyn ObjectService> =
        Arc::new(pool.pooled_objects(None, Some("tenant:web-multipart-parts"))?);

    let bucket_storage = Arc::new(RemoteBucketStorage::new(
        Arc::clone(&catalog) as _,
        Arc::clone(&user_objects),
    ));
    let pool_for_files = pool.clone();
    let files_factory = Arc::new(move |dataset: DatasetId| -> Arc<dyn FilesPort> {
        Arc::new(pool_for_files.pooled_files(Some(dataset)))
    });
    let file_share_storage = Arc::new(new_file_share_storage(
        Arc::clone(&catalog) as _,
        files_factory,
        config.nfs_public_host.clone(),
        config.nfs_public_port,
    ));
    let registry_view = if let Some(ref reg_endpoint) = config.registry_endpoint {
        let reg_objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
        Some(RemoteRegistryView::new(
            reg_objects,
            tables.clone(),
            reg_endpoint.clone(),
        )?)
    } else {
        None
    };
    let usage_provider = Arc::new(ConsoleUsageProvider::new(
        Arc::clone(&bucket_storage),
        Arc::clone(&file_share_storage),
        registry_view.as_ref().map(Arc::clone),
    ));
    Ok(StorageBackends {
        tables,
        catalog,
        user_objects,
        web_parts,
        bucket_storage,
        file_share_storage,
        registry_view,
        usage_provider,
    })
}

struct ControlServices {
    console_ui: Arc<dyn ConsoleUi>,
    autopilot: Arc<AutopilotProxy>,
    ops_proxy: Arc<OpsProxyService>,
}

async fn build_control_services(
    pool: &transport::AgentPool,
    controller: Option<transport::ControllerClient>,
    telemetry_peers: Option<DirectPeerPool>,
    autopilot: Arc<AutopilotProxy>,
    usage_provider: Arc<ConsoleUsageProvider>,
    config: &ConsoleConfig,
) -> Result<ControlServices> {
    let mut provider =
        ClusterProvider::new(pool.clone(), controller.clone()).with_usage(usage_provider as _);
    if let Some(peers) = telemetry_peers {
        provider = provider.with_telemetry_peers(peers);
    }
    let provider = Arc::new(provider);
    let dashboard = Dashboard::new(
        Arc::clone(&provider) as _,
        DashboardSettings {
            interval: Duration::from_secs(config.interval_seconds),
            history_samples: config.history_samples,
        },
    )
    .await?;
    let admin = Arc::new(AdminGuard::new(pool.clone(), controller.clone())?);
    let ops_proxy = Arc::new(OpsProxyService::new(
        Arc::clone(&provider),
        controller,
        config.allow_insecure_loopback,
    )?);
    let console_ui: Arc<dyn ConsoleUi> = Arc::new(ConsoleApp {
        dashboard,
        provider,
        admin,
    });
    Ok(ControlServices {
        console_ui,
        autopilot,
        ops_proxy,
    })
}

fn build_uploads(
    config: &ConsoleConfig,
    backends: &StorageBackends,
) -> Result<(s3::Gateway, Arc<RemoteUploads>)> {
    let mut upload_cfg = s3::Config::new(
        s3::PersistentState {
            tables: backends.tables.clone(),
            parts: Arc::clone(&backends.web_parts),
        },
        Arc::clone(&backends.catalog) as Arc<dyn contracts::containers::Directory>,
    );
    upload_cfg.limits.max_object_bytes = config.max_upload_bytes;
    upload_cfg.limits.max_spool_bytes = config.max_pending_upload_bytes;
    upload_cfg.multipart.max_multipart_uploads = config.max_upload_sessions;
    upload_cfg.multipart.multipart_ttl = Duration::from_secs(config.upload_ttl_seconds);
    let uploads_engine =
        s3::Gateway::native_uploads(Arc::clone(&backends.user_objects), upload_cfg)?;
    let remote_uploads = Arc::new(RemoteUploads::new(
        Arc::clone(&backends.catalog) as _,
        Arc::clone(&backends.user_objects),
        uploads_engine.uploads(),
        config.max_upload_bytes,
    ));
    Ok((uploads_engine, remote_uploads))
}

fn build_console_http_handler(
    authority: Arc<auth::Authority>,
    console_ui: Arc<dyn ConsoleUi>,
    backends: &StorageBackends,
    remote_uploads: Arc<RemoteUploads>,
) -> Arc<ConsoleHttpHandler> {
    Arc::new(ConsoleHttpHandler {
        authority,
        console_ui,
        containers: Some(Arc::clone(&backends.catalog)),
        user_catalog: Some(Arc::clone(&backends.bucket_storage) as _),
        user_objects: Some(Arc::clone(&backends.bucket_storage) as _),
        user_files: Some(Arc::clone(&backends.file_share_storage) as _),
        user_usage: Some(Arc::clone(&backends.usage_provider) as _),
        uploads: Some(remote_uploads),
        user_registry: backends.registry_view.as_ref().map(|v| Arc::clone(v) as _),
    })
}

async fn start_console_http_server(
    config: &ConsoleConfig,
    router_cfg: RouterConfig,
    controller: Option<transport::ControllerClient>,
    services: ControlServices,
    console_http: Arc<ConsoleHttpHandler>,
    backends: &StorageBackends,
    drain_timeout: Duration,
) -> Result<(ConsoleHttpServer, Option<ExternalAuthSyncHandle>)> {
    let authority = Arc::clone(&console_http.authority);
    let has_controller = controller.is_some();
    let auth_ops = Arc::new(ConsoleAuthService::new(
        Arc::clone(&authority),
        controller.clone(),
        router_cfg.public_origin.clone(),
        config.allow_insecure_loopback,
    ));
    if has_controller && let Err(err) = auth_ops.sync_from_backend().await {
        model::log::warn(
            "gamja-console",
            "initial external auth sync failed; will retry periodically",
            &[model::log::Field::display("error", &err)],
        );
    }
    let shield = Arc::new(ConsoleShieldService::new(
        Arc::clone(&authority),
        controller,
    ));
    let _ = shield.status().await;

    let endpoints = UserEndpointsResponse {
        s3: config.s3_endpoint.clone(),
        table: config.table_endpoint.clone(),
        dynamodb: config.table_endpoint.clone(),
        registry: config.registry_endpoint.clone(),
        webdav: config.webdav_endpoint.clone(),
        nfs: Some(format!(
            "{}:{}",
            config.nfs_public_host, config.nfs_public_port
        )),
    };
    let user_ops = Arc::new(
        UserOpsService::new(crate::user_ops::UserOpsParams {
            authority: Arc::clone(&authority),
            ops: Arc::clone(&services.ops_proxy),
            bucket_storage: Arc::clone(&backends.bucket_storage),
            file_share_storage: Arc::clone(&backends.file_share_storage),
            public_origin: router_cfg.public_origin.clone(),
            endpoints,
        })?
        .with_registry(backends.registry_view.as_ref().map(|v| Arc::clone(v) as _)),
    );
    let auth_ops_sync = Arc::clone(&auth_ops);
    let router = start_router(crate::router::ConsoleRouterParams {
        bind: config.bind,
        authority,
        auth_ops,
        console_ui: services.console_ui,
        console_http,
        autopilot: services.autopilot,
        ops: services.ops_proxy,
        shield,
        user_ops,
        cfg: router_cfg,
        drain_timeout,
    })
    .await?;
    let auth_sync =
        has_controller.then(|| auth_ops_sync.spawn_sync_loop(DEFAULT_AUTH_SYNC_INTERVAL));
    Ok((router, auth_sync))
}

async fn bootstrap_console_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
    autopilot_url: Option<String>,
) -> Result<(BootstrapHandle, Option<DirectPeerPool>, Arc<AutopilotProxy>)> {
    tokio::task::spawn_blocking(move || {
        let reloader = TelemetryPeerReloader::new();
        let telemetry_cb = reloader.reload_callback();
        let ap_slot: Arc<parking_lot::RwLock<Option<Arc<AutopilotProxy>>>> =
            Arc::new(parking_lot::RwLock::new(None));
        let ap_cb = Arc::clone(&ap_slot);
        let on_tls_reload: transport::bootstrap::TlsReloadCallback =
            Arc::new(move |cert_pem, key_pem, ca_pem| {
                telemetry_cb(cert_pem, key_pem, ca_pem)?;
                if let Some(proxy) = ap_cb.read().as_ref() {
                    proxy.reload_mtls(ca_pem, cert_pem, key_pem)?;
                }
                Ok(())
            });
        let handle = transport::bootstrap(boot_cfg, Some(on_tls_reload))?;
        if handle.mode() == ActiveBootstrapMode::Cluster {
            handle.agent_pool().wait_ready(wait_timeout)?;
        }
        let pki = handle.pki();
        let telemetry_peers = reloader.bind_from_pki(pki.as_ref())?;
        let autopilot = Arc::new(AutopilotProxy::new(autopilot_url.as_deref(), pki.as_ref())?);
        *ap_slot.write() = Some(Arc::clone(&autopilot));
        Ok((handle, telemetry_peers, autopilot))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?
}

impl ConsoleNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire stateless remote console/storage
    /// providers + 4-layer guarded admin ops, and start `:8080` HTTP + optional `:9090` probes.
    pub async fn start(config: ConsoleConfig) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let mut auth_cfg = config.build_auth_config()?;
        let router_cfg = RouterConfig::from_console(&config)?;

        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let (bootstrap_handle, telemetry_peers, autopilot) =
            bootstrap_console_async(boot_cfg, wait_timeout, config.autopilot_url.clone()).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();
        if bootstrap_handle.mode() == ActiveBootstrapMode::Cluster && controller.is_none() {
            return Err(Error::backend_message(
                "cluster bootstrap missing controller client",
            ));
        }

        let backends = build_storage_backends(&pool, &config)?;
        let services = build_control_services(
            &pool,
            controller.clone(),
            telemetry_peers,
            autopilot,
            Arc::clone(&backends.usage_provider),
            &config,
        )
        .await?;
        let (uploads_engine, remote_uploads) = build_uploads(&config, &backends)?;
        auth_cfg.network.console_redirect_enabled = true;

        let authority = auth::Authority::new(backends.tables.clone(), auth_cfg).await?;
        crate::shared::auth_gate::ensure_root_admin_role(&authority).await?;
        let console_ui_for_shutdown = Arc::clone(&services.console_ui);
        let console_http = build_console_http_handler(
            Arc::clone(&authority),
            Arc::clone(&services.console_ui),
            &backends,
            remote_uploads,
        );
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let (router, auth_sync) = start_console_http_server(
            &config,
            router_cfg,
            controller,
            services,
            console_http,
            &backends,
            drain_timeout,
        )
        .await?;
        let http_addr = router.local_addr();

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, Arc::clone(&ready), pool)?;

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout,
            ready,
            auth_sync,
            router: Some(router),
            console_ui: Some(console_ui_for_shutdown),
            authority: Some(authority),
            uploads_engine: Some(uploads_engine),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        if let Some(auth_sync) = self.auth_sync.take() {
            auth_sync.shutdown().await;
        }
        if let Some(router) = self.router.take() {
            capture_error(&mut failure, router.shutdown().await);
        }
        if let Some(console_ui) = self.console_ui.take() {
            capture_error(
                &mut failure,
                console_ui.quiesce(remaining_drain(deadline)).await,
            );
            drop(console_ui);
        }
        if let Some(authority) = self.authority.take() {
            capture_error(
                &mut failure,
                authority.quiesce(remaining_drain(deadline)).await,
            );
            drop(authority);
        }
        if let Some(uploads) = self.uploads_engine.take() {
            capture_error(
                &mut failure,
                uploads.quiesce(remaining_drain(deadline)).await,
            );
            drop(uploads);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}
