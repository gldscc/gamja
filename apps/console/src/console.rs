//! Live stateless `gamja-console` runtime: `:8080` HTTP console/IAM + `:9090` probes/metrics.

use crate::{
    admin::{
        AdminGuard, AdminOpExecuteRequest, AdminOpPreviewRequest, shield::ConsoleShieldService,
    },
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    config::ConsoleConfig,
    http_router::{ConsoleHttpServer, RouterConfig, start_router},
    ops_proxy::OpsProxyService,
    provider::{ClusterProvider, ConsoleUsageProvider},
    registry_view::RemoteRegistryView,
    uploads::RemoteUploads,
    user_ops::{UserEndpointsResponse, UserOpsService},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use auth::http::console::{ConsoleAsset, ConsoleUi};
use contracts::{ObjectService, files::FilesPort};
use dashboard::{Dashboard, Settings as DashboardSettings};
use model::{DatasetId, Error, Result};
use serde::Serialize;
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    BootstrapHandle, MetricsServerHandle, bootstrap_gateway_async, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics_async, start_gateway_metrics,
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
            serde_json::to_vec(&reply).map_err(|e| Error::Backend(Box::new(e)))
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
                .map_err(|_| Error::InvalidArgument("invalid admin op preview JSON"))?;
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
        spawn_json_blocking("admin op execute worker failed", move || {
            let req: AdminOpExecuteRequest = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid admin op execute JSON"))?;
            admin.execute(&actor, &session_id, req)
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
    router: Option<ConsoleHttpServer>,
    server: Option<auth::http::RunningServer>,
    authority: Option<Arc<auth::Authority>>,
    uploads_engine: Option<s3::Gateway>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl ConsoleNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire stateless remote console/storage
    /// providers + 4-layer guarded admin ops, and start `:8080` HTTP + optional `:9090` probes.
    pub async fn start(config: ConsoleConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.upload_work_directory)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let mut auth_cfg = config.build_auth_config()?;
        let router_cfg = RouterConfig::from_console(&config)?;

        let ConsoleConfig {
            bind,
            metrics_bind,
            allow_insecure_loopback,
            agent_wait_seconds,
            interval_seconds,
            history_samples,
            allow_direct_admin,
            drain_timeout_seconds,
            autopilot_url,
            autopilot_api_token,
            upload_work_directory,
            max_upload_bytes,
            max_pending_upload_bytes,
            max_upload_sessions,
            upload_ttl_seconds,
            nfs_public_host,
            nfs_public_port,
            s3_endpoint,
            table_endpoint,
            webdav_endpoint,
            registry_endpoint,
            registry_roles,
            ..
        } = config;

        let wait_timeout = Duration::from_secs(agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();

        let identity_state = Arc::new(pool.pooled_state("identity")?);
        let catalog = Arc::new(pool.pooled_catalog());
        let user_objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("user"))?);
        let web_parts: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("tenant:web-multipart-parts"))?);
        let web_state = Arc::new(pool.pooled_state("web-multipart")?);

        let bucket_storage = Arc::new(RemoteBucketStorage::new(
            Arc::clone(&catalog) as _,
            Arc::clone(&user_objects),
        ));
        let pool_for_files = pool.clone();
        let files_factory = Arc::new(move |dataset: DatasetId| -> Arc<dyn FilesPort> {
            Arc::new(pool_for_files.pooled_files(Some(dataset)))
        });
        let file_share_storage = Arc::new(RemoteFileShareStorage::new(
            Arc::clone(&catalog) as _,
            files_factory,
            nfs_public_host.clone(),
            nfs_public_port,
        ));
        let registry_view = if let Some(ref reg_endpoint) = registry_endpoint {
            let reg_objects: Arc<dyn ObjectService> =
                Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
            let reg_records = Arc::new(pool.pooled_state("registry")?);
            let reg_work = upload_work_directory.join("registry-view");
            std::fs::create_dir_all(&reg_work)?;
            Some(RemoteRegistryView::new(
                reg_objects,
                reg_records,
                reg_work,
                reg_endpoint.clone(),
                registry_roles,
            )?)
        } else {
            None
        };
        let usage_provider = Arc::new(ConsoleUsageProvider::new(
            Arc::clone(&bucket_storage),
            Arc::clone(&file_share_storage),
            registry_view.as_ref().map(Arc::clone),
        ));

        let provider = Arc::new(
            ClusterProvider::new(pool.clone(), controller.clone(), allow_direct_admin)
                .with_usage(Arc::clone(&usage_provider) as _),
        );
        let dashboard = Dashboard::new(
            Arc::clone(&provider) as _,
            DashboardSettings {
                interval: Duration::from_secs(interval_seconds),
                history_samples,
            },
        )
        .await?;
        let admin = Arc::new(AdminGuard::new(
            pool.clone(),
            controller.clone(),
            allow_direct_admin,
        )?);
        let autopilot = Arc::new(AutopilotProxy::new(
            autopilot_url.as_deref(),
            autopilot_api_token.as_deref(),
        )?);
        let ops_proxy = Arc::new(OpsProxyService::new(
            Arc::clone(&provider),
            controller.clone(),
        )?);
        let console_ui: Arc<dyn ConsoleUi> = Arc::new(ConsoleApp {
            dashboard,
            provider,
            admin,
        });

        let mut upload_cfg = s3::Config::new(upload_work_directory);
        upload_cfg.persistent_state = Some(s3::PersistentState {
            records: web_state,
            parts: web_parts,
        });
        upload_cfg.max_object_bytes = max_upload_bytes;
        upload_cfg.max_spool_bytes = max_pending_upload_bytes;
        upload_cfg.max_multipart_uploads = max_upload_sessions;
        upload_cfg.multipart_ttl = Duration::from_secs(upload_ttl_seconds);
        let uploads_engine = s3::Gateway::native_uploads(Arc::clone(&user_objects), upload_cfg)?;
        let remote_uploads = Arc::new(RemoteUploads::new(
            Arc::clone(&catalog) as _,
            user_objects,
            uploads_engine.uploads(),
            max_upload_bytes,
        ));

        auth_cfg.console = Some(console_ui);
        auth_cfg.containers = Some(catalog);
        auth_cfg.user_catalog = Some(Arc::clone(&bucket_storage) as _);
        auth_cfg.user_objects = Some(Arc::clone(&bucket_storage) as _);
        auth_cfg.user_files = Some(Arc::clone(&file_share_storage) as _);
        auth_cfg.user_usage = Some(usage_provider);
        auth_cfg.uploads = Some(remote_uploads);
        if let Some(view) = registry_view {
            auth_cfg.user_registry = Some(view);
        }

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let auth_ops = Arc::new(ConsoleAuthService::new(
            Arc::clone(&authority),
            controller.clone(),
            router_cfg.public_origin.clone(),
            allow_insecure_loopback,
        ));
        let shield = Arc::new(ConsoleShieldService::new(
            Arc::clone(&authority),
            controller,
        ));
        let _ = shield.status().await;
        let drain_timeout = Duration::from_secs(drain_timeout_seconds);
        let internal_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let server = Arc::clone(&authority)
            .serve_with_shutdown_timeout(internal_bind, drain_timeout)
            .await?;
        let endpoints = UserEndpointsResponse {
            s3: s3_endpoint,
            table: table_endpoint.clone(),
            dynamodb: table_endpoint,
            registry: registry_endpoint,
            webdav: webdav_endpoint,
            nfs: Some(format!("{nfs_public_host}:{nfs_public_port}")),
        };
        let user_ops = Arc::new(UserOpsService::new(crate::user_ops::UserOpsParams {
            authority: Arc::clone(&authority),
            authority_addr: server.local_addr(),
            ops: Arc::clone(&ops_proxy),
            bucket_storage,
            file_share_storage,
            public_origin: router_cfg.public_origin.clone(),
            endpoints,
        })?);
        let router = start_router(crate::http_router::ConsoleRouterParams {
            bind,
            authority_addr: server.local_addr(),
            authority: Arc::clone(&authority),
            auth_ops,
            autopilot,
            ops: ops_proxy,
            shield,
            user_ops,
            cfg: router_cfg,
            drain_timeout,
        })
        .await?;
        let http_addr = router.local_addr();

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(metrics_bind, Arc::clone(&ready), pool)?;

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout,
            ready,
            router: Some(router),
            server: Some(server),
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
        if let Some(router) = self.router.take() {
            capture_error(&mut failure, router.shutdown().await);
        }
        if let Some(server) = self.server.take() {
            capture_error(&mut failure, server.shutdown().await);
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
        shutdown_bootstrap_and_metrics_async(
            self.bootstrap.take(),
            self.metrics.take(),
            &mut failure,
        )
        .await;
        failure.map_or(Ok(()), Err)
    }
}
