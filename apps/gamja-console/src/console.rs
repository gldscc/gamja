//! Live stateless `gamja-console` runtime: `:8080` HTTP console/IAM + `:9090` probes/metrics.

use crate::{
    admin::{AdminGuard, AdminOpExecuteRequest, AdminOpPreviewRequest},
    config::ConsoleConfig,
    provider::{ClusterProvider, ConsoleUsageProvider},
    registry_view::RemoteRegistryView,
    uploads::RemoteUploads,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use auth::http::console::{ConsoleAsset, ConsoleUi};
use contracts::{ObjectService, agent::NodeState, files::FilesPort};
use dashboard::{Dashboard, Settings as DashboardSettings};
use model::{DatasetId, Error, Result};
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
    ActiveBootstrapMode, BootstrapHandle, MetricsServerHandle, MetricsSnapshot, bootstrap,
    start_metrics_server,
};

struct ConsoleApp {
    dashboard: Arc<Dashboard>,
    provider: Arc<ClusterProvider>,
    admin: Arc<AdminGuard>,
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
        let provider = self.provider.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let view = provider.cluster_view()?;
                serde_json::to_vec(&view).map_err(|e| Error::Backend(Box::new(e)))
            })
            .await
            .map_err(|_| Error::ResourceExhausted("cluster snapshot worker failed".into()))?
        })
    }

    fn audit_log(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = self.admin.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let reply = admin.list_audit(after_seq, limit)?;
                serde_json::to_vec(&reply).map_err(|e| Error::Backend(Box::new(e)))
            })
            .await
            .map_err(|_| Error::ResourceExhausted("audit list worker failed".into()))?
        })
    }

    fn preview_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = self.admin.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let req: AdminOpPreviewRequest = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid admin op preview JSON"))?;
                let reply = admin.preview(&actor, &session_id, req)?;
                serde_json::to_vec(&reply).map_err(|e| Error::Backend(Box::new(e)))
            })
            .await
            .map_err(|_| Error::ResourceExhausted("admin op preview worker failed".into()))?
        })
    }

    fn execute_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = self.admin.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let req: AdminOpExecuteRequest = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid admin op execute JSON"))?;
                let reply = admin.execute(&actor, &session_id, req)?;
                serde_json::to_vec(&reply).map_err(|e| Error::Backend(Box::new(e)))
            })
            .await
            .map_err(|_| Error::ResourceExhausted("admin op execute worker failed".into()))?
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
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = tokio::task::spawn_blocking(move || {
            let handle = bootstrap(boot_cfg, None)?;
            if handle.mode() == ActiveBootstrapMode::Cluster {
                handle.agent_pool().wait_ready(wait_timeout)?;
            }
            Ok::<_, Error>(handle)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;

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
            catalog.clone(),
            user_objects.clone(),
        ));
        let pool_for_files = pool.clone();
        let files_factory = Arc::new(move |dataset: DatasetId| -> Arc<dyn FilesPort> {
            Arc::new(pool_for_files.pooled_files(Some(dataset)))
        });
        let file_share_storage = Arc::new(RemoteFileShareStorage::new(
            catalog.clone(),
            files_factory,
            config.nfs_public_host.clone(),
            config.nfs_public_port,
        ));
        let registry_view = if let Some(reg_endpoint) = &config.registry_endpoint {
            let reg_objects: Arc<dyn ObjectService> =
                Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
            let reg_records = Arc::new(pool.pooled_state("registry")?);
            let reg_work = config.upload_work_directory.join("registry-view");
            std::fs::create_dir_all(&reg_work)?;
            Some(RemoteRegistryView::new(
                reg_objects,
                reg_records,
                reg_work,
                reg_endpoint.clone(),
                config.registry_roles.clone(),
            )?)
        } else {
            None
        };
        let usage_provider = Arc::new(ConsoleUsageProvider::new(
            bucket_storage.clone(),
            file_share_storage.clone(),
            registry_view.clone(),
        ));

        let provider = Arc::new(
            ClusterProvider::new(pool.clone(), controller.clone(), config.allow_direct_admin)
                .with_usage(usage_provider.clone()),
        );
        let dashboard = Dashboard::new(
            provider.clone(),
            DashboardSettings {
                interval: Duration::from_secs(config.interval_seconds),
                history_samples: config.history_samples,
            },
        )
        .await?;
        let admin = Arc::new(AdminGuard::new(
            pool.clone(),
            controller,
            config.allow_direct_admin,
        )?);
        let console_ui: Arc<dyn ConsoleUi> = Arc::new(ConsoleApp {
            dashboard,
            provider,
            admin,
        });

        let mut upload_cfg = s3::Config::new(config.upload_work_directory.clone());
        upload_cfg.persistent_state = Some(s3::PersistentState {
            records: web_state,
            parts: web_parts,
        });
        upload_cfg.max_object_bytes = config.max_upload_bytes;
        upload_cfg.max_spool_bytes = config.max_pending_upload_bytes;
        upload_cfg.max_multipart_uploads = config.max_upload_sessions;
        upload_cfg.multipart_ttl = Duration::from_secs(config.upload_ttl_seconds);
        let uploads_engine = s3::Gateway::native_uploads(user_objects.clone(), upload_cfg)?;
        let remote_uploads = Arc::new(RemoteUploads::new(
            catalog.clone(),
            user_objects,
            uploads_engine.uploads(),
            config.max_upload_bytes,
        ));

        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.console = Some(console_ui);
        auth_cfg.containers = Some(catalog);
        auth_cfg.user_catalog = Some(bucket_storage.clone());
        auth_cfg.user_objects = Some(bucket_storage);
        auth_cfg.user_files = Some(file_share_storage);
        auth_cfg.user_usage = Some(usage_provider);
        auth_cfg.uploads = Some(remote_uploads);
        if let Some(view) = registry_view {
            auth_cfg.user_registry = Some(view);
        }

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let server = authority
            .clone()
            .serve_with_shutdown_timeout(config.bind, drain_timeout)
            .await?;
        let http_addr = server.local_addr();

        let ready = Arc::new(AtomicBool::new(true));
        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let ready_flag = ready.clone();
            let pool_ref = pool.clone();
            Some(start_metrics_server(
                metrics_bind,
                Arc::new(move || {
                    let is_ready =
                        ready_flag.load(Ordering::Acquire) && !pool_ref.endpoints().is_empty();
                    MetricsSnapshot {
                        ready: is_ready,
                        fenced: false,
                        node_state: if ready_flag.load(Ordering::Acquire) {
                            NodeState::Active
                        } else {
                            NodeState::Draining
                        },
                        telemetry: None,
                        rpc: None,
                    }
                }),
            )?)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout,
            ready,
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

    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        if let Some(server) = self.server.take() {
            capture(&mut failure, server.shutdown().await);
        }
        if let Some(authority) = self.authority.take() {
            capture(&mut failure, authority.quiesce(remaining(deadline)).await);
            drop(authority);
        }
        if let Some(uploads) = self.uploads_engine.take() {
            capture(&mut failure, uploads.quiesce(remaining(deadline)).await);
            drop(uploads);
        }
        if let Some(boot) = self.bootstrap.take() {
            let _ = tokio::task::spawn_blocking(move || boot.shutdown()).await;
        }
        if let Some(metrics) = self.metrics.take() {
            let res = tokio::task::spawn_blocking(move || metrics.shutdown())
                .await
                .map_err(|_| Error::ResourceExhausted("metrics shutdown worker failed".into()))
                .and_then(|r| r);
            capture(&mut failure, res);
        }
        failure.map_or(Ok(()), Err)
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100))
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(err) = result
        && failure.is_none()
    {
        *failure = Some(err);
    }
}
