//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

use crate::config::S3GatewayConfig;
use contracts::{ObjectService, agent::NodeState};
use model::{DatasetId, Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{
    ActiveBootstrapMode, BootstrapHandle, MetricsServerHandle, MetricsSnapshot, bootstrap,
    start_metrics_server,
};

struct AuthorityCredentials(Arc<auth::Authority>);

#[async_trait::async_trait]
impl s3::CredentialProvider for AuthorityCredentials {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        let mut session = self
            .0
            .signing_session(access)
            .await?
            .ok_or(Error::NotFound)?;
        let credential = &mut session.credential;
        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key: std::mem::take(&mut credential.secret_key),
                session_token: credential.session_token.take(),
                expires_at: credential.expires_at,
                principal: std::mem::take(&mut credential.principal),
            },
            policy: Box::new(move |action, resource| session.allows(action, resource)),
        }))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .0
            .lookup(access)
            .await?
            .map(|credential| s3::SigningCredential {
                secret_key: credential.secret_key,
                session_token: credential.session_token,
                expires_at: credential.expires_at,
                principal: credential.principal,
            }))
    }

    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.0.authorize(access, token, action, resource).await
    }
}

/// Running stateless `gamja-gw-s3` server handle.
pub struct S3GatewayNode {
    s3_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: oneshot::Receiver<()>,
    task: Option<JoinHandle<Result<()>>>,
    gateway: Option<s3::Gateway>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl S3GatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire remote `ObjectClient`/`StateClient`/
    /// `CatalogClient` + `auth::Authority`, and start `:9000` S3 HTTP + optional `:9090` probes.
    pub async fn start(config: S3GatewayConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.work_directory)?;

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
        let raw_objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("user"))?);
        let objects: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
            node::Owner::new(raw_objects),
        )));
        let s3_parts: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("tenant:s3-parts"))?);
        let s3_state = Arc::new(pool.pooled_state("s3-state")?);
        let catalog = Arc::new(pool.pooled_catalog());

        let authority = if config.use_identity_authority && config.static_credentials.is_empty() {
            let identity_state = Arc::new(pool.pooled_state("identity")?);
            let auth_cfg = config.auth.build()?;
            Some(auth::Authority::new(identity_state, auth_cfg).await?)
        } else {
            None
        };

        let mut s3_cfg = s3::Config::new(config.work_directory.clone());
        s3_cfg.buckets = config
            .buckets
            .iter()
            .map(|(k, &v)| (k.clone(), DatasetId(v)))
            .collect();
        if !config.static_credentials.is_empty() {
            let cat = catalog.clone();
            let listed = tokio::task::spawn_blocking(move || {
                contracts::containers::Directory::containers(
                    cat.as_ref(),
                    contracts::containers::Kind::Bucket,
                )
            })
            .await
            .map_err(|_| Error::ResourceExhausted("catalog list worker failed".into()))??;
            for entry in listed {
                s3_cfg
                    .buckets
                    .entry(entry.name)
                    .or_insert(DatasetId(entry.dataset));
            }
        }
        s3_cfg.bucket_directory = Some(catalog);
        s3_cfg.persistent_state = Some(s3::PersistentState {
            records: s3_state,
            parts: s3_parts,
        });
        s3_cfg.credentials = config
            .static_credentials
            .iter()
            .map(|c| s3::Credential {
                access_key: c.access_key.clone(),
                secret_key: c.secret_key.clone(),
                buckets: c.buckets.clone(),
                read: c.read,
                write: c.write,
            })
            .collect();
        if let Some(auth) = &authority {
            s3_cfg.credential_provider = Some(Arc::new(AuthorityCredentials(auth.clone())));
        }
        s3_cfg.max_connections = config.max_connections;
        s3_cfg.max_active_requests = config.max_active_requests;
        s3_cfg.storage_workers = config.storage_workers;
        s3_cfg.read_workers = config.read_workers;
        s3_cfg.stream_buffer_bytes = config.stream_buffer_bytes;
        s3_cfg.stream_buffer_count = config.stream_buffer_count;
        s3_cfg.max_object_bytes = config.max_object_bytes;
        s3_cfg.max_spool_bytes = config.max_spool_bytes;
        s3_cfg.max_multipart_uploads = config.max_multipart_uploads;
        s3_cfg.request_timeout = Duration::from_secs(config.request_timeout_seconds);
        s3_cfg.multipart_ttl = Duration::from_secs(config.multipart_ttl_seconds);

        let gateway = s3::Gateway::new(objects, s3_cfg)?;
        let listener = TcpListener::bind(config.bind).await?;
        let s3_addr = listener.local_addr()?;

        let (stop, mut stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let gw_clone = gateway.clone();
        let task = tokio::spawn(async move {
            let res = gw_clone
                .serve(listener, async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                })
                .await;
            let _ = exited_tx.send(());
            res
        });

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
            s3_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            stop,
            exited,
            task: Some(task),
            gateway: Some(gateway),
            authority,
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn s3_addr(&self) -> SocketAddr {
        self.s3_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub async fn wait_exit(&mut self) -> Result<()> {
        let _ = (&mut self.exited).await;
        Err(Error::ResourceExhausted(
            "S3 listener stopped unexpectedly".into(),
        ))
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        let _ = self.stop.send(true);

        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(remaining(deadline), &mut task).await {
                Ok(Ok(res)) => capture(&mut failure, res),
                Ok(Err(_)) => capture(
                    &mut failure,
                    Err(Error::ResourceExhausted("S3 listener task panicked".into())),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "S3 listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(gw) = self.gateway.take() {
            capture(&mut failure, gw.quiesce(remaining(deadline)).await);
            drop(gw);
        }
        if let Some(auth) = self.authority.take() {
            capture(&mut failure, auth.quiesce(remaining(deadline)).await);
            drop(auth);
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
