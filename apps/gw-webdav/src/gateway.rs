//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.

use crate::{
    config::WebdavGatewayConfig, role_auth::WebdavRoleGateway, storage::RemoteFilesStorage,
};
use contracts::files::FilesPort;
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use model::{DatasetId, Error, Result};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-webdav";
const SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    sync_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<Result<()>>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl WebdavGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteFilesStorage` (`FilesClient`
    /// and `CatalogClient`), `StateClient(webdav-locks)`, `auth::Authority(StateClient(identity))`,
    /// and start `:8081` WebDAV HTTP + optional `:9090` probes.
    pub async fn start(config: WebdavGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let catalog = Arc::new(pool.pooled_catalog());
        let locks = Arc::new(pool.pooled_state("webdav-locks")?);
        let identity_state = Arc::new(pool.pooled_state(contracts::state::IDENTITY_STATE_NS)?);
        let authz_state = Arc::new(pool.pooled_state(contracts::state::AUTHZ_STATE_NS)?);
        let authz_resource_state =
            Arc::new(pool.pooled_state(contracts::state::AUTHZ_RESOURCE_STATE_NS)?);

        let pool_for_files = pool.clone();
        let remote_storage = Arc::new(RemoteFilesStorage::new(
            catalog.clone(),
            Arc::new(move |dataset: DatasetId| {
                Arc::new(pool_for_files.pooled_files(Some(dataset))) as Arc<dyn FilesPort>
            }),
            config.share_public_host.clone(),
            config.share_public_port,
            config.read_only,
        ));

        let dav_gateway = Arc::new(webdav::Gateway::new(
            remote_storage.clone(),
            locks,
            webdav::Config {
                max_file_bytes: config.max_file_bytes,
                memory_reserve: None,
            },
        )?);

        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.ports.containers = Some(catalog);
        auth_cfg.ports.user_files = Some(remote_storage);
        auth_cfg.ports.webdav = Some(Arc::clone(&dav_gateway) as _);
        auth_cfg.ports.authz_state = Some(authz_state);
        auth_cfg.ports.authz_resource_state = Some(authz_resource_state);
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let sync_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(
            model::time::now_ms(),
            config
                .authz
                .security_max_staleness_secs
                .saturating_mul(1_000),
        ));
        let role_gateway = Arc::new(WebdavRoleGateway::new(
            Arc::clone(&authority),
            dav_gateway,
            &config,
            Arc::clone(&sync_tracker),
        )?);
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let (stop, stopping) = watch::channel(false);
        let (webdav_addr, http_task) = serve_webdav_http(
            config.bind,
            &config,
            Arc::clone(&authority),
            role_gateway,
            drain_timeout,
            stopping.clone(),
        )
        .await?;

        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            SECURITY_SYNC_INTERVAL,
            stopping,
            move || {
                let (_status, res) = gateway_kit::security::sync_security_state_tracked(
                    &sync_tracker,
                    &sync_pool,
                    |records| sync_auth.replace_quarantine_list(records),
                    || sync_auth.sync_revocation_epoch().map(|_| ()),
                    || {
                        sync_auth.sync_authz_epoch()?;
                        sync_auth.authorizer().record_security_sync();
                        Ok(())
                    },
                );
                res
            },
        );

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            webdav_addr,
            metrics_addr,
            drain_timeout,
            ready,
            stop,
            sync_task: Some(sync_task),
            http_task: Some(http_task),
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn webdav_addr(&self) -> SocketAddr {
        self.webdav_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        let _ = self.stop.send(true);
        if let Some(mut sync_task) = self.sync_task.take()
            && tokio::time::timeout(remaining_drain(deadline), &mut sync_task)
                .await
                .is_err()
        {
            sync_task.abort();
            let _ = sync_task.await;
        }
        if let Some(mut http_task) = self.http_task.take() {
            match tokio::time::timeout(remaining_drain(deadline), &mut http_task).await {
                Ok(Ok(res)) => capture_error(&mut failure, res),
                Ok(Err(_)) => capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "WebDAV HTTP listener panicked".into(),
                    )),
                ),
                Err(_) => {
                    http_task.abort();
                    let _ = http_task.await;
                    capture_error(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "WebDAV HTTP listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}

async fn serve_webdav_http(
    address: SocketAddr,
    config: &WebdavGatewayConfig,
    authority: Arc<auth::Authority>,
    role_gateway: Arc<WebdavRoleGateway>,
    shutdown_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    if !address.ip().is_loopback()
        && (!config.public_origin.starts_with("https://")
            || (config.trusted_proxy_ips.is_empty() && config.trusted_proxy_cidrs.is_empty()))
    {
        return Err(Error::InvalidArgument(
            "nonloopback webdav listener requires HTTPS public_origin and trusted proxy networks"
                .into(),
        ));
    }
    let listener = TcpListener::bind(address).await.map_err(Error::backend)?;
    let bound = listener.local_addr().map_err(Error::backend)?;
    let slots = Arc::new(Semaphore::new(32));
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = transport::wait_for_shutdown_signal(&mut stopping) => break,
                (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < 32 => {
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let authority = Arc::clone(&authority);
                    let role_gateway = Arc::clone(&role_gateway);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |request| {
                            let authority = Arc::clone(&authority);
                            let role_gateway = Arc::clone(&role_gateway);
                            async move {
                                let resp = if WebdavRoleGateway::is_role_first_dav_request(&request) {
                                    role_gateway.handle_role_dav(request, peer.ip()).await
                                } else {
                                    authority.handle_http_request(request, peer.ip()).await
                                };
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let builder = transport::hardened_http1_api_builder();
                        let connection = builder.serve_connection(TokioIo::new(stream), service);
                        tokio::pin!(connection);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(600)) => {},
                            _ = connection.as_mut() => {},
                            _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                                connection.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(shutdown_timeout, connection.as_mut()).await;
                            },
                        }
                    });
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            }
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    });
    Ok((bound, task))
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::{
        StateCondition, StateMutation, StatePage, StateStore, StateValue,
        security_shield::{
            QUARANTINE_LIST_KEY, QuarantineTarget, QuarantinedPrincipal, SHIELD_STATE_NS,
        },
        state::RecordVisit,
    };
    use model::Error;
    use std::{
        collections::BTreeMap,
        sync::{Mutex, atomic::AtomicBool},
    };
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, StateServices,
        start_multiplex,
    };

    const TEST_TOKEN: &str = "gamja-gw-webdav-sync-unit-tok-32";

    #[derive(Default)]
    struct ToggleState {
        records: Mutex<BTreeMap<String, Vec<u8>>>,
        fail_loads: AtomicBool,
    }

    impl StateStore for ToggleState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            if self.fail_loads.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient state failure"));
            }
            Ok(self
                .records
                .lock()
                .expect("lock")
                .get(key)
                .cloned()
                .map(Bytes::from))
        }

        fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
            visit(&|key| self.load(key))
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.records
                .lock()
                .expect("lock")
                .insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.records.lock().expect("lock").remove(key);
            Ok(())
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut records = self.records.lock().expect("lock");
            if changes.iter().any(|c| {
                matches!(c.condition, StateCondition::Missing) && records.contains_key(&c.key)
            }) {
                return Err(Error::Conflict("exists".into()));
            }
            for change in changes {
                match &change.value {
                    Some(v) => {
                        records.insert(change.key.clone(), v.clone());
                    }
                    None => {
                        records.remove(&change.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn sync_security_state_updates_resiliently() -> Result<()> {
        let identity_state = Arc::new(ToggleState::default());
        let authz_state = Arc::new(ToggleState::default());
        let authz_res_state = Arc::new(ToggleState::default());
        let shield_state = Arc::new(ToggleState::default());
        let agent = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_state(
                StateServices::new()
                    .with_namespace("identity", identity_state.clone())
                    .with_namespace(contracts::state::AUTHZ_STATE_NS, authz_state.clone())
                    .with_namespace(contracts::state::AUTHZ_RESOURCE_STATE_NS, authz_res_state)
                    .with_namespace(SHIELD_STATE_NS, shield_state.clone()),
            ),
        )?;

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8081")?;
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.ports.authz_state = Some(Arc::new(
            pool.pooled_state(contracts::state::AUTHZ_STATE_NS)?,
        ));
        auth_cfg.ports.authz_resource_state = Some(Arc::new(
            pool.pooled_state(contracts::state::AUTHZ_RESOURCE_STATE_NS)?,
        ));
        let authority =
            auth::Authority::new(Arc::new(pool.pooled_state("identity")?), auth_cfg).await?;

        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 0);

        // 1. Publish both quarantine list and revocation epoch -> single sync updates both.
        let records = vec![QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "alice".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-dav-unit-1".into(),
            quarantined_at_ms: 10,
            quarantined_by: "controller".into(),
        }];
        shield_state.save(
            QUARANTINE_LIST_KEY,
            &serde_json::to_vec(&records).expect("serialize"),
        )?;
        identity_state.save(auth::AUTH_REVOCATION_EPOCH_KEY, &3u64.to_be_bytes())?;

        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || sync_auth.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join")?;
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 3);

        // 2. When quarantine sync fails transiently, last-known quarantine is preserved AND
        //    revocation epoch sync STILL runs instead of being short-circuited.
        shield_state.fail_loads.store(true, Ordering::Release);
        identity_state.save(auth::AUTH_REVOCATION_EPOCH_KEY, &5u64.to_be_bytes())?;

        let sync_pool2 = pool.clone();
        let sync_auth2 = Arc::clone(&authority);
        let err = tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool2,
                |records| sync_auth2.replace_quarantine_list(records),
                || sync_auth2.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join");
        assert!(err.is_err());
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 5);

        // 3. Periodic background task recovers once shield store is healthy again.
        shield_state.save(QUARANTINE_LIST_KEY, b"[]")?;
        shield_state.fail_loads.store(false, Ordering::Release);
        identity_state.save(auth::AUTH_REVOCATION_EPOCH_KEY, &7u64.to_be_bytes())?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let bg_pool = pool.clone();
        let bg_auth = Arc::clone(&authority);
        let task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            Duration::from_millis(20),
            stop_rx,
            move || {
                gateway_kit::security::sync_security_state(
                    &bg_pool,
                    |records| bg_auth.replace_quarantine_list(records),
                    || bg_auth.sync_revocation_epoch().map(|_| ()),
                    || Ok(()),
                )
            },
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && (authority.is_quarantined("alice") || authority.local_revocation_epoch() < 7)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 7);

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("periodic task stops promptly")
            .expect("join");

        authority.quiesce(Duration::from_secs(2)).await?;
        agent.shutdown()?;
        Ok(())
    }
}
