//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.

use crate::{config::WebdavGatewayConfig, storage::RemoteFilesStorage};
use contracts::files::FilesPort;
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
use model::{DatasetId, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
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
    server: Option<auth::http::RunningServer>,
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
        let identity_state = Arc::new(pool.pooled_state("identity")?);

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
        auth_cfg.ports.webdav = Some(dav_gateway);

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let server = authority
            .clone()
            .serve_with_shutdown_timeout(config.bind, drain_timeout)
            .await?;
        let webdav_addr = server.local_addr();

        let (stop, stopping) = watch::channel(false);
        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            SECURITY_SYNC_INTERVAL,
            stopping,
            move || {
                gateway_kit::security::sync_quarantine_and_revocation(
                    &sync_pool,
                    |records| sync_auth.replace_quarantine_list(records),
                    || sync_auth.sync_revocation_epoch().map(|_| ()),
                )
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
            server: Some(server),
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
        gateway_kit::security::sync_quarantine_with(boot.agent_pool(), |records| {
            auth.replace_quarantine_list(records)
        })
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
        if let Some(server) = self.server.take() {
            capture_error(&mut failure, server.shutdown().await);
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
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
    async fn sync_quarantine_and_revocation_updates_resiliently() -> Result<()> {
        let identity_state = Arc::new(ToggleState::default());
        let shield_state = Arc::new(ToggleState::default());
        let agent = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default().with_state(
                StateServices::new()
                    .with_namespace("identity", identity_state.clone())
                    .with_namespace(SHIELD_STATE_NS, shield_state.clone()),
            ),
        )?;

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8081")?;
        auth_cfg.network.allow_insecure_loopback = true;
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
            gateway_kit::security::sync_quarantine_and_revocation(
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || sync_auth.sync_revocation_epoch().map(|_| ()),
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
            gateway_kit::security::sync_quarantine_and_revocation(
                &sync_pool2,
                |records| sync_auth2.replace_quarantine_list(records),
                || sync_auth2.sync_revocation_epoch().map(|_| ()),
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
                gateway_kit::security::sync_quarantine_and_revocation(
                    &bg_pool,
                    |records| bg_auth.replace_quarantine_list(records),
                    || bg_auth.sync_revocation_epoch().map(|_| ()),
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
