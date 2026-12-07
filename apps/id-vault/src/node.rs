//! `gamja-id` live daemon: HTTP `:8084` listener, `:9090` probes, and
//! arbitrary-order `Bootstrapping -> Sealed -> Ready` cold-boot reconciler.

use crate::config::IdVaultAppConfig;
use bytes::Bytes;
use contracts::{agent::NodeState, table::TablePort};
use gateway_kit::{
    DEFAULT_SECURITY_SYNC_INTERVAL, GatewayDrainSpec, drain_async_gateway, listener_exit_future,
    security::{open_gateway_authority, sync_security_state_tracked},
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::{ShamirUnsealProvider, StaticAutoUnseal, UnsealProvider},
    http::handle_hyper_request,
    tables::{VaultStore, ensure_vault_tables},
};
use model::Result;
use parking_lot::{Mutex, RwLock};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot, watch},
    task::JoinHandle,
};
use transport::{
    BootstrapConfig, BootstrapHandle, MetricsServerHandle, MetricsSnapshot, PooledTableClient,
    start_metrics_server,
};
use zeroize::Zeroizing;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodePhase {
    Bootstrapping = 0,
    Sealed = 1,
    Ready = 2,
}

impl NodePhase {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Sealed,
            2 => Self::Ready,
            _ => Self::Bootstrapping,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrapping => "Bootstrapping",
            Self::Sealed => "Sealed",
            Self::Ready => "Ready",
        }
    }
}

struct RuntimeSlot {
    phase: AtomicU8,
    service: RwLock<Option<Arc<IdVaultService>>>,
    bootstrap: Mutex<Option<BootstrapHandle>>,
}

impl RuntimeSlot {
    fn new() -> Self {
        Self {
            phase: AtomicU8::new(NodePhase::Bootstrapping as u8),
            service: RwLock::new(None),
            bootstrap: Mutex::new(None),
        }
    }

    fn current_phase(&self) -> NodePhase {
        let p = NodePhase::from_u8(self.phase.load(Ordering::Acquire));
        if p != NodePhase::Bootstrapping
            && let Some(svc) = self.service.read().as_ref()
        {
            return if svc.keys.is_sealed() {
                NodePhase::Sealed
            } else {
                NodePhase::Ready
            };
        }
        p
    }
}

pub struct IdVaultNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    slot: Arc<RuntimeSlot>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    listener_task: Option<JoinHandle<Result<()>>>,
    converge_task: Option<JoinHandle<()>>,
    metrics: Option<MetricsServerHandle>,
}

impl IdVaultNode {
    pub async fn start(config: IdVaultAppConfig) -> Result<Self> {
        config.validate()?;
        let unseal = build_unseal_provider(&config)?;
        let svc_cfg = IdVaultConfig {
            issuer: config.issuer.clone(),
            region: config.region.clone(),
            admin_token: config.admin_token.clone().map(Zeroizing::new),
            allow_loopback_webhooks: config.allow_loopback_webhooks,
        };

        let ready = Arc::new(AtomicBool::new(true));
        let slot = Arc::new(RuntimeSlot::new());
        let (stop, stop_rx) = watch::channel(false);

        let metrics = if let Some(mbind) = config.metrics_bind {
            let r_gate = Arc::clone(&ready);
            let m_slot = Arc::clone(&slot);
            Some(start_metrics_server(
                mbind,
                Arc::new(move || {
                    let phase = m_slot.current_phase();
                    let is_ready = r_gate.load(Ordering::Acquire) && phase == NodePhase::Ready;
                    MetricsSnapshot {
                        ready: is_ready,
                        fenced: false,
                        node_state: if is_ready {
                            NodeState::Active
                        } else {
                            NodeState::Draining
                        },
                        telemetry: None,
                        rpc: None,
                        table: None,
                    }
                }),
            )?)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        let listener = TcpListener::bind(config.bind).await?;
        let http_addr = listener.local_addr()?;

        let (exited_tx, exited_rx) = oneshot::channel();
        let l_slot = Arc::clone(&slot);
        let l_ready = Arc::clone(&ready);
        let mut l_stop = stop_rx.clone();
        let max_conns = config.max_connections.max(1);
        let listener_task = tokio::spawn(async move {
            let res = serve_http(listener, l_slot, l_ready, max_conns, &mut l_stop).await;
            let _ = exited_tx.send(());
            res
        });

        let boot_cfg = config.build_bootstrap_config()?;
        let c_slot = Arc::clone(&slot);
        let mut c_stop = stop_rx;
        let converge_task = Some(tokio::spawn(async move {
            converge_cluster_loop(c_slot, boot_cfg, unseal, svc_cfg, &mut c_stop).await;
        }));

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            slot,
            stop,
            exited: Some(exited_rx),
            listener_task: Some(listener_task),
            converge_task,
            metrics,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn phase(&self) -> NodePhase {
        self.slot.current_phase()
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        listener_exit_future(
            self.exited.take(),
            "gamja-id HTTP listener stopped unexpectedly",
        )
    }

    pub async fn shutdown(mut self) -> Result<()> {
        let boot = self.slot.bootstrap.lock().take();
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.converge_task.take(),
                listener_task: self.listener_task.take(),
                listener_label: "gamja-id HTTP listener",
                bootstrap: boot,
            },
            |_deadline| async move { Ok(()) },
        )
        .await
    }
}

fn build_unseal_provider(cfg: &IdVaultAppConfig) -> Result<Arc<dyn UnsealProvider>> {
    if let Some(raw) = cfg.load_auto_unseal_key()? {
        return Ok(Arc::new(StaticAutoUnseal::parse(&raw)?));
    }
    Ok(Arc::new(ShamirUnsealProvider::new(
        cfg.shamir_threshold,
        cfg.shamir_shares,
    )?))
}

async fn activate_cluster_vault(
    slot: &RuntimeSlot,
    pool: &transport::AgentPool,
    controller: Option<transport::ControllerClient>,
    unseal: Arc<dyn UnsealProvider>,
    svc_cfg: IdVaultConfig,
) -> Result<(
    Arc<auth::Authority>,
    Arc<gateway_kit::security::SecuritySyncTracker>,
)> {
    let client = Arc::new(PooledTableClient::for_platform(pool.clone(), controller));
    let ensure_client = Arc::clone(&client);
    let ids = tokio::task::spawn_blocking(move || {
        ensure_vault_tables(ensure_client.as_ref(), ensure_client.as_ref())
    })
    .await
    .map_err(|_| model::Error::ResourceExhausted("id-vault table ensure task failed".into()))??;

    let origin = if svc_cfg.issuer.starts_with("https://") {
        svc_cfg.issuer.as_str()
    } else {
        "https://gamja-id.internal"
    };
    let mut auth_cfg = auth::Config::new(origin)?;
    auth_cfg.network.allow_insecure_loopback = svc_cfg.allow_loopback_webhooks;
    let max_staleness = auth_cfg.authz.security_max_staleness_secs;
    let (authority, tracker) = open_gateway_authority(pool, max_staleness, |tables| async move {
        auth::Authority::new(tables, auth_cfg).await
    })
    .await?;

    let tp: Arc<dyn TablePort> = client;
    let vstore = VaultStore::new(tp, ids);
    let svc = IdVaultService::new(vstore, Arc::clone(&authority), unseal, svc_cfg, None);
    let svc_boot = Arc::clone(&svc);
    let st = tokio::task::spawn_blocking(move || svc_boot.bootstrap_auto_unseal())
        .await
        .map_err(|_| model::Error::ResourceExhausted("id-vault unseal task failed".into()))??;
    let next_phase = if st.sealed {
        NodePhase::Sealed
    } else {
        NodePhase::Ready
    };
    *slot.service.write() = Some(svc);
    slot.phase.store(next_phase as u8, Ordering::Release);
    Ok((authority, tracker))
}

async fn converge_cluster_loop(
    slot: Arc<RuntimeSlot>,
    boot_cfg: BootstrapConfig,
    unseal: Arc<dyn UnsealProvider>,
    svc_cfg: IdVaultConfig,
    stop: &mut watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_millis(50);
    let max_backoff = Duration::from_secs(2);

    // Phase 1: Converge bootstrap (Controller + AgentPool)
    let handle = loop {
        if *stop.borrow() {
            return;
        }
        let cfg_clone = boot_cfg.clone();
        let attempt =
            tokio::task::spawn_blocking(move || transport::bootstrap(cfg_clone, None)).await;
        if let Ok(Ok(h)) = attempt {
            break h;
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(max_backoff);
    };

    let pool = handle.agent_pool().clone();
    let controller = handle.controller().cloned();
    *slot.bootstrap.lock() = Some(handle);

    // Phase 2: Wait for AgentPool + EnsurePlatformTables (`_gamja.{idp,vault,auth}.*`) with backoff
    backoff = Duration::from_millis(50);
    let (authority, tracker) = loop {
        if *stop.borrow() {
            return;
        }
        let p_clone = pool.clone();
        let wait_ok =
            tokio::task::spawn_blocking(move || p_clone.wait_ready(Duration::from_millis(250)))
                .await
                .is_ok_and(|r| r.is_ok());

        if wait_ok
            && let Ok((auth, trk)) = activate_cluster_vault(
                &slot,
                &pool,
                controller.clone(),
                Arc::clone(&unseal),
                svc_cfg.clone(),
            )
            .await
        {
            break (auth, trk);
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(max_backoff);
    };

    // Phase 3: Periodic unified quarantine + revocation-epoch + authz-epoch sync
    let mut ticker = tokio::time::interval(DEFAULT_SECURITY_SYNC_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    return;
                }
            }
            _ = ticker.tick() => {
                let p = pool.clone();
                let a = Arc::clone(&authority);
                let t = Arc::clone(&tracker);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = sync_security_state_tracked(
                        &t,
                        &p,
                        |records| a.replace_quarantine_list(records),
                        || a.sync_revocation_epoch().map(|_| ()),
                        || {
                            let _ = a.sync_authz_epoch()?;
                            a.authorizer().record_security_sync();
                            Ok(())
                        },
                    );
                })
                .await;
            }
        }
    }
}

async fn serve_http(
    listener: TcpListener,
    slot: Arc<RuntimeSlot>,
    ready_gate: Arc<AtomicBool>,
    max_conns: usize,
    stop: &mut watch::Receiver<bool>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(max_conns));
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            (stream, peer) = streaming::net::accept_resilient(&listener) => {
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let slot = Arc::clone(&slot);
                let gate = Arc::clone(&ready_gate);
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let slot = Arc::clone(&slot);
                        let gate = Arc::clone(&gate);
                        async move {
                            let resp = route_node_request(slot, gate, req, peer.ip()).await;
                            Ok::<_, hyper::Error>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        }
    }
    Ok(())
}

async fn route_node_request(
    slot: Arc<RuntimeSlot>,
    ready_gate: Arc<AtomicBool>,
    req: Request<Incoming>,
    remote_ip: std::net::IpAddr,
) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    let phase = slot.current_phase();
    if req.method() == http::Method::GET && path == "/livez" {
        return json_status(
            StatusCode::OK,
            serde_json::json!({ "status": "live", "phase": phase.as_str() }),
        );
    }
    if req.method() == http::Method::GET && path == "/readyz" {
        let is_ready = ready_gate.load(Ordering::Acquire) && phase == NodePhase::Ready;
        let code = if is_ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return json_status(
            code,
            serde_json::json!({ "ready": is_ready, "phase": phase.as_str() }),
        );
    }
    let svc = slot.service.read().clone();
    match svc {
        Some(s) => handle_hyper_request(s, req, Some(remote_ip)).await,
        None => json_status(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "error": "id-vault is bootstrapping", "phase": phase.as_str() }),
        ),
    }
}

fn json_status(code: StatusCode, payload: serde_json::Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
