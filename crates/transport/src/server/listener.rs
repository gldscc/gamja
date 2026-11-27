use super::{
    BlockServices, MultiplexServices, ObjectServices, PeerConnection, ServerConfig, ServerState,
    auth, block, dispatch::serve_http_connection,
};
use crate::{
    metrics::RpcMetrics,
    pki::extract_peer_principal,
    rpc::{quic, tcp_mux},
    wire,
};
use contracts::{
    BlobPort, NamespacePort, ObjectService,
    block::{BlockOwner, ReadySectorPairing},
    replication::{QuorumReplica, ShardStore},
};
use model::{Error, Result};
use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};
use tokio::sync::{Notify, Semaphore, oneshot};

type SharedTlsAcceptor = Arc<RwLock<tokio_rustls::TlsAcceptor>>;
type SharedQuicEndpoint = Arc<RwLock<Option<quinn::Endpoint>>>;

pub struct ServerHandle {
    address: SocketAddr,
    tls: Option<SharedTlsAcceptor>,
    quic: SharedQuicEndpoint,
    request_timeout: Duration,
    allow_unauthenticated_client: bool,
    rpc_metrics: Arc<RpcMetrics>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl ServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn rpc_metrics(&self) -> Arc<RpcMetrics> {
        self.rpc_metrics.clone()
    }

    /// Atomically replace the live server TLS certificate, private key, and client CA bundle
    /// without restarting the listener or interrupting in-flight streams.
    pub fn reload_tls(
        &self,
        certificate_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: &[u8],
    ) -> Result<()> {
        let Some(slot) = &self.tls else {
            return Err(Error::InvalidArgument(
                "cannot reload TLS on a plaintext listener",
            ));
        };
        let next = crate::tls::server_with_client_auth(
            certificate_pem,
            key_pem,
            client_ca_pem,
            self.allow_unauthenticated_client,
        )?;
        if let Some(ep) = self
            .quic
            .read()
            .map_err(|_| Error::ResourceExhausted("QUIC endpoint lock is poisoned".into()))?
            .as_ref()
        {
            let rpc_cfg = crate::tls::server_rpc_config(
                certificate_pem,
                key_pem,
                client_ca_pem,
                self.allow_unauthenticated_client,
            )?;
            let quinn_cfg = quic::build_server_config(rpc_cfg, self.request_timeout)?;
            ep.set_server_config(Some(quinn_cfg));
        }
        let mut guard = slot
            .write()
            .map_err(|_| Error::ResourceExhausted("TLS acceptor lock is poisoned".into()))?;
        *guard = next;
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }

    pub fn shutdown(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| {
                Error::Backend(Box::new(io::Error::other("RPC server thread failed")))
            })??;
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start a loopback-only plaintext multiplexed RPC server (for local dev / `GAMJA_AGENT` loopback).
pub fn start_multiplex(config: ServerConfig, services: MultiplexServices) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback multiplexed RPC requires TLS",
        ));
    }
    start_multiplex_internal(config, services, None)
}

/// Start a single-port `:7000` mTLS multiplexed RPC server with live TLS reload support.
pub fn start_multiplex_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    let quic_tls = crate::tls::server_rpc_config(certificate_pem, key_pem, client_ca_pem, false)?;
    start_multiplex_internal_opts(config, services, Some(tls), Some(quic_tls), false)
}

/// Start a `:7443` `gamja-controller` mTLS listener supporting optional client certs strictly for
/// `POST /v1/ctrl/enroll` while enforcing verified SPIFFE mTLS on every other route.
pub fn start_controller_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server_with_client_auth(certificate_pem, key_pem, client_ca_pem, true)?;
    start_multiplex_internal_opts(config, services, Some(tls), None, true)
}

pub(crate) fn start_control(
    config: ServerConfig,
    tls: Option<tokio_rustls::TlsAcceptor>,
    handler: Arc<crate::control::Handler>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_control(handler),
        tls,
    )
}

pub fn start_metadata(
    config: ServerConfig,
    service: Arc<dyn NamespacePort + Send + Sync>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_metadata(service),
        None,
    )
}

pub fn start_blob(
    config: ServerConfig,
    service: Arc<dyn BlobPort + Send + Sync>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_blob(service),
        None,
    )
}

pub fn start_objects(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback owner RPC requires TLS",
        ));
    }
    let epoch = wire::object_owner_epoch(epoch)?;
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
        None,
    )
}

pub fn start_objects_tls(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let epoch = wire::object_owner_epoch(epoch)?;
    start_multiplex_tls(
        config,
        MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
        certificate_pem,
        key_pem,
        client_ca_pem,
    )
}

pub fn start_block(
    config: ServerConfig,
    service: Arc<dyn BlockOwner>,
    writer: [u8; 16],
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() || writer == [0; 16] {
        return Err(Error::InvalidArgument(
            "plain block RPC needs a loopback and a configured writer",
        ));
    }
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_block(BlockServices {
            owner: service,
            local_writer: Some(writer),
        }),
        None,
    )
}

pub fn start_block_tls(
    config: ServerConfig,
    service: Arc<dyn BlockOwner>,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    start_multiplex_tls(
        config,
        MultiplexServices::default().with_block(BlockServices {
            owner: service,
            local_writer: None,
        }),
        certificate_pem,
        key_pem,
        client_ca_pem,
    )
}

pub(crate) fn start_replication_server(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    shards: Option<Arc<dyn ShardStore>>,
    tls: Option<(tokio_rustls::TlsAcceptor, Arc<rustls::ServerConfig>)>,
) -> Result<ServerHandle> {
    if quorum.is_none() && shards.is_none() {
        return Err(Error::InvalidArgument(
            "replication server requires at least a quorum or shard service",
        ));
    }
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback replication RPC requires TLS",
        ));
    }
    let mut services = MultiplexServices::default();
    if let Some(quorum) = quorum {
        services = services.with_quorum(quorum);
    }
    if let Some(shards) = shards {
        services = services.with_shards(shards);
    }
    let (acceptor, quic_cfg) = match tls {
        Some((a, q)) => (Some(a), Some(q)),
        None => (None, None),
    };
    start_multiplex_internal_opts(config, services, acceptor, quic_cfg, false)
}

fn start_multiplex_internal(
    config: ServerConfig,
    services: MultiplexServices,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    start_multiplex_internal_opts(config, services, tls, None, false)
}

fn bind_tcp_and_optional_udp(
    bind: SocketAddr,
    bind_udp: bool,
) -> Result<(TcpListener, SocketAddr, Option<UdpSocket>)> {
    if !bind_udp {
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let addr = tcp.local_addr()?;
        return Ok((tcp, addr, None));
    }
    let attempts = if bind.port() == 0 { 4 } else { 1 };
    for idx in 0..attempts {
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let addr = tcp.local_addr()?;
        match UdpSocket::bind(addr) {
            Ok(udp) => return Ok((tcp, addr, Some(udp))),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse && idx + 1 < attempts => {
                drop(tcp);
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
    unreachable!()
}

fn start_multiplex_internal_opts(
    config: ServerConfig,
    services: MultiplexServices,
    tls: Option<tokio_rustls::TlsAcceptor>,
    quic_tls: Option<Arc<rustls::ServerConfig>>,
    allow_unauthenticated_client: bool,
) -> Result<ServerHandle> {
    if services.is_empty() {
        return Err(Error::InvalidArgument(
            "RPC server requires at least one registered service",
        ));
    }
    config.validate(&services, tls.is_some())?;
    let is_http_controller = services.controller_api.is_some();
    let pairing = services
        .block
        .as_ref()
        .map_or(ReadySectorPairing::Disabled, |b| {
            b.owner.ready_sector_pairing()
        });
    let authorization = if config.requires_bearer() {
        Some(auth::Authorization::new(&config.token)?)
    } else {
        None
    };
    let (listener, address, udp_socket) =
        bind_tcp_and_optional_udp(config.bind, quic_tls.is_some() && !is_http_controller)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(config.max_workers)
        .thread_keep_alive(Duration::from_secs(5))
        .thread_name("gamja-rpc")
        .enable_all()
        .build()?;
    let shutdown_timeout = config.request_timeout;
    let checkpoint_interval = services
        .block
        .as_ref()
        .and_then(|b| b.owner.background_checkpoint_interval());
    let block_checkpoint = services
        .block
        .as_ref()
        .is_some_and(|b| b.owner.has_background_checkpoint())
        .then(|| Arc::new(Notify::new()));
    let attachment_recovery = services
        .block_admin
        .as_ref()
        .or(config.block_admin.as_ref())
        .is_some_and(|admin| admin.owner.supports_attachment_capacity_recovery())
        .then(|| Arc::new(Notify::new()));
    let block_ready =
        (pairing != ReadySectorPairing::Disabled).then(|| Arc::new(block::ReadyLane::default()));
    let has_catalog = services.catalog.is_some();
    let keep_alive = services.wants_keep_alive();
    let rpc_metrics = RpcMetrics::new();
    let shared_tls: Option<SharedTlsAcceptor> = tls.map(|t| Arc::new(RwLock::new(t)));
    let handle_tls = shared_tls.clone();
    let shared_quic: SharedQuicEndpoint = Arc::new(RwLock::new(None));
    let handle_quic = shared_quic.clone();
    let handle_metrics = rpc_metrics.clone();
    let workers = Arc::new(Semaphore::new(config.max_workers));
    let state = Arc::new(ServerState {
        config,
        authorization,
        workers,
        services,
        catalog_leases: Arc::new(super::catalog::LeaseTable::default()),
        rpc_metrics,
        keep_alive,
        block_checkpoint,
        attachment_recovery,
        block_ready,
    });
    let (stop, mut stopped) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    let thread = thread::Builder::new()
        .name("gamja-rpc-owner".into())
        .spawn(move || {
            let result = runtime.block_on(async move {
                let quic_endpoint = match (udp_socket, quic_tls) {
                    (Some(udp), Some(q_tls)) => {
                        match quic::bind_server_endpoint(udp, q_tls, state.config.request_timeout) {
                            Ok(ep) => {
                                if let Ok(mut slot) = shared_quic.write() {
                                    *slot = Some(ep.clone());
                                }
                                Some(ep)
                            }
                            Err(err) => {
                                let _ = ready_tx.send(Err(err));
                                return Ok(());
                            }
                        }
                    }
                    _ => None,
                };
                let _ = ready_tx.send(Ok(()));

                let listener = tokio::net::TcpListener::from_std(listener)?;
                let connections = Arc::new(Semaphore::new(state.config.max_connections));
                let mut tasks = tokio::task::JoinSet::new();
                let mut background = None;
                let mut checkpoint_timer = checkpoint_interval.map(|period| {
                    let mut timer = tokio::time::interval_at(
                        tokio::time::Instant::now() + period,
                        period,
                    );
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    timer
                });
                let mut lease_prune_timer = has_catalog.then(|| {
                    let period = Duration::from_secs(5);
                    let mut timer = tokio::time::interval_at(
                        tokio::time::Instant::now() + period,
                        period,
                    );
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    timer
                });
                let result = loop {
                    tokio::select! {
                        _ = &mut stopped => break Ok(()),
                        _ = opt_notified(state.block_checkpoint.as_deref()),
                            if state.block_checkpoint.is_some() && background.is_none() => {
                                background = block::start_checkpoint(&state);
                            }
                        _ = opt_tick(checkpoint_timer.as_mut()),
                            if checkpoint_timer.is_some() && background.is_none() => {
                                background = block::start_checkpoint(&state);
                            }
                        _ = opt_notified(state.attachment_recovery.as_deref()),
                            if state.attachment_recovery.is_some() && background.is_none() => {
                                background = block::start_attachment_recovery(&state);
                            }
                        _ = opt_tick(lease_prune_timer.as_mut()),
                            if lease_prune_timer.is_some() => {
                                state.catalog_leases.prune_expired();
                            }
                        Some(done) = opt_join(background.as_mut()), if background.is_some() => {
                            background = None;
                            if let Err(error) = block::background_result(done) {
                                break Err(error);
                            }
                        }
                        incoming_quic = opt_accept_quic(quic_endpoint.as_ref()),
                            if quic_endpoint.is_some() => {
                                while tasks.try_join_next().is_some() {}
                                let Some(incoming) = incoming_quic else { continue; };
                                let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                                let state = state.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    quic::accept_connection(
                                        incoming,
                                        state,
                                        allow_unauthenticated_client,
                                    ).await;
                                });
                            }
                        accepted = listener.accept() => {
                            while tasks.try_join_next().is_some() {}
                            let (stream, _) = match accepted {
                                Ok(stream) => stream,
                                Err(error) => break Err(error.into()),
                            };
                            let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                            if stream.set_nodelay(true).is_err() { continue; }
                            let state = state.clone();
                            let acceptor = shared_tls.as_ref().and_then(|slot| {
                                slot.read().ok().map(|guard| guard.clone())
                            });
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Some(tls) = acceptor {
                                    let timeout = state.config.request_timeout;
                                    let Ok(Ok(stream)) = tokio::time::timeout(timeout, tls.accept(stream)).await else {
                                        return;
                                    };
                                    let peer = match stream
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|chain| chain.first())
                                    {
                                        Some(cert) => match extract_peer_principal(cert.as_ref()) {
                                            Ok(principal) => Some(PeerConnection {
                                                fingerprint: principal.fingerprint,
                                                principal,
                                            }),
                                            Err(_) if !allow_unauthenticated_client => None,
                                            Err(_) => {
                                                // Missing, malformed, or ambiguous SPIFFE SAN -> drop fail closed.
                                                return;
                                            }
                                        },
                                        None => None,
                                    };
                                    if is_http_controller {
                                        serve_http_connection(stream, state, peer).await;
                                    } else {
                                        tcp_mux::serve_connection(stream, state, peer).await;
                                    }
                                } else {
                                    tcp_mux::serve_connection(stream, state, None).await;
                                }
                            });
                        },
                        Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    }
                };
                if let Some(ep) = quic_endpoint {
                    ep.close(0u32.into(), b"shutdown");
                }
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                if let Some(job) = background {
                    let completed = block::background_result(job.await);
                    result.and(completed)
                } else {
                    result
                }
            });
            runtime.shutdown_timeout(shutdown_timeout);
            result
        })?;
    if let Ok(Err(err)) = ready_rx.recv() {
        let _ = thread.join();
        return Err(err);
    }
    Ok(ServerHandle {
        address,
        tls: handle_tls,
        quic: handle_quic,
        request_timeout: shutdown_timeout,
        allow_unauthenticated_client,
        rpc_metrics: handle_metrics,
        stop: Some(stop),
        thread: Some(thread),
    })
}

async fn opt_notified(notify: Option<&tokio::sync::Notify>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

async fn opt_tick(interval: Option<&mut tokio::time::Interval>) {
    match interval {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending().await,
    }
}

async fn opt_join<T>(
    handle: Option<&mut tokio::task::JoinHandle<T>>,
) -> Option<std::result::Result<T, tokio::task::JoinError>> {
    match handle {
        Some(h) => Some(h.await),
        None => std::future::pending().await,
    }
}

async fn opt_accept_quic(endpoint: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match endpoint {
        Some(ep) => ep.accept().await,
        None => std::future::pending().await,
    }
}
