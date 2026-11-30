use super::super::{ServerState, block};
use super::tls::{SharedQuicEndpoint, SharedTlsAcceptor, accept_tls_connection};
use crate::rpc::{quic, tcp_mux};
use model::Result;
use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot};

pub(super) struct ServerLoopParams {
    pub(super) runtime: tokio::runtime::Runtime,
    pub(super) listener: TcpListener,
    pub(super) udp_socket: Option<UdpSocket>,
    pub(super) quic_tls: Option<Arc<rustls::ServerConfig>>,
    pub(super) shared_tls: Option<SharedTlsAcceptor>,
    pub(super) shared_quic: SharedQuicEndpoint,
    pub(super) state: Arc<ServerState>,
    pub(super) stopped: oneshot::Receiver<()>,
    pub(super) shutdown_timeout: Duration,
    pub(super) checkpoint_interval: Option<Duration>,
    pub(super) has_catalog: bool,
    pub(super) is_http_controller: bool,
    pub(super) allow_unauthenticated_client: bool,
}

pub(super) fn bind_tcp_and_optional_udp(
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

pub(super) fn spawn_server_thread(
    params: ServerLoopParams,
) -> Result<thread::JoinHandle<Result<()>>> {
    let ServerLoopParams {
        runtime,
        listener,
        udp_socket,
        quic_tls,
        shared_tls,
        shared_quic,
        state,
        mut stopped,
        shutdown_timeout,
        checkpoint_interval,
        has_catalog,
        is_http_controller,
        allow_unauthenticated_client,
    } = params;
    // Sync readiness handshake from the dedicated gamja-rpc-owner OS thread.
    #[allow(clippy::disallowed_methods)]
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
                        (stream, _) = streaming::net::accept_resilient(&listener) => {
                            while tasks.try_join_next().is_some() {}
                            let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                            let state = state.clone();
                            let acceptor = shared_tls.as_ref().and_then(|slot| {
                                slot.read().ok().map(|guard| guard.clone())
                            });
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Some(tls) = acceptor {
                                    accept_tls_connection(
                                        stream,
                                        tls,
                                        state,
                                        is_http_controller,
                                        allow_unauthenticated_client,
                                    )
                                    .await;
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
    Ok(thread)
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
