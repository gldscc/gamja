//! `:5432` PostgreSQL v3 `pgwire` TCP listener with optional TLS (`SSLRequest`) upgrade.

pub mod auth_flow;
pub mod codec;
pub mod extended;
pub mod session;
pub mod sql_util;
pub mod types;

use crate::auth::RdsIamVerifier;
use codec::{StartupPacket, read_startup_packet};
use contracts::rdb::RdbPort;
use model::Result;
use session::{PgConnContext, run_session};
use std::{
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;

/// Shared immutable state for the `:5432` PostgreSQL v3 listener.
pub struct PgWireServer {
    pub backend: Arc<dyn RdbPort>,
    pub iam_verifier: Arc<RdsIamVerifier>,
    pub cluster: String,
    pub tls_acceptor: Option<TlsAcceptor>,
    next_pid: AtomicI32,
}

impl PgWireServer {
    pub fn new(
        backend: Arc<dyn RdbPort>,
        iam_verifier: Arc<RdsIamVerifier>,
        cluster: impl Into<String>,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            iam_verifier,
            cluster: cluster.into(),
            tls_acceptor,
            next_pid: AtomicI32::new(1000),
        })
    }

    fn next_backend_key(&self) -> (i32, i32) {
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let mut raw = [0u8; 4];
        let _ = getrandom::fill(&mut raw);
        (pid, i32::from_be_bytes(raw))
    }
}

/// Serve PostgreSQL v3 TCP connections until `stopping` fires, bounding shutdown drain.
pub async fn serve_pgwire(
    listener: TcpListener,
    server: Arc<PgWireServer>,
    max_connections: usize,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let srv = Arc::clone(&server);
                let mut conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    tokio::select! {
                        _ = handle_connection(stream, srv) => {}
                        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {}
                    }
                });
            }
        }
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, server: Arc<PgWireServer>) {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let first = match read_startup_packet(&mut stream).await {
        Ok(p) => p,
        Err(_) => return,
    };

    match first {
        StartupPacket::CancelRequest { .. } => {}
        StartupPacket::SslRequest => {
            if let Some(ref acceptor) = server.tls_acceptor {
                if stream.write_all(b"S").await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(StartupPacket::Startup { params }) =
                    read_startup_packet(&mut tls_stream).await
                else {
                    return;
                };
                let (pid, secret) = server.next_backend_key();
                let ctx = PgConnContext {
                    backend: Arc::clone(&server.backend),
                    iam_verifier: Arc::clone(&server.iam_verifier),
                    cluster: server.cluster.clone(),
                    peer_ip,
                    is_tls: true,
                    pid,
                    secret,
                };
                run_session(tls_stream, ctx, params).await;
            } else {
                if stream.write_all(b"N").await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                let Ok(StartupPacket::Startup { params }) = read_startup_packet(&mut stream).await
                else {
                    return;
                };
                let (pid, secret) = server.next_backend_key();
                let ctx = PgConnContext {
                    backend: Arc::clone(&server.backend),
                    iam_verifier: Arc::clone(&server.iam_verifier),
                    cluster: server.cluster.clone(),
                    peer_ip,
                    is_tls: false,
                    pid,
                    secret,
                };
                run_session(stream, ctx, params).await;
            }
        }
        StartupPacket::Startup { params } => {
            let (pid, secret) = server.next_backend_key();
            let ctx = PgConnContext {
                backend: Arc::clone(&server.backend),
                iam_verifier: Arc::clone(&server.iam_verifier),
                cluster: server.cluster.clone(),
                peer_ip,
                is_tls: false,
                pid,
                secret,
            };
            run_session(stream, ctx, params).await;
        }
    }
}
