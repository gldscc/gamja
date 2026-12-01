//! Shared HTTP/1.1 buffered upstream client and blocking worker execution helpers.

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use model::{Error, MutexExt, Result};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_POOL_IDLE_PER_TARGET: usize = 8;
const MAX_POOL_TARGETS: usize = 64;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const POOL_READY_GRACE: Duration = Duration::from_millis(50);

struct PooledConn {
    sender: SendRequest<Full<Bytes>>,
    last_used: Instant,
}

static HTTP1_POOL: OnceLock<Mutex<HashMap<SocketAddr, VecDeque<PooledConn>>>> = OnceLock::new();

fn http1_pool() -> &'static Mutex<HashMap<SocketAddr, VecDeque<PooledConn>>> {
    HTTP1_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn clone_buffered_request(req: &Request<Full<Bytes>>) -> Request<Full<Bytes>> {
    let mut out = Request::new(req.body().clone());
    *out.method_mut() = req.method().clone();
    *out.uri_mut() = req.uri().clone();
    *out.version_mut() = req.version();
    *out.headers_mut() = req.headers().clone();
    out
}

fn response_requests_close<B>(resp: &Response<B>) -> bool {
    resp.version() == http::Version::HTTP_10
        || resp
            .headers()
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

fn checkout_pooled_conn(addrs: &[SocketAddr]) -> Option<(SendRequest<Full<Bytes>>, SocketAddr)> {
    let mut pool = http1_pool().lock_or_recover();
    let now = Instant::now();
    for &addr in addrs {
        let mut remove_entry = false;
        let found = if let Some(queue) = pool.get_mut(&addr) {
            let mut selected = None;
            while let Some(conn) = queue.pop_back() {
                if now.duration_since(conn.last_used) > POOL_IDLE_TTL || conn.sender.is_closed() {
                    continue;
                }
                if conn.sender.is_ready() {
                    selected = Some(conn.sender);
                    break;
                }
            }
            if queue.is_empty() {
                remove_entry = true;
            }
            selected
        } else {
            None
        };
        if remove_entry {
            pool.remove(&addr);
        }
        if let Some(sender) = found {
            return Some((sender, addr));
        }
    }
    None
}

fn checkin_pooled_conn(addr: SocketAddr, sender: SendRequest<Full<Bytes>>) {
    if sender.is_closed() || !sender.is_ready() {
        return;
    }
    let mut pool = http1_pool().lock_or_recover();
    let now = Instant::now();
    if !pool.contains_key(&addr) && pool.len() >= MAX_POOL_TARGETS {
        pool.retain(|_, q| {
            q.retain(|c| now.duration_since(c.last_used) <= POOL_IDLE_TTL && !c.sender.is_closed());
            !q.is_empty()
        });
        if pool.len() >= MAX_POOL_TARGETS
            && let Some(oldest_addr) = pool
                .iter()
                .filter_map(|(k, q)| q.back().map(|c| (*k, c.last_used)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k)
        {
            pool.remove(&oldest_addr);
        }
    }
    let queue = pool.entry(addr).or_default();
    queue.retain(|c| now.duration_since(c.last_used) <= POOL_IDLE_TTL && !c.sender.is_closed());
    while queue.len() >= MAX_POOL_IDLE_PER_TARGET {
        queue.pop_front();
    }
    queue.push_back(PooledConn {
        sender,
        last_used: now,
    });
}

async fn connect_buffered_tcp(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> std::result::Result<(SendRequest<Full<Bytes>>, SocketAddr), HttpProxyFailure> {
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addrs))
        .await
        .map_err(|_| HttpProxyFailure::Timeout)?
        .map_err(|_| HttpProxyFailure::Unavailable)?;
    let _ = transport::net::configure_low_latency_tcp(&stream);
    let peer_addr = stream.peer_addr().unwrap_or(addrs[0]);
    let (sender, conn) = tokio::time::timeout(
        connect_timeout,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| HttpProxyFailure::Timeout)?
    .map_err(|_| HttpProxyFailure::Unavailable)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, peer_addr))
}

/// Failure mode when forwarding a buffered HTTP/1.1 request to an upstream target.
#[derive(Debug)]
pub(crate) enum HttpProxyFailure {
    Unavailable,
    Timeout,
    BodyTooLarge,
}

/// Shared HTTP/1.1 proxy and blocking-pool transport helpers for `gamja-console`.
pub(crate) struct ProxyTransport;

impl ProxyTransport {
    pub(crate) async fn run_blocking<T, F>(label: &'static str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|_| Error::ResourceExhausted(label.into()))?
    }

    /// Send a buffered HTTP/1.1 request to a target host/address with bounded timeouts and body cap.
    pub(crate) async fn send_buffered_tcp<A>(
        target: A,
        connect_timeout: Option<Duration>,
        request_timeout: Duration,
        req: Request<Full<Bytes>>,
        max_reply_bytes: usize,
    ) -> std::result::Result<(StatusCode, HeaderValue, Bytes), HttpProxyFailure>
    where
        A: tokio::net::ToSocketAddrs,
    {
        let effective_connect_timeout = connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout(effective_connect_timeout, tokio::net::lookup_host(target))
                .await
                .map_err(|_| HttpProxyFailure::Timeout)?
                .map_err(|_| HttpProxyFailure::Unavailable)?
                .collect();
        if addrs.is_empty() {
            return Err(HttpProxyFailure::Unavailable);
        }

        let (mut sender, mut peer_addr, reused) = match checkout_pooled_conn(&addrs) {
            Some((s, addr)) => (s, addr, true),
            None => {
                let (s, addr) = connect_buffered_tcp(&addrs, effective_connect_timeout).await?;
                (s, addr, false)
            }
        };
        let retry_req = if reused {
            Some(clone_buffered_request(&req))
        } else {
            None
        };

        let resp = match tokio::time::timeout(request_timeout, sender.send_request(req)).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(_)) if reused => {
                drop(sender);
                let Some(retry) = retry_req else {
                    return Err(HttpProxyFailure::Unavailable);
                };
                let (mut fresh_sender, fresh_addr) =
                    connect_buffered_tcp(&addrs, effective_connect_timeout).await?;
                let resp = tokio::time::timeout(request_timeout, fresh_sender.send_request(retry))
                    .await
                    .map_err(|_| HttpProxyFailure::Timeout)?
                    .map_err(|_| HttpProxyFailure::Unavailable)?;
                sender = fresh_sender;
                peer_addr = fresh_addr;
                resp
            }
            Ok(Err(_)) => return Err(HttpProxyFailure::Unavailable),
            Err(_) => return Err(HttpProxyFailure::Timeout),
        };

        let status = resp.status();
        let close_requested = response_requests_close(&resp);
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
        let collected = tokio::time::timeout(
            request_timeout,
            streaming::http::collect_limited_body(resp.into_body(), max_reply_bytes),
        )
        .await
        .map_err(|_| HttpProxyFailure::Timeout)?
        .map_err(|_| HttpProxyFailure::BodyTooLarge)?;

        if !close_requested {
            if !sender.is_closed() && !sender.is_ready() {
                let _ = tokio::time::timeout(POOL_READY_GRACE, sender.ready()).await;
            }
            if !sender.is_closed() && sender.is_ready() {
                checkin_pooled_conn(peer_addr, sender);
            }
        }

        Ok((status, content_type, collected))
    }
}
