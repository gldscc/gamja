//! Shared bounded-body HTTP/1.1 request reader and graceful-drain Hyper listener loop
//! for stateless MSA gateways (`gw-table`, `gw-sqs`, `gw-rdb` `:8086`, `id-vault`, `autopilot`).

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Response, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use model::Result;
use std::{
    future::Future,
    net::SocketAddr,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use streaming::http::BodyReadError;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Tuning parameters for [`serve_http1`] and [`serve_http1_mtls`].
#[derive(Clone, Copy, Debug)]
pub struct Http1ServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
}

/// Process-wide aggregate buffered-body byte budget shared across concurrent HTTP requests.
///
/// Uses lock-free atomic CAS accounting paired with RAII [`BodyBudgetGuard`] leases so
/// panics, timeouts, stream failures, and future cancellations never leak reserved bytes.
#[derive(Debug)]
pub struct BodyByteBudget {
    limit: usize,
    in_use: AtomicUsize,
}

impl BodyByteBudget {
    /// Construct a new aggregate byte budget capped at `limit` bytes.
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            in_use: AtomicUsize::new(0),
        }
    }

    /// Configured maximum aggregate bytes allowed in flight.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Current aggregate bytes reserved across active requests.
    pub fn in_use(&self) -> usize {
        self.in_use.load(Ordering::Acquire)
    }

    /// Remaining unreserved bytes currently available.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.in_use())
    }

    /// Construct a zero-byte RAII lease bound to this budget that can grow via [`BodyBudgetGuard::try_grow`].
    pub fn empty_guard(self: &Arc<Self>) -> BodyBudgetGuard {
        BodyBudgetGuard {
            budget: Arc::clone(self),
            reserved: 0,
        }
    }

    /// Atomically reserve `bytes` from the aggregate budget, returning an RAII lease.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<BodyBudgetGuard> {
        if !self.try_add(bytes) {
            return None;
        }
        Some(BodyBudgetGuard {
            budget: Arc::clone(self),
            reserved: bytes,
        })
    }

    fn try_add(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut current = self.in_use.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.in_use.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            let prev = self.in_use.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev >= bytes, "body byte budget underflow");
        }
    }
}

/// RAII lease holding `reserved` bytes against a [`BodyByteBudget`].
#[derive(Debug)]
pub struct BodyBudgetGuard {
    budget: Arc<BodyByteBudget>,
    reserved: usize,
}

impl BodyBudgetGuard {
    /// Number of bytes currently reserved by this lease.
    pub const fn reserved(&self) -> usize {
        self.reserved
    }

    /// Atomically extend this lease by `additional` bytes.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        if !self.budget.try_add(additional) {
            return false;
        }
        self.reserved += additional;
        true
    }

    /// Immediately release any excess reservation above `target` bytes.
    pub fn shrink_to(&mut self, target: usize) {
        if target < self.reserved {
            let excess = self.reserved - target;
            self.budget.release(excess);
            self.reserved = target;
        }
    }
}

impl Drop for BodyBudgetGuard {
    fn drop(&mut self) {
        self.budget.release(self.reserved);
    }
}

/// Collected HTTP request body paired with its RAII [`BodyBudgetGuard`].
///
/// Dropping this value frees both the buffered [`Bytes`] and its aggregate budget reservation.
#[derive(Debug)]
pub struct BudgetedBody {
    bytes: Bytes,
    _guard: BodyBudgetGuard,
}

impl BudgetedBody {
    /// Borrow the collected body bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Length of the collected body in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the collected body is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Number of bytes currently charged against the aggregate [`BodyByteBudget`].
    pub const fn reserved_bytes(&self) -> usize {
        self._guard.reserved()
    }
}

impl Deref for BudgetedBody {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

/// Error returned when collecting a request body under a per-request limit,
/// process-wide aggregate byte budget, and read deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCollectError {
    /// Body read failed due to per-request size limit, broken stream, or deadline timeout.
    Read(BodyReadError),
    /// Process-wide aggregate buffered-body byte budget is exhausted.
    BudgetExhausted,
}

impl BodyCollectError {
    /// Canonical HTTP status code for this body collection failure.
    pub const fn request_status(self) -> u16 {
        match self {
            Self::Read(err) => err.request_status(),
            Self::BudgetExhausted => 429,
        }
    }
}

/// Parse an HTTP `Content-Length` header value when present and valid.
pub fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Collect an HTTP request body bounded by `max_bytes`, an aggregate `budget`, and `timeout`.
///
/// Enforces:
/// 1. Pre-read rejection of oversized `Content-Length` / `size_hint()` without reserving budget.
/// 2. Upfront reservation when exact length is known (`size_hint().exact()` or `Content-Length`),
///    plus capacity-accurate reservation before accumulator growth so retained backing allocations
///    never exceed `budget` and stay charged until [`BudgetedBody`] is dropped.
/// 3. Absolute read deadline via `tokio::time::timeout_at` plus explicit deadline checks at each
///    frame boundary and at stream completion; on timeout, stream error, oversize, or future
///    cancellation, the RAII [`BodyBudgetGuard`] immediately releases all reserved bytes.
pub async fn collect_budgeted_body<B>(
    mut body: B,
    declared_content_length: Option<u64>,
    max_bytes: usize,
    budget: &Arc<BodyByteBudget>,
    timeout: Duration,
) -> std::result::Result<BudgetedBody, BodyCollectError>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let hint = body.size_hint();
    if [declared_content_length, hint.upper(), hint.exact()]
        .into_iter()
        .flatten()
        .any(|len| len > max_bytes as u64)
    {
        return Err(BodyCollectError::Read(BodyReadError::TooLarge));
    }

    let exact_len = hint
        .exact()
        .or(declared_content_length)
        .and_then(|n| usize::try_from(n).ok());

    let mut guard = match exact_len {
        Some(len) => budget
            .try_reserve(len)
            .ok_or(BodyCollectError::BudgetExhausted)?,
        None => budget
            .try_reserve(0)
            .ok_or(BodyCollectError::BudgetExhausted)?,
    };

    let effective_limit = exact_len.map_or(max_bytes, |len| len.min(max_bytes));
    let deadline = tokio::time::Instant::now() + timeout;
    ensure_before_deadline(deadline)?;

    let mut total_len: usize = 0;
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;

    loop {
        ensure_before_deadline(deadline)?;
        let maybe_frame = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| BodyCollectError::Read(BodyReadError::TimedOut))?;
        ensure_before_deadline(deadline)?;

        let Some(frame_res) = maybe_frame else {
            break;
        };
        let frame = frame_res.map_err(|_| BodyCollectError::Read(BodyReadError::StreamFailed))?;
        let Ok(mut data) = frame.into_data() else {
            continue;
        };
        let chunk_len = data.remaining();
        if chunk_len == 0 {
            continue;
        }
        let next_total = total_len
            .checked_add(chunk_len)
            .filter(|&n| n <= effective_limit)
            .ok_or(BodyCollectError::Read(BodyReadError::TooLarge))?;

        if let Some(vec) = &mut acc {
            reserve_vec_capacity(vec, next_total, effective_limit, &mut guard)?;
            extend_from_buf(vec, &mut data);
        } else if let Some(prev) = first.take() {
            let target_cap = reserve_budget_for_capacity(&mut guard, next_total, next_total)?;
            let mut vec = Vec::new();
            vec.try_reserve_exact(target_cap)
                .map_err(|_| BodyCollectError::BudgetExhausted)?;
            reconcile_vec_capacity(&vec, &mut guard)?;
            vec.extend_from_slice(&prev);
            extend_from_buf(&mut vec, &mut data);
            acc = Some(vec);
        } else {
            reserve_budget_for_capacity(&mut guard, next_total, next_total)?;
            first = Some(data.copy_to_bytes(chunk_len));
        }
        total_len = next_total;
    }

    ensure_before_deadline(deadline)?;

    let (bytes, retained_bytes) = match acc {
        Some(vec) => {
            let cap = vec.capacity();
            debug_assert!(guard.reserved() >= cap);
            (Bytes::from(vec), cap)
        }
        None => {
            let bytes = first.unwrap_or_default();
            let len = bytes.len();
            (bytes, len)
        }
    };
    guard.shrink_to(retained_bytes);
    Ok(BudgetedBody {
        bytes,
        _guard: guard,
    })
}

#[inline]
fn ensure_before_deadline(
    deadline: tokio::time::Instant,
) -> std::result::Result<(), BodyCollectError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(BodyCollectError::Read(BodyReadError::TimedOut));
    }
    Ok(())
}

fn reserve_budget_for_capacity(
    guard: &mut BodyBudgetGuard,
    desired_cap: usize,
    min_cap: usize,
) -> std::result::Result<usize, BodyCollectError> {
    if desired_cap <= guard.reserved() {
        return Ok(desired_cap);
    }
    if guard.try_grow(desired_cap - guard.reserved()) {
        return Ok(desired_cap);
    }
    if min_cap <= guard.reserved() {
        return Ok(guard.reserved());
    }
    if guard.try_grow(min_cap - guard.reserved()) {
        return Ok(min_cap);
    }
    Err(BodyCollectError::BudgetExhausted)
}

fn reconcile_vec_capacity(
    vec: &Vec<u8>,
    guard: &mut BodyBudgetGuard,
) -> std::result::Result<(), BodyCollectError> {
    let actual_cap = vec.capacity();
    if actual_cap > guard.reserved() && !guard.try_grow(actual_cap - guard.reserved()) {
        return Err(BodyCollectError::BudgetExhausted);
    }
    Ok(())
}

fn reserve_vec_capacity(
    vec: &mut Vec<u8>,
    next_total: usize,
    limit: usize,
    guard: &mut BodyBudgetGuard,
) -> std::result::Result<(), BodyCollectError> {
    if next_total > vec.capacity() {
        let desired_cap = vec.capacity().saturating_mul(2).clamp(next_total, limit);
        let target_cap = reserve_budget_for_capacity(guard, desired_cap, next_total)?;
        vec.try_reserve_exact(target_cap - vec.len())
            .map_err(|_| BodyCollectError::BudgetExhausted)?;
        reconcile_vec_capacity(vec, guard)?;
    }
    Ok(())
}

fn extend_from_buf<D: Buf>(vec: &mut Vec<u8>, data: &mut D) {
    while data.has_remaining() {
        let slice = data.chunk();
        vec.extend_from_slice(slice);
        let len = slice.len();
        data.advance(len);
    }
}

/// Collect a request body bounded by `max_bytes` into a zero-copy [`Bytes`] buffer.
pub async fn collect_limited_body(body: Incoming, max_bytes: usize) -> Result<Bytes> {
    transport::read_bounded_body(body, max_bytes).await
}

async fn serve_http1_connection<I, F, Fut, B>(
    stream: I,
    config: Http1ServerConfig,
    mut conn_stop: watch::Receiver<bool>,
    make_resp: F,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let mut builder = transport::hardened_http1_builder();
    builder
        .keep_alive(true)
        .header_read_timeout(config.header_timeout);
    let handler = Arc::new(make_resp);
    let svc = service_fn(move |req: Request<Incoming>| {
        let h = Arc::clone(&handler);
        async move { Ok::<_, std::convert::Infallible>(h(req).await) }
    });
    let conn = builder.serve_connection(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(config.drain_timeout, conn.as_mut()).await;
        }
    }
}

async fn run_accept_loop<F, Fut>(
    listener: TcpListener,
    config: Http1ServerConfig,
    mut stopping: watch::Receiver<bool>,
    on_conn: F,
) -> Result<()>
where
    F: Fn(tokio::net::TcpStream, SocketAddr, watch::Receiver<bool>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = config.max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let on_conn = Arc::new(on_conn);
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
            (stream, peer) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cb = Arc::clone(&on_conn);
                let conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    cb(stream, peer, conn_stop).await;
                });
            }
        }
        while conns.try_join_next().is_some() {}
    }

    let _ = tokio::time::timeout(config.drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

/// Serve hardened HTTP/1.1 connections with bounded concurrency, peer [`SocketAddr`] injection
/// into request extensions, and graceful shutdown drain bounded by `config.drain_timeout`.
pub async fn serve_http1<H, Fut>(
    listener: TcpListener,
    config: Http1ServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        config,
        stopping,
        move |stream, peer, conn_stop| {
            let h = Arc::clone(&handler);
            async move {
                let peer_addr = Some(peer);
                serve_http1_connection(stream, config, conn_stop, move |mut req| {
                    req.extensions_mut().insert(peer);
                    h(req, peer_addr)
                })
                .await;
            }
        },
    )
    .await
}

/// Serve hardened HTTP/1.1-over-mTLS connections with hot-reloadable [`tokio_rustls::TlsAcceptor`],
/// fail-closed SPIFFE [`pki::PeerPrincipal`] extraction from the verified client leaf certificate,
/// bounded concurrency, and graceful shutdown drain.
#[cfg(feature = "http-mtls")]
pub async fn serve_http1_mtls<H, Fut, B>(
    listener: TcpListener,
    tls: Arc<arc_swap::ArcSwap<tokio_rustls::TlsAcceptor>>,
    config: Http1ServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, pki::PeerPrincipal, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        config,
        stopping,
        move |stream, peer, mut conn_stop| {
            let h = Arc::clone(&handler);
            let tls = Arc::clone(&tls);
            async move {
                let acceptor = tls.load_full();
                let tls_stream = tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut conn_stop) => return,
                    res = tokio::time::timeout(config.header_timeout, acceptor.accept(stream)) => {
                        match res {
                            Ok(Ok(s)) => s,
                            _ => return,
                        }
                    }
                };
                let Some(cert) = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                else {
                    return;
                };
                let Ok(principal) = pki::extract_peer_principal(cert.as_ref()) else {
                    return;
                };
                serve_http1_connection(tls_stream, config, conn_stop, move |mut req| {
                    req.extensions_mut().insert(peer);
                    req.extensions_mut().insert(principal.clone());
                    h(req, principal.clone(), peer)
                })
                .await;
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::{Frame, SizeHint};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::sync::mpsc;

    struct ChannelBody {
        rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
        hint: SizeHint,
    }

    impl Body for ChannelBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
            self.rx.poll_recv(cx)
        }

        fn size_hint(&self) -> SizeHint {
            self.hint
        }
    }

    #[tokio::test]
    async fn budgeted_body_enforces_exact_and_chunked_limits_and_releases_on_drop() {
        let budget = Arc::new(BodyByteBudget::new(16));
        let collected = collect_budgeted_body(
            Full::new(Bytes::from_static(b"0123456789abcdef")),
            Some(16),
            16,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(collected.as_bytes(), b"0123456789abcdef");
        assert_eq!(collected.reserved_bytes(), 16);
        assert_eq!(budget.in_use(), 16);
        assert_eq!(budget.available(), 0);

        let exhausted = collect_budgeted_body(
            Full::new(Bytes::from_static(b"a")),
            Some(1),
            16,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(exhausted, BodyCollectError::BudgetExhausted);
        assert_eq!(exhausted.request_status(), 429);

        drop(collected);
        assert_eq!(budget.in_use(), 0);

        // Oversized body fails closed without leaking budget.
        let too_large = collect_budgeted_body(
            Full::new(Bytes::from_static(b"0123456789abcdefX")),
            Some(17),
            16,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(too_large, BodyCollectError::Read(BodyReadError::TooLarge));
        assert_eq!(too_large.request_status(), 413);
        assert_eq!(budget.in_use(), 0);
    }

    #[tokio::test]
    async fn budgeted_body_times_out_and_releases_partial_chunk_reservation() {
        let budget = Arc::new(BodyByteBudget::new(32));
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(Frame::data(Bytes::from_static(b"partial-"))))
            .await
            .unwrap();
        let body = ChannelBody {
            rx,
            hint: SizeHint::default(),
        };

        let err = collect_budgeted_body(body, None, 32, &budget, Duration::from_millis(40))
            .await
            .unwrap_err();
        assert_eq!(err, BodyCollectError::Read(BodyReadError::TimedOut));
        assert_eq!(err.request_status(), 408);
        assert_eq!(budget.in_use(), 0);
        drop(tx);
    }

    #[tokio::test]
    async fn budgeted_body_chunked_exhaustion_and_cancellation_release_budget() {
        let budget = Arc::new(BodyByteBudget::new(10));
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(Frame::data(Bytes::from_static(b"123456"))))
            .await
            .unwrap();
        tx.send(Ok(Frame::data(Bytes::from_static(b"78901"))))
            .await
            .unwrap();
        drop(tx);

        let body = ChannelBody {
            rx,
            hint: SizeHint::default(),
        };
        let err = collect_budgeted_body(body, None, 16, &budget, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err, BodyCollectError::BudgetExhausted);
        assert_eq!(budget.in_use(), 0);

        // Cancelled future mid-stream releases reserved bytes via Drop.
        let (tx2, rx2) = mpsc::channel(4);
        tx2.send(Ok(Frame::data(Bytes::from_static(b"12345"))))
            .await
            .unwrap();
        let body2 = ChannelBody {
            rx: rx2,
            hint: SizeHint::with_exact(8),
        };
        let task = tokio::spawn({
            let budget = Arc::clone(&budget);
            async move {
                let _ = collect_budgeted_body(body2, Some(8), 10, &budget, Duration::from_secs(5))
                    .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.in_use() != 8 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        let _ = task.await;
        assert_eq!(budget.in_use(), 0);
        drop(tx2);
    }

    struct ReadyFramesBody {
        frames: std::collections::VecDeque<Bytes>,
        hint: SizeHint,
        budget: Arc<BodyByteBudget>,
        peak_in_use: Arc<AtomicUsize>,
        per_frame_delay: Duration,
    }

    impl Body for ReadyFramesBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
            let observed = self.budget.in_use();
            assert!(
                observed <= self.budget.limit(),
                "aggregate budget in_use ({observed}) exceeded limit ({})",
                self.budget.limit()
            );
            self.peak_in_use.fetch_max(observed, Ordering::AcqRel);
            if !self.per_frame_delay.is_zero() {
                #[allow(clippy::disallowed_methods)]
                std::thread::sleep(self.per_frame_delay);
            }
            Poll::Ready(self.frames.pop_front().map(|b| Ok(Frame::data(b))))
        }

        fn size_hint(&self) -> SizeHint {
            self.hint
        }
    }

    #[tokio::test]
    async fn budgeted_body_multi_frame_capacity_respects_ceiling_and_retains_backing_charge() {
        // 1. Slack capacity from Vec doubling stays charged until BudgetedBody is dropped.
        let budget = Arc::new(BodyByteBudget::new(64));
        let peak = Arc::new(AtomicUsize::new(0));
        let body = ReadyFramesBody {
            frames: std::collections::VecDeque::from(vec![
                Bytes::from_static(b"aaaaaaaaaa"),
                Bytes::from_static(b"bbbbbbbbbb"),
                Bytes::from_static(b"cccccccccc"),
            ]),
            hint: SizeHint::default(),
            budget: Arc::clone(&budget),
            peak_in_use: Arc::clone(&peak),
            per_frame_delay: Duration::ZERO,
        };
        let collected = collect_budgeted_body(body, None, 64, &budget, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(collected.len(), 30);
        // Frame 2 allocates cap 20; frame 3 doubles to cap 40 and retains that backing allocation.
        assert_eq!(collected.reserved_bytes(), 40);
        assert_eq!(budget.in_use(), 40);
        assert_eq!(budget.available(), 24);
        assert!(peak.load(Ordering::Acquire) <= 64);

        // Concurrent request exceeding remaining capacity above the 40-byte backing allocation fails.
        let err = collect_budgeted_body(
            Full::new(Bytes::from(vec![b'x'; 25])),
            Some(25),
            64,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(err, BodyCollectError::BudgetExhausted);

        // Exact remaining 24 bytes fits cleanly within the 64-byte ceiling.
        let second = collect_budgeted_body(
            Full::new(Bytes::from(vec![b'y'; 24])),
            Some(24),
            64,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(budget.in_use(), 64);
        drop(second);
        drop(collected);
        assert_eq!(budget.in_use(), 0);

        // 2. Tight ceiling (35 bytes) prevents Vec doubling (20 -> 40) from exceeding the limit.
        let tight_budget = Arc::new(BodyByteBudget::new(35));
        let tight_peak = Arc::new(AtomicUsize::new(0));
        let tight_body = ReadyFramesBody {
            frames: std::collections::VecDeque::from(vec![
                Bytes::from_static(b"aaaaaaaaaa"),
                Bytes::from_static(b"bbbbbbbbbb"),
                Bytes::from_static(b"cccccccccc"),
            ]),
            hint: SizeHint::default(),
            budget: Arc::clone(&tight_budget),
            peak_in_use: Arc::clone(&tight_peak),
            per_frame_delay: Duration::ZERO,
        };
        let tight =
            collect_budgeted_body(tight_body, None, 64, &tight_budget, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(tight.len(), 30);
        assert_eq!(tight.reserved_bytes(), 30);
        assert_eq!(tight_budget.in_use(), 30);
        assert!(tight_peak.load(Ordering::Acquire) <= 35);
        drop(tight);
        assert_eq!(tight_budget.in_use(), 0);

        // 3. Truncated exact-length body releases only unallocated excess above Vec::capacity().
        let trunc_budget = Arc::new(BodyByteBudget::new(100));
        let trunc_peak = Arc::new(AtomicUsize::new(0));
        let trunc_body = ReadyFramesBody {
            frames: std::collections::VecDeque::from(vec![
                Bytes::from_static(b"aaaaaaaaaa"),
                Bytes::from_static(b"bbbbbbbbbb"),
                Bytes::from_static(b"cccccccccc"),
            ]),
            hint: SizeHint::default(),
            budget: Arc::clone(&trunc_budget),
            peak_in_use: Arc::clone(&trunc_peak),
            per_frame_delay: Duration::ZERO,
        };
        let trunc = collect_budgeted_body(
            trunc_body,
            Some(60),
            100,
            &trunc_budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(trunc.len(), 30);
        assert_eq!(trunc.reserved_bytes(), 40);
        assert_eq!(trunc_budget.in_use(), 40);
        drop(trunc);
        assert_eq!(trunc_budget.in_use(), 0);
    }

    #[tokio::test]
    async fn budgeted_body_rejects_ready_frame_and_eof_after_deadline_and_releases_budget() {
        tokio::time::pause();

        let budget = Arc::new(BodyByteBudget::new(64));
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. Ready frame arriving at/after deadline must not be accepted.
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(Frame::data(Bytes::from_static(b"abcde"))))
            .await
            .unwrap();
        let body = ChannelBody {
            rx,
            hint: SizeHint::default(),
        };
        let mut fut = Box::pin(collect_budgeted_body(
            body,
            None,
            64,
            &budget,
            Duration::from_millis(20),
        ));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(budget.in_use(), 5);

        tx.send(Ok(Frame::data(Bytes::from_static(b"fghij"))))
            .await
            .unwrap();
        drop(tx);
        tokio::time::advance(Duration::from_millis(20)).await;

        let res = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => res,
            Poll::Pending => panic!("expected immediate timeout after deadline"),
        };
        assert_eq!(
            res.unwrap_err(),
            BodyCollectError::Read(BodyReadError::TimedOut)
        );
        assert_eq!(budget.in_use(), 0);

        // 2. Ready end-of-stream arriving at/after deadline must not succeed.
        let (tx2, rx2) = mpsc::channel(4);
        tx2.send(Ok(Frame::data(Bytes::from_static(b"abcde"))))
            .await
            .unwrap();
        let body2 = ChannelBody {
            rx: rx2,
            hint: SizeHint::default(),
        };
        let mut fut2 = Box::pin(collect_budgeted_body(
            body2,
            None,
            64,
            &budget,
            Duration::from_millis(20),
        ));
        assert!(fut2.as_mut().poll(&mut cx).is_pending());
        assert_eq!(budget.in_use(), 5);

        drop(tx2);
        tokio::time::advance(Duration::from_millis(30)).await;

        let res2 = match fut2.as_mut().poll(&mut cx) {
            Poll::Ready(res) => res,
            Poll::Pending => panic!("expected immediate timeout at completion boundary"),
        };
        assert_eq!(
            res2.unwrap_err(),
            BodyCollectError::Read(BodyReadError::TimedOut)
        );
        assert_eq!(budget.in_use(), 0);

        // 3. Zero-duration deadline rejects even an immediately ready single-frame body.
        let err3 = collect_budgeted_body(
            Full::new(Bytes::from_static(b"ready")),
            Some(5),
            64,
            &budget,
            Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert_eq!(err3, BodyCollectError::Read(BodyReadError::TimedOut));
        assert_eq!(budget.in_use(), 0);
    }

    #[tokio::test]
    async fn budgeted_body_rejects_continuously_ready_body_crossing_deadline() {
        let budget = Arc::new(BodyByteBudget::new(64));
        let peak = Arc::new(AtomicUsize::new(0));
        let body = ReadyFramesBody {
            frames: std::collections::VecDeque::from(vec![
                Bytes::from_static(b"aaaa"),
                Bytes::from_static(b"bbbb"),
                Bytes::from_static(b"cccc"),
                Bytes::from_static(b"dddd"),
            ]),
            hint: SizeHint::default(),
            budget: Arc::clone(&budget),
            peak_in_use: Arc::clone(&peak),
            per_frame_delay: Duration::from_millis(12),
        };
        let err = collect_budgeted_body(body, None, 64, &budget, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(err, BodyCollectError::Read(BodyReadError::TimedOut));
        assert_eq!(budget.in_use(), 0);
    }
}
