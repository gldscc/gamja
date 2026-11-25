//! Zero-dependency plain-text HTTP/1.1 `:9090` Prometheus `/metrics`, `/livez`, and `/readyz`.
//!
//! Bounded connection count (`MAX_CONNECTIONS = 16`), 2s request timeout, and 256 KiB reply cap.
//! Never acquires the storage writer mutex; reads lock-free snapshots via [`MetricsSource`].

use contracts::{
    agent::{AgentTelemetry, NodeState},
    replication::ReplicaRole,
};
use model::{Error, Result};
use std::{
    fmt::Write as _,
    io,
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    task::JoinSet,
};

const MAX_HEADER: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(2);
/// Hard byte ceiling for a single `/metrics` response (256 KiB).
pub const MAX_METRICS_REPLY_BYTES: usize = 256 * 1024;
/// Standard Prometheus 0.0.4 exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const ROUTE_COUNT: usize = 11;

/// Multiplexed `:7000` route groups tracked in `gamja_rpc_*` counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum RpcRoute {
    Block = 0,
    BlockAdmin = 1,
    ReplQuorum = 2,
    ReplShard = 3,
    Objects = 4,
    State = 5,
    Files = 6,
    Catalog = 7,
    AgentRead = 8,
    AgentAdmin = 9,
    Other = 10,
}

impl RpcRoute {
    const ALL: [Self; ROUTE_COUNT] = [
        Self::Block,
        Self::BlockAdmin,
        Self::ReplQuorum,
        Self::ReplShard,
        Self::Objects,
        Self::State,
        Self::Files,
        Self::Catalog,
        Self::AgentRead,
        Self::AgentAdmin,
        Self::Other,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::BlockAdmin => "block_admin",
            Self::ReplQuorum => "repl_quorum",
            Self::ReplShard => "repl_shard",
            Self::Objects => "objects",
            Self::State => "state",
            Self::Files => "files",
            Self::Catalog => "catalog",
            Self::AgentRead => "agent_read",
            Self::AgentAdmin => "agent_admin",
            Self::Other => "other",
        }
    }

    pub(crate) fn from_path(path: &str) -> Self {
        match path {
            "/v1/block" | "/v1/block/read" => Self::Block,
            "/v1/block/admin" => Self::BlockAdmin,
            p if p.starts_with("/v1/repl/quorum/") => Self::ReplQuorum,
            p if p.starts_with("/v1/repl/shard/") => Self::ReplShard,
            "/v1/objects"
            | "/v1/objects/read"
            | "/v1/objects/write"
            | "/v1/objects/activation"
            | "/v1/objects/clone" => Self::Objects,
            "/v1/state" => Self::State,
            "/v1/files" | "/v1/files/read" | "/v1/files/write" => Self::Files,
            "/v1/catalog" => Self::Catalog,
            "/v1/agent/status" | "/v1/agent/telemetry" => Self::AgentRead,
            "/v1/agent/admin" => Self::AgentAdmin,
            _ => Self::Other,
        }
    }
}

#[derive(Default)]
struct RouteSlot {
    ok: AtomicU64,
    error: AtomicU64,
    unauthorized: AtomicU64,
    inflight: AtomicU64,
}

/// Lock-free atomic RPC request & in-flight counters shared between `:7000` and `:9090`.
#[derive(Default)]
pub struct RpcMetrics {
    routes: [RouteSlot; ROUTE_COUNT],
}

/// Snapshot of one RPC route's request and in-flight counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcRouteSnapshot {
    pub route: &'static str,
    pub ok: u64,
    pub error: u64,
    pub unauthorized: u64,
    pub inflight: u64,
}

/// Point-in-time snapshot of all `:7000` multiplexed RPC metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcMetricsSnapshot {
    pub routes: Vec<RpcRouteSnapshot>,
}

impl RpcMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn enter(self: &Arc<Self>, route: RpcRoute) -> RpcRequestGuard {
        self.routes[route as usize]
            .inflight
            .fetch_add(1, Ordering::Relaxed);
        RpcRequestGuard {
            metrics: self.clone(),
            route,
            recorded: false,
        }
    }

    pub fn snapshot(&self) -> RpcMetricsSnapshot {
        let mut routes = Vec::with_capacity(ROUTE_COUNT);
        for route in RpcRoute::ALL {
            let slot = &self.routes[route as usize];
            routes.push(RpcRouteSnapshot {
                route: route.as_str(),
                ok: slot.ok.load(Ordering::Relaxed),
                error: slot.error.load(Ordering::Relaxed),
                unauthorized: slot.unauthorized.load(Ordering::Relaxed),
                inflight: slot.inflight.load(Ordering::Relaxed),
            });
        }
        RpcMetricsSnapshot { routes }
    }
}

pub(crate) struct RpcRequestGuard {
    metrics: Arc<RpcMetrics>,
    route: RpcRoute,
    recorded: bool,
}

impl RpcRequestGuard {
    pub(crate) fn finish_status(mut self, status: u16) {
        let slot = &self.metrics.routes[self.route as usize];
        if (200..300).contains(&status) {
            slot.ok.fetch_add(1, Ordering::Relaxed);
        } else if status == 401 || status == 403 {
            slot.unauthorized.fetch_add(1, Ordering::Relaxed);
        } else {
            slot.error.fetch_add(1, Ordering::Relaxed);
        }
        self.recorded = true;
    }
}

impl Drop for RpcRequestGuard {
    fn drop(&mut self) {
        let slot = &self.metrics.routes[self.route as usize];
        slot.inflight.fetch_sub(1, Ordering::Relaxed);
        if !self.recorded {
            slot.error.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Point-in-time probe and telemetry state rendered on `:9090`.
#[derive(Clone, Debug)]
pub struct MetricsSnapshot {
    pub ready: bool,
    pub fenced: bool,
    pub node_state: NodeState,
    pub telemetry: Option<AgentTelemetry>,
    pub rpc: Option<RpcMetricsSnapshot>,
}

impl Default for MetricsSnapshot {
    fn default() -> Self {
        Self {
            ready: false,
            fenced: false,
            node_state: NodeState::Active,
            telemetry: None,
            rpc: None,
        }
    }
}

impl MetricsSnapshot {
    pub fn is_ready(&self) -> bool {
        self.ready && !self.fenced && self.node_state != NodeState::Maintenance
    }
}

/// Non-blocking snapshot provider polled by `:9090` `/readyz` and `/metrics`.
pub trait MetricsSource: Send + Sync {
    fn snapshot(&self) -> MetricsSnapshot;
}

impl<F> MetricsSource for F
where
    F: Fn() -> MetricsSnapshot + Send + Sync,
{
    fn snapshot(&self) -> MetricsSnapshot {
        self()
    }
}

/// Handle to a running `:9090` plain-text probe & Prometheus metrics server.
pub struct MetricsServerHandle {
    address: SocketAddr,
    ready_override: Arc<AtomicBool>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl MetricsServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Flip the server-local readiness gate (`false` immediately makes `/readyz` return 503).
    pub fn set_ready(&self, ready: bool) {
        self.ready_override.store(ready, Ordering::Release);
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.set_ready(false);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| {
                Error::Backend(Box::new(io::Error::other("metrics server thread failed")))
            })??;
        }
        Ok(())
    }
}

impl Drop for MetricsServerHandle {
    fn drop(&mut self) {
        self.set_ready(false);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start a bounded plain-text HTTP/1.1 `:9090` server exposing `/livez`, `/readyz`, and `/metrics`.
pub fn start_metrics_server(
    bind: SocketAddr,
    source: Arc<dyn MetricsSource>,
) -> Result<MetricsServerHandle> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let ready_override = Arc::new(AtomicBool::new(true));
    let gate = ready_override.clone();
    let (stop, mut stopped) = oneshot::channel();
    let thread = thread::Builder::new()
        .name("gamja-metrics".into())
        .spawn(move || {
            let result = runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                            let (socket, _) = accepted?;
                            let source = source.clone();
                            let gate = gate.clone();
                            connections.spawn(async move {
                                let _ = tokio::time::timeout(
                                    TIMEOUT,
                                    respond(socket, source.as_ref(), gate.as_ref()),
                                ).await;
                            });
                        }
                        Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                Ok::<(), Error>(())
            });
            runtime.shutdown_timeout(TIMEOUT);
            result
        })?;
    Ok(MetricsServerHandle {
        address,
        ready_override,
        stop: Some(stop),
        thread: Some(thread),
    })
}

async fn respond(
    mut socket: TcpStream,
    source: &dyn MetricsSource,
    ready_gate: &AtomicBool,
) -> Result<()> {
    let mut header = [0u8; MAX_HEADER];
    let mut used = 0;
    loop {
        let read = socket.read(&mut header[used..]).await?;
        if read == 0 {
            return Ok(());
        }
        used += read;
        if header[..used]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break;
        }
        if used == header.len() {
            return Ok(());
        }
    }
    let Some(line) = header[..used].split(|byte| *byte == b'\n').next() else {
        return Ok(());
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return Ok(());
    };
    let mut parts = line.split_ascii_whitespace();
    let (method, path, version) = (parts.next(), parts.next(), parts.next());
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || parts.next().is_some() {
        return Ok(());
    }
    let is_head = method == Some("HEAD");
    let (code, reason, content_type, body) = if !matches!(method, Some("GET" | "HEAD")) {
        (
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n".to_owned(),
        )
    } else {
        match path {
            Some("/livez") => (200, "OK", "text/plain; charset=utf-8", "alive\n".to_owned()),
            Some("/readyz") => {
                let snap = source.snapshot();
                if ready_gate.load(Ordering::Acquire) && snap.is_ready() {
                    (200, "OK", "text/plain; charset=utf-8", "ready\n".to_owned())
                } else {
                    (
                        503,
                        "Service Unavailable",
                        "text/plain; charset=utf-8",
                        "not ready\n".to_owned(),
                    )
                }
            }
            Some("/metrics") => {
                let snap = source.snapshot();
                let mut rendered = render_prometheus(&snap);
                if rendered.len() > MAX_METRICS_REPLY_BYTES {
                    // Truncate cleanly at a newline boundary inside the 256 KiB cap.
                    let mut end = MAX_METRICS_REPLY_BYTES;
                    while end > 0 && !rendered.is_char_boundary(end) {
                        end -= 1;
                    }
                    if let Some(nl) = rendered[..end].rfind('\n') {
                        rendered.truncate(nl + 1);
                    } else {
                        rendered.truncate(end);
                    }
                }
                (200, "OK", PROMETHEUS_CONTENT_TYPE, rendered)
            }
            _ => (
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                "not found\n".to_owned(),
            ),
        }
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    if !is_head {
        socket.write_all(body.as_bytes()).await?;
    }
    Ok(())
}

fn escape_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn role_str(role: ReplicaRole) -> &'static str {
    match role {
        ReplicaRole::Primary => "primary",
        ReplicaRole::Follower => "follower",
        ReplicaRole::Standalone => "standalone",
    }
}

/// Render all Slice 5A OpenMetrics / Prometheus series into plain text (bounded to 256 KiB).
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(8192);

    let _ = writeln!(
        out,
        "# HELP gamja_node_ready Whether this Gamja node is ready to serve requests (1=ready, 0=not ready)."
    );
    let _ = writeln!(out, "# TYPE gamja_node_ready gauge");
    let _ = writeln!(
        out,
        "gamja_node_ready {}",
        if snapshot.is_ready() { 1 } else { 0 }
    );
    let _ = writeln!(
        out,
        "# HELP gamja_node_state Current node lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced)."
    );
    let _ = writeln!(out, "# TYPE gamja_node_state gauge");
    let _ = writeln!(
        out,
        "gamja_node_state{{state=\"{}\"}} {}",
        snapshot.node_state.as_str(),
        snapshot.node_state.code()
    );

    if let Some(telemetry) = &snapshot.telemetry {
        let st = &telemetry.status;
        let _ = writeln!(
            out,
            "# HELP gamja_agent_info Static identity metadata for this Gamja agent."
        );
        let _ = writeln!(out, "# TYPE gamja_agent_info gauge");
        let _ = writeln!(
            out,
            "gamja_agent_info{{node_id=\"{}\",pool_id=\"{}\",replica_id=\"{}\",role=\"{}\",version=\"{}\"}} 1",
            escape_label(&st.node_id),
            escape_label(&st.pool_id),
            st.replica_id,
            role_str(st.role),
            escape_label(&st.version),
        );

        let _ = writeln!(
            out,
            "# HELP gamja_agent_node_state Current agent lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced)."
        );
        let _ = writeln!(out, "# TYPE gamja_agent_node_state gauge");
        let _ = writeln!(
            out,
            "gamja_agent_node_state{{state=\"{}\"}} {}",
            st.node_state.as_str(),
            st.node_state.code()
        );

        let _ = writeln!(
            out,
            "# HELP gamja_agent_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE gamja_agent_uptime_seconds gauge");
        let _ = writeln!(out, "gamja_agent_uptime_seconds {}", st.uptime_secs);

        // Store activity & I/O counters
        let _ = writeln!(
            out,
            "# HELP gamja_store_generation Current committed storage root generation."
        );
        let _ = writeln!(out, "# TYPE gamja_store_generation gauge");
        let _ = writeln!(out, "gamja_store_generation {}", st.generation);

        let _ = writeln!(
            out,
            "# HELP gamja_store_read_views Active pinned read snapshot views."
        );
        let _ = writeln!(out, "# TYPE gamja_store_read_views gauge");
        let _ = writeln!(out, "gamja_store_read_views {}", st.activity.read_views);

        let _ = writeln!(
            out,
            "# HELP gamja_store_write_waiters Requests currently waiting for the storage writer."
        );
        let _ = writeln!(out, "# TYPE gamja_store_write_waiters gauge");
        let _ = writeln!(
            out,
            "gamja_store_write_waiters {}",
            st.activity.write_waiters
        );

        let io = &telemetry.io;
        let _ = writeln!(
            out,
            "# HELP gamja_store_ops_total Total storage operations by kind."
        );
        let _ = writeln!(out, "# TYPE gamja_store_ops_total counter");
        let _ = writeln!(out, "gamja_store_ops_total{{op=\"read\"}} {}", io.reads);
        let _ = writeln!(out, "gamja_store_ops_total{{op=\"write\"}} {}", io.writes);
        let _ = writeln!(out, "gamja_store_ops_total{{op=\"error\"}} {}", io.errors);

        let _ = writeln!(
            out,
            "# HELP gamja_store_bytes_total Total storage I/O bytes by direction."
        );
        let _ = writeln!(out, "# TYPE gamja_store_bytes_total counter");
        let _ = writeln!(
            out,
            "gamja_store_bytes_total{{op=\"read\"}} {}",
            io.read_bytes
        );
        let _ = writeln!(
            out,
            "gamja_store_bytes_total{{op=\"write\"}} {}",
            io.write_bytes
        );

        // Power-of-two nanosecond latency histogram exported as cumulative Prometheus seconds buckets.
        // Emit concise representative upper bounds from 1us to ~17s plus +Inf.
        let _ = writeln!(
            out,
            "# HELP gamja_store_op_latency_seconds Storage operation latency histogram in seconds."
        );
        let _ = writeln!(out, "# TYPE gamja_store_op_latency_seconds histogram");
        const BUCKET_SHIFTS: [usize; 12] = [10, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34];
        let mut cumulative = 0u64;
        let mut idx = 0usize;
        for &shift in &BUCKET_SHIFTS {
            while idx <= shift && idx < io.latency.len() {
                cumulative = cumulative.saturating_add(io.latency[idx]);
                idx += 1;
            }
            let bound_secs = (1u64 << shift) as f64 / 1_000_000_000.0;
            let _ = writeln!(
                out,
                "gamja_store_op_latency_seconds_bucket{{le=\"{bound_secs:.6}\"}} {cumulative}"
            );
        }
        while idx < io.latency.len() {
            cumulative = cumulative.saturating_add(io.latency[idx]);
            idx += 1;
        }
        let _ = writeln!(
            out,
            "gamja_store_op_latency_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let _ = writeln!(out, "gamja_store_op_latency_seconds_count {cumulative}");

        // Disk & GC metrics
        let disk = &st.disk;
        let _ = writeln!(
            out,
            "# HELP gamja_disk_bytes Storage disk capacity and space usage in bytes."
        );
        let _ = writeln!(out, "# TYPE gamja_disk_bytes gauge");
        let _ = writeln!(
            out,
            "gamja_disk_bytes{{kind=\"capacity\"}} {}",
            disk.capacity_bytes
        );
        let _ = writeln!(
            out,
            "gamja_disk_bytes{{kind=\"committed\"}} {}",
            disk.committed_bytes
        );
        let _ = writeln!(
            out,
            "gamja_disk_bytes{{kind=\"reusable\"}} {}",
            disk.reusable_bytes
        );
        let _ = writeln!(
            out,
            "gamja_disk_bytes{{kind=\"unallocated\"}} {}",
            disk.unallocated_bytes
        );

        let _ = writeln!(
            out,
            "# HELP gamja_gc_oldest_pinned_snapshot_age_seconds Age in seconds of the oldest active read snapshot view."
        );
        let _ = writeln!(
            out,
            "# TYPE gamja_gc_oldest_pinned_snapshot_age_seconds gauge"
        );
        let _ = writeln!(
            out,
            "gamja_gc_oldest_pinned_snapshot_age_seconds {}",
            disk.oldest_pinned_snapshot_age_secs
        );

        let _ = writeln!(
            out,
            "# HELP gamja_gc_pending_free_segments Free segments awaiting physical reclamation."
        );
        let _ = writeln!(out, "# TYPE gamja_gc_pending_free_segments gauge");
        let _ = writeln!(
            out,
            "gamja_gc_pending_free_segments {}",
            disk.pending_free_segments
        );

        let _ = writeln!(
            out,
            "# HELP gamja_gc_runs_total Total online segment GC sweeps executed."
        );
        let _ = writeln!(out, "# TYPE gamja_gc_runs_total counter");
        let _ = writeln!(out, "gamja_gc_runs_total {}", disk.gc_runs_total);

        let _ = writeln!(
            out,
            "# HELP gamja_gc_reclaimed_bytes_total Total bytes reclaimed by segment GC."
        );
        let _ = writeln!(out, "# TYPE gamja_gc_reclaimed_bytes_total counter");
        let _ = writeln!(
            out,
            "gamja_gc_reclaimed_bytes_total {}",
            disk.gc_reclaimed_bytes_total
        );

        let _ = writeln!(
            out,
            "# HELP gamja_gc_adaptive_threshold_percent Active adaptive live-ratio compaction threshold percent (50/70/85)."
        );
        let _ = writeln!(out, "# TYPE gamja_gc_adaptive_threshold_percent gauge");
        let _ = writeln!(
            out,
            "gamja_gc_adaptive_threshold_percent {}",
            disk.gc_adaptive_threshold_percent
        );

        // Memory, S3-FIFO cache, and elastic reclaim metrics
        let mem = &st.memory;
        let _ = writeln!(
            out,
            "# HELP gamja_memory_bytes Storage memory budget, usage, cache, and RSS in bytes."
        );
        let _ = writeln!(out, "# TYPE gamja_memory_bytes gauge");
        let _ = writeln!(
            out,
            "gamja_memory_bytes{{kind=\"budget\"}} {}",
            mem.budget_bytes
        );
        let _ = writeln!(
            out,
            "gamja_memory_bytes{{kind=\"used\"}} {}",
            mem.used_bytes
        );
        let _ = writeln!(
            out,
            "gamja_memory_bytes{{kind=\"peak\"}} {}",
            mem.peak_bytes
        );
        let _ = writeln!(
            out,
            "gamja_memory_bytes{{kind=\"cache\"}} {}",
            mem.cache_bytes
        );
        if let Some(rss) = mem.rss_bytes {
            let _ = writeln!(out, "gamja_memory_bytes{{kind=\"rss\"}} {rss}");
        }

        let _ = writeln!(
            out,
            "# HELP gamja_cache_s3fifo_entries Current S3-FIFO page cache entry counts by queue."
        );
        let _ = writeln!(out, "# TYPE gamja_cache_s3fifo_entries gauge");
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_entries{{queue=\"small\"}} {}",
            mem.s3_fifo_small_entries
        );
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_entries{{queue=\"main\"}} {}",
            mem.s3_fifo_main_entries
        );
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_entries{{queue=\"ghost\"}} {}",
            mem.s3_fifo_ghost_entries
        );

        let _ = writeln!(
            out,
            "# HELP gamja_cache_s3fifo_events_total Total S3-FIFO page cache lookup and promotion events."
        );
        let _ = writeln!(out, "# TYPE gamja_cache_s3fifo_events_total counter");
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_events_total{{event=\"hit\"}} {}",
            mem.s3_fifo_hits_total
        );
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_events_total{{event=\"miss\"}} {}",
            mem.s3_fifo_misses_total
        );
        let _ = writeln!(
            out,
            "gamja_cache_s3fifo_events_total{{event=\"promotion\"}} {}",
            mem.s3_fifo_promotions_total
        );

        let _ = writeln!(
            out,
            "# HELP gamja_memory_elastic_reclaims_total Total elastic cache reclaim cycles."
        );
        let _ = writeln!(out, "# TYPE gamja_memory_elastic_reclaims_total counter");
        let _ = writeln!(
            out,
            "gamja_memory_elastic_reclaims_total {}",
            mem.elastic_reclaims_total
        );

        let _ = writeln!(
            out,
            "# HELP gamja_memory_elastic_reclaimed_bytes_total Total bytes freed by elastic cache reclaim."
        );
        let _ = writeln!(
            out,
            "# TYPE gamja_memory_elastic_reclaimed_bytes_total counter"
        );
        let _ = writeln!(
            out,
            "gamja_memory_elastic_reclaimed_bytes_total {}",
            mem.elastic_reclaimed_bytes_total
        );

        let _ = writeln!(
            out,
            "# HELP gamja_memory_denials_total Total memory budget admission denials."
        );
        let _ = writeln!(out, "# TYPE gamja_memory_denials_total counter");
        let _ = writeln!(
            out,
            "gamja_memory_denials_total {}",
            mem.memory_denials_total
        );

        // Tier 1 Replication & Tier 2 Erasure Coding metrics
        let repl_term = st
            .replication
            .as_ref()
            .map_or(st.last_term.get(), |r| r.term.get());
        let repl_committed = st
            .replication
            .as_ref()
            .map_or(st.committed_order, |r| r.committed_order);
        let repl_applied = st
            .replication
            .as_ref()
            .map_or(st.applied_order, |r| r.applied_order);
        let repl_fenced = st
            .replication
            .as_ref()
            .map_or(snapshot.fenced, |r| r.fenced);

        let _ = writeln!(
            out,
            "# HELP gamja_repl_term Current Tier 1 quorum replication authority term."
        );
        let _ = writeln!(out, "# TYPE gamja_repl_term gauge");
        let _ = writeln!(out, "gamja_repl_term {repl_term}");

        let _ = writeln!(
            out,
            "# HELP gamja_repl_committed_order Highest quorum-committed log order."
        );
        let _ = writeln!(out, "# TYPE gamja_repl_committed_order gauge");
        let _ = writeln!(out, "gamja_repl_committed_order {repl_committed}");

        let _ = writeln!(
            out,
            "# HELP gamja_repl_applied_order Highest locally applied log order."
        );
        let _ = writeln!(out, "# TYPE gamja_repl_applied_order gauge");
        let _ = writeln!(out, "gamja_repl_applied_order {repl_applied}");

        let _ = writeln!(
            out,
            "# HELP gamja_repl_fenced Whether this replica is currently authority-fenced (1=fenced, 0=active)."
        );
        let _ = writeln!(out, "# TYPE gamja_repl_fenced gauge");
        let _ = writeln!(out, "gamja_repl_fenced {}", u8::from(repl_fenced));

        if let Some(repl) = &st.replication {
            let _ = writeln!(
                out,
                "# HELP gamja_repl_peer_reachable Whether each replication peer is reachable (1=yes, 0=no)."
            );
            let _ = writeln!(out, "# TYPE gamja_repl_peer_reachable gauge");
            for peer in &repl.peers {
                let _ = writeln!(
                    out,
                    "gamja_repl_peer_reachable{{peer_node=\"{}\",peer_replica=\"{}\"}} {}",
                    escape_label(&peer.node),
                    peer.replica,
                    u8::from(peer.reachable),
                );
            }

            let _ = writeln!(
                out,
                "# HELP gamja_repl_peer_durable_order Highest durable log order acknowledged by each peer."
            );
            let _ = writeln!(out, "# TYPE gamja_repl_peer_durable_order gauge");
            for peer in &repl.peers {
                let _ = writeln!(
                    out,
                    "gamja_repl_peer_durable_order{{peer_node=\"{}\",peer_replica=\"{}\"}} {}",
                    escape_label(&peer.node),
                    peer.replica,
                    peer.durable_order,
                );
            }

            let _ = writeln!(
                out,
                "# HELP gamja_ec_local_shards Number of Tier 2 erasure-coded shards stored locally."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_local_shards gauge");
            let _ = writeln!(out, "gamja_ec_local_shards {}", repl.local_shards);

            let _ = writeln!(
                out,
                "# HELP gamja_ec_local_shard_bytes Total bytes occupied by local Tier 2 shards."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_local_shard_bytes gauge");
            let _ = writeln!(out, "gamja_ec_local_shard_bytes {}", repl.local_shard_bytes);

            let _ = writeln!(
                out,
                "# HELP gamja_ec_stripe_manifests Number of committed Tier 2 stripe manifests."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_stripe_manifests gauge");
            let _ = writeln!(out, "gamja_ec_stripe_manifests {}", repl.stripe_manifests);

            let report = repl.last_reconcile.clone().unwrap_or_default();
            let _ = writeln!(
                out,
                "# HELP gamja_ec_reconcile_stripes Stripe counts from the latest self-healing sweep."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_reconcile_stripes gauge");
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_stripes{{state=\"scanned\"}} {}",
                report.stripes_scanned
            );
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_stripes{{state=\"healthy\"}} {}",
                report.stripes_healthy
            );
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_stripes{{state=\"degraded\"}} {}",
                report.stripes_degraded
            );
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_stripes{{state=\"unrecoverable\"}} {}",
                report.stripes_unrecoverable
            );
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_stripes{{state=\"repaired\"}} {}",
                report.stripes_repaired
            );

            let _ = writeln!(
                out,
                "# HELP gamja_ec_reconcile_bytes_repaired_total Bytes repaired during self-healing."
            );
            let _ = writeln!(
                out,
                "# TYPE gamja_ec_reconcile_bytes_repaired_total counter"
            );
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_bytes_repaired_total {}",
                report.bytes_repaired
            );

            let _ = writeln!(
                out,
                "# HELP gamja_ec_reconcile_brake_active Whether a reconciler safety brake tripped (1=active, 0=clear)."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_reconcile_brake_active gauge");
            let _ = writeln!(
                out,
                "gamja_ec_reconcile_brake_active {}",
                u8::from(report.brake_triggered.is_some())
            );

            let _ = writeln!(
                out,
                "# HELP gamja_ec_auto_sealed_segments_total Total closed segments asynchronously auto-sealed into Tier 2 EC."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_auto_sealed_segments_total counter");
            let _ = writeln!(
                out,
                "gamja_ec_auto_sealed_segments_total {}",
                repl.auto_seal.sealed_segments_total
            );

            let _ = writeln!(
                out,
                "# HELP gamja_ec_auto_sealed_bytes_total Total segment bytes asynchronously auto-sealed into Tier 2 EC."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_auto_sealed_bytes_total counter");
            let _ = writeln!(
                out,
                "gamja_ec_auto_sealed_bytes_total {}",
                repl.auto_seal.sealed_bytes_total
            );

            let _ = writeln!(
                out,
                "# HELP gamja_ec_orphan_pending_deletes Pending obsolete Tier 2 shards awaiting grace-window deletion."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_orphan_pending_deletes gauge");
            let _ = writeln!(
                out,
                "gamja_ec_orphan_pending_deletes {}",
                repl.orphan_gc.pending_deletes
            );

            let orphan_deleted_total = repl
                .orphan_gc
                .deleted_remote_shards_total
                .saturating_add(repl.orphan_gc.deleted_local_orphans_total);
            let _ = writeln!(
                out,
                "# HELP gamja_ec_orphan_deleted_total Total obsolete Tier 2 shards deleted via grace-window sweep and local reverse-scrub."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_orphan_deleted_total counter");
            let _ = writeln!(out, "gamja_ec_orphan_deleted_total {orphan_deleted_total}");

            let _ = writeln!(
                out,
                "# HELP gamja_ec_orphan_reclaimed_bytes_total Total Tier 2 shard payload bytes reclaimed by orphan shard GC."
            );
            let _ = writeln!(out, "# TYPE gamja_ec_orphan_reclaimed_bytes_total counter");
            let _ = writeln!(
                out,
                "gamja_ec_orphan_reclaimed_bytes_total {}",
                repl.orphan_gc.reclaimed_shard_bytes_total
            );
        }
    }

    // Multiplexed `:7000` RPC metrics
    if let Some(rpc) = &snapshot.rpc {
        let _ = writeln!(
            out,
            "# HELP gamja_rpc_requests_total Total multiplexed :7000 RPC requests by route and status."
        );
        let _ = writeln!(out, "# TYPE gamja_rpc_requests_total counter");
        for row in &rpc.routes {
            let _ = writeln!(
                out,
                "gamja_rpc_requests_total{{route=\"{}\",status=\"ok\"}} {}",
                row.route, row.ok
            );
            let _ = writeln!(
                out,
                "gamja_rpc_requests_total{{route=\"{}\",status=\"error\"}} {}",
                row.route, row.error
            );
            let _ = writeln!(
                out,
                "gamja_rpc_requests_total{{route=\"{}\",status=\"unauthorized\"}} {}",
                row.route, row.unauthorized
            );
        }

        let _ = writeln!(
            out,
            "# HELP gamja_rpc_inflight Current in-flight multiplexed :7000 RPC requests by route."
        );
        let _ = writeln!(out, "# TYPE gamja_rpc_inflight gauge");
        for row in &rpc.routes {
            let _ = writeln!(
                out,
                "gamja_rpc_inflight{{route=\"{}\"}} {}",
                row.route, row.inflight
            );
        }
    }

    out
}

/// Bounded 2-second loopback HTTP probe for container `/livez` and `/readyz` healthchecks.
pub fn probe_loopback(url: &str) -> Result<()> {
    use std::io::{Read, Write};
    use std::time::Instant;

    let (host, route) = url
        .strip_prefix("http://")
        .and_then(|value| value.split_once('/'))
        .ok_or(Error::InvalidArgument(
            "probe requires an HTTP loopback URL",
        ))?;
    let address: SocketAddr = host
        .parse()
        .map_err(|_| Error::InvalidArgument("probe requires a literal loopback IP and port"))?;
    if !address.ip().is_loopback() || !matches!(route, "livez" | "readyz") {
        return Err(Error::InvalidArgument(
            "probe supports only loopback /livez and /readyz",
        ));
    }
    let deadline = Instant::now() + TIMEOUT;
    let remaining = || -> Result<Duration> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(Error::ResourceExhausted("process probe timed out".into()));
        }
        Ok(rem)
    };
    let mut socket = std::net::TcpStream::connect_timeout(&address, remaining()?)?;
    socket.set_write_timeout(Some(remaining()?))?;
    write!(
        socket,
        "GET /{route} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut line = [0u8; 129];
    let mut used = 0;
    let end = loop {
        socket.set_read_timeout(Some(remaining()?))?;
        let read = socket.read(&mut line[used..])?;
        if read == 0 {
            return Err(Error::ResourceExhausted(
                "incomplete process probe response".into(),
            ));
        }
        used += read;
        if let Some(end) = line[..used].iter().position(|b| *b == b'\n') {
            break end + 1;
        }
        if used == line.len() {
            return Err(Error::ResourceExhausted(
                "oversized process probe response".into(),
            ));
        }
    };
    if end > 128 || !line[..end].starts_with(b"HTTP/1.1 200 ") {
        return Err(Error::ResourceExhausted(
            "process probe is not healthy".into(),
        ));
    }
    Ok(())
}
