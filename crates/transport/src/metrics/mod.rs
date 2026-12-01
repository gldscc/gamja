//! Zero-dependency plain-text HTTP/1.1 `:9090` Prometheus `/metrics`, `/livez`, and `/readyz`.
//!
//! Bounded connection count (`MAX_CONNECTIONS = 16`), 2s request timeout, and 256 KiB reply cap.
//! Never acquires the storage writer mutex; reads lock-free snapshots via [`MetricsSource`].

mod encoder;
mod prometheus;
mod prometheus_repl;
mod prometheus_table;
mod server;
mod table;

pub use encoder::{
    HistogramFamily, LabeledSample, MetricFamily, POW2_LATENCY_SHIFTS, PrometheusEncoder,
};
pub use prometheus::render_prometheus;
pub use server::{MetricsServerHandle, probe_loopback, start_metrics_server};
pub use table::{TableRpcMetrics, TableTelemetryMetrics, TableTelemetrySummary};

use contracts::agent::{AgentTelemetry, NodeState};
use model::{CachePadded, ShardedCounter};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Hard byte ceiling for a single `/metrics` response (256 KiB).
pub const MAX_METRICS_REPLY_BYTES: usize = 256 * 1024;
/// Standard Prometheus 0.0.4 exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const ROUTE_COUNT: usize = 13;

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
    Table = 10,
    TableAdmin = 11,
    Other = 12,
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
        Self::Table,
        Self::TableAdmin,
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
            Self::Table => "table",
            Self::TableAdmin => "table_admin",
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
            "/v1/table/op" => Self::Table,
            "/v1/table/admin" | "/v1/table/split" => Self::TableAdmin,
            _ => Self::Other,
        }
    }
}

#[derive(Default)]
struct RouteSlot {
    ok: ShardedCounter,
    error: ShardedCounter,
    unauthorized: ShardedCounter,
    inflight: CachePadded<AtomicU64>,
}

/// Lock-free atomic RPC request & in-flight counters shared between `:7000` and `:9090`.
#[derive(Default)]
pub struct RpcMetrics {
    routes: [RouteSlot; ROUTE_COUNT],
    table: TableRpcMetrics,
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
                ok: slot.ok.get(),
                error: slot.error.get(),
                unauthorized: slot.unauthorized.get(),
                inflight: slot.inflight.load(Ordering::Relaxed),
            });
        }
        RpcMetricsSnapshot { routes }
    }

    pub fn table(&self) -> &TableRpcMetrics {
        &self.table
    }

    pub fn table_snapshot(&self) -> TableTelemetrySummary {
        self.table.snapshot()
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
            slot.ok.inc();
        } else if status == 401 || status == 403 {
            slot.unauthorized.inc();
        } else {
            slot.error.inc();
        }
        self.recorded = true;
    }
}

impl Drop for RpcRequestGuard {
    fn drop(&mut self) {
        let slot = &self.metrics.routes[self.route as usize];
        slot.inflight.fetch_sub(1, Ordering::Relaxed);
        if !self.recorded {
            slot.error.inc();
        }
    }
}

/// Point-in-time probe and telemetry state rendered on `:9090`.
#[derive(Clone, Debug, Default)]
pub struct MetricsSnapshot {
    pub ready: bool,
    pub fenced: bool,
    pub node_state: NodeState,
    pub telemetry: Option<AgentTelemetry>,
    pub rpc: Option<RpcMetricsSnapshot>,
    pub table: Option<TableTelemetrySummary>,
}

impl MetricsSnapshot {
    pub fn is_ready(&self) -> bool {
        self.ready && !self.fenced && self.node_state != NodeState::Maintenance
    }
}

/// Non-blocking snapshot provider polled by `:9090` `/readyz` and `/metrics`.
pub trait MetricsSource: Send + Sync {
    fn snapshot(&self) -> MetricsSnapshot;

    /// Optional extra Prometheus/OpenMetrics lines appended to `/metrics` output.
    fn extra_openmetrics(&self) -> Option<String> {
        None
    }
}

impl<F> MetricsSource for F
where
    F: Fn() -> MetricsSnapshot + Send + Sync,
{
    fn snapshot(&self) -> MetricsSnapshot {
        self()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_rpc_metrics_aggregate_concurrent_routes_and_inflight() {
        const THREADS: u64 = 16;
        const ITERS: u64 = 120;

        let metrics = RpcMetrics::new();
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                let metrics = &metrics;
                scope.spawn(move || {
                    for i in 0..ITERS {
                        let guard = metrics.enter(RpcRoute::Objects);
                        match i % 4 {
                            0 | 1 => guard.finish_status(200),
                            2 => guard.finish_status(401),
                            _ => drop(guard),
                        }
                    }
                });
            }
        });

        let snap = metrics.snapshot();
        let objects = snap
            .routes
            .iter()
            .find(|r| r.route == "objects")
            .expect("objects route snapshot must exist");
        assert_eq!(objects.ok, THREADS * (ITERS / 2));
        assert_eq!(objects.unauthorized, THREADS * (ITERS / 4));
        assert_eq!(objects.error, THREADS * (ITERS / 4));
        assert_eq!(objects.inflight, 0);
    }
}
