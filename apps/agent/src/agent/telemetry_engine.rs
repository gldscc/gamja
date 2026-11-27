//! Local P2 telemetry sampling backed by `<state_dir>/telemetry.ring` (32 MiB ceiling)
//! and `_gamja_ops` (`b"\x82ops/{1m,5m,1h}/..."`) rollups without blocking P0/P1 I/O.

use crate::config::AgentConfig;
use model::Result;
use pool::{DownsampleReport, TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use volume::Store;

/// Non-blocking P2 telemetry engine wrapping `TelemetryRingBuffer` + `TelemetryRollupStore`.
pub struct AgentTelemetryEngine {
    state_dir: PathBuf,
    store: Arc<Store>,
    ring: Arc<TelemetryRingBuffer>,
    rollups: Arc<TelemetryRollupStore>,
}

impl AgentTelemetryEngine {
    pub fn open(config: &AgentConfig, store: Arc<Store>) -> Result<Self> {
        let state_dir = resolve_telemetry_state_dir(config);
        let ring = Arc::new(TelemetryRingBuffer::open(&state_dir)?);
        let rollups = Arc::new(TelemetryRollupStore::new(store.clone(), ring.clone()));
        Ok(Self {
            state_dir,
            store,
            ring,
            rollups,
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn ring(&self) -> &Arc<TelemetryRingBuffer> {
        &self.ring
    }

    pub fn rollups(&self) -> &Arc<TelemetryRollupStore> {
        &self.rollups
    }

    /// Sample non-blocking store/memory metrics and flush/downsample into `_gamja_ops` or `telemetry.ring`.
    pub fn sample_once(&self) -> Result<DownsampleReport> {
        self.sample_at(unix_now_ms())
    }

    /// Deterministic sampling entry point at caller-provided `now_ms`.
    pub fn sample_at(&self, now_ms: u64) -> Result<DownsampleReport> {
        let io = self.store.telemetry();
        let mem = self.store.memory_telemetry();
        let activity = self.store.activity();

        let samples = [
            TelemetrySample::point("agent.io.reads", now_ms, io.reads),
            TelemetrySample::point("agent.io.writes", now_ms, io.writes),
            TelemetrySample::point("agent.io.read_bytes", now_ms, io.read_bytes),
            TelemetrySample::point("agent.io.write_bytes", now_ms, io.write_bytes),
            TelemetrySample::point("agent.io.errors", now_ms, io.errors),
            TelemetrySample::point("agent.memory.used_bytes", now_ms, mem.budget.used_bytes),
            TelemetrySample::point("agent.memory.cache_hits", now_ms, mem.cache.hits_total),
            TelemetrySample::point(
                "agent.store.transactions",
                now_ms,
                activity.transactions as u64,
            ),
        ];
        for sample in samples {
            self.rollups.record_sample(sample)?;
        }
        self.rollups.downsample_and_prune(now_ms)
    }
}

/// Resolve `<state_dir>` for `telemetry.ring`:
/// 1. Explicit `approval_directory` if configured (`<approval_directory>/telemetry.ring`),
/// 2. Parent of `replication.catchup_directory` if writable,
/// 3. Per-device-stem `.telemetry` sibling directory when using image files,
/// 4. Per-node tempdir fallback for raw block devices (`/dev/*`).
pub fn resolve_telemetry_state_dir(config: &AgentConfig) -> PathBuf {
    if let Some(dir) = &config.approval_directory {
        return dir.clone();
    }
    if let Some(repl) = &config.replication
        && let Some(parent) = repl.catchup_directory.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.to_path_buf();
    }
    if let Some(dev0) = config.devices.first()
        && !dev0.starts_with("/dev")
        && let Some(parent) = dev0.parent()
        && !parent.as_os_str().is_empty()
    {
        let stem = dev0
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("node");
        return parent.join(format!("{stem}.telemetry"));
    }
    let safe_node: String = config
        .node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    std::env::temp_dir().join(format!("gamja-agent-{safe_node}"))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
