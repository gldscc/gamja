//! Stateless `ClusterProvider` implementing `dashboard::provider::Provider` over
//! `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()` (zero local storage state).

pub mod snapshot;
pub mod telemetry_bands;
pub mod usage;
pub mod views;

pub use usage::ConsoleUsageProvider;
pub use views::{AgentCardView, ClusterView, ReplicaGroupView, ReplicaMemberView};

use contracts::{
    agent::{AgentAdmin, DeviceOpRequest, DeviceTelemetry},
    usage::{StorageUsageProvider, StorageUsageReport, UsageScope},
};
use dashboard::{
    management::{Command, Outcome},
    model::*,
    provider::{PerformanceWindow, Provider, now_ms},
};
use model::{Error, Result};
use std::{
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use transport::{AgentPool, ControllerClient};

pub(super) const DEFAULT_SNAPSHOT_PIN_TTL_SECS: u64 = 1_800;
const USAGE_CACHE_TTL: Duration = Duration::from_secs(15);

pub(super) fn map_devices(raw: Vec<DeviceTelemetry>) -> Vec<Device> {
    raw.into_iter()
        .take(32)
        .map(|d| Device {
            path: d.path,
            error: d.error,
            id: d.id,
            uuid: d.uuid,
            kind: d.kind,
            state: d.state,
            capacity_bytes: d.capacity_bytes,
            observed_capacity_bytes: d.observed_capacity_bytes,
            committed_bytes: d.committed_bytes,
            pending_bytes: d.pending_bytes,
            logical_sector_bytes: d.logical_sector_bytes,
            physical_sector_bytes: d.physical_sector_bytes,
        })
        .collect()
}

pub struct ClusterProvider {
    pub(super) pool: AgentPool,
    pub(super) controller: Option<ControllerClient>,
    pub(super) performance: Mutex<Option<PerformanceWindow>>,
    pub(super) analysis: Mutex<Option<CapacityAnalysis>>,
    usage: Option<Arc<dyn StorageUsageProvider>>,
    usage_cache: Mutex<Option<(Instant, StorageUsageReport)>>,
    pub(super) started: Instant,
    pub(super) started_at_ms: u64,
    pub(super) allow_direct_admin: bool,
}

impl ClusterProvider {
    pub fn new(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        allow_direct_admin: bool,
    ) -> Self {
        Self {
            pool,
            controller,
            performance: Mutex::new(None),
            analysis: Mutex::new(None),
            usage: None,
            usage_cache: Mutex::new(None),
            started: Instant::now(),
            started_at_ms: now_ms(),
            allow_direct_admin,
        }
    }

    pub fn with_usage(mut self, usage: Arc<dyn StorageUsageProvider>) -> Self {
        self.usage = Some(usage);
        self
    }

    pub(crate) fn agent_pool(&self) -> &AgentPool {
        &self.pool
    }

    pub(crate) fn controller_client(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    pub(super) fn cached_usage(&self) -> Option<StorageUsageReport> {
        let provider = self.usage.as_ref()?;
        {
            let guard = self.usage_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, report)) = guard.as_ref()
                && at.elapsed() < USAGE_CACHE_TTL
            {
                return Some(report.clone());
            }
        }
        let report = provider.collect_usage(&UsageScope::all()).ok()?;
        *self.usage_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), report.clone()));
        Some(report)
    }
}

impl Provider for ClusterProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let telemetry = self.pool.agent_client()?.telemetry()?;
        self.map_snapshot(telemetry)
    }

    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let plan = placement::plan_bytes(bytes)?;
        serde_json::to_vec_pretty(&plan).map_err(|e| Error::Backend(Box::new(e)))
    }

    fn execute(&self, command: Command, _cancelled: &AtomicBool) -> Result<Outcome> {
        let client = self.pool.agent_client()?;
        match command {
            Command::Analyze => {
                let dto = client.analyze_capacity()?;
                let analysis = CapacityAnalysis {
                    allocated_extent_bytes: dto.allocated_extent_bytes,
                    reusable_extent_bytes: dto.reusable_extent_bytes,
                    unallocated_extent_bytes: dto.unallocated_extent_bytes,
                    reserved_bytes: dto.reserved_bytes,
                    captured_at_ms: dto.captured_at_ms,
                    generation: dto.generation,
                    unique_logical_bytes: dto.unique_logical_bytes,
                    stored_payload_bytes: dto.stored_payload_bytes,
                    manifest_references: dto.manifest_references,
                    unique_chunks: dto.unique_chunks,
                    referenced_logical_bytes: dto.referenced_logical_bytes,
                    metadata_record_bytes: dto.metadata_record_bytes,
                };
                *self.analysis.lock().unwrap_or_else(|e| e.into_inner()) = Some(analysis.clone());
                Ok(Outcome {
                    detail: format!("Capacity analyzed at generation {}", analysis.generation),
                    analysis: Some(analysis),
                    submitted: false,
                })
            }
            Command::Grow { device, capacity } => {
                device_op_outcome(client.device_op(DeviceOpRequest::Grow {
                    device,
                    capacity_bytes: capacity,
                }))
            }
            Command::Join {
                candidate,
                capacity,
            } => device_op_outcome(client.device_op(DeviceOpRequest::Join {
                candidate,
                capacity_bytes: capacity,
            })),
            Command::Drain => {
                device_op_outcome(client.device_op(DeviceOpRequest::Drain { timeout_ms: None }))
            }
            Command::Replace {
                device,
                candidate,
                capacity,
            } => device_op_outcome(client.device_op(DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes: capacity,
            })),
            Command::Remove { device } => {
                device_op_outcome(client.device_op(DeviceOpRequest::Remove { device }))
            }
            Command::Handoff | Command::Restart => Err(Error::InvalidArgument(
                "use guarded cluster admin ops for rolling restart or handoff",
            )),
        }
    }
}

fn device_op_outcome(res: Result<contracts::agent::DeviceOpOutcome>) -> Result<Outcome> {
    let res = res?;
    Ok(Outcome {
        detail: res.detail,
        analysis: None,
        submitted: res.submitted,
    })
}
