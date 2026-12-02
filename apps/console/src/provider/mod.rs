//! Stateless `ClusterProvider` implementing `dashboard::provider::Provider` over
//! `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()` (zero local storage state).

pub mod snapshot;
pub mod telemetry_bands;
pub mod usage;
pub mod views;

pub use usage::ConsoleUsageProvider;
pub use views::{AgentCardView, ClusterView};

use contracts::{
    agent::{AgentAdmin, CapacityAnalysisDto, DeviceOpRequest, DeviceTelemetry},
    usage::{StorageUsageProvider, StorageUsageReport, UsageScope},
};
use dashboard::{
    management::{Command, Outcome},
    model::*,
    provider::{PerformanceWindow, Provider, now_ms},
};
use model::{Error, MutexExt, Result};
use std::{
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use transport::{AgentPool, ControllerClient};

pub(super) const DEFAULT_SNAPSHOT_PIN_TTL_SECS: u64 = 1_800;
const USAGE_CACHE_TTL: Duration = Duration::from_secs(15);

pub(super) fn map_devices(mut raw: Vec<DeviceTelemetry>) -> Vec<DeviceTelemetry> {
    raw.truncate(32);
    raw
}

pub struct ClusterProvider {
    pub(super) pool: AgentPool,
    pub(super) controller: Option<ControllerClient>,
    pub(super) performance: Mutex<Option<PerformanceWindow>>,
    pub(super) analysis: Mutex<Option<CapacityAnalysisDto>>,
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
            let guard = self.usage_cache.lock_or_recover();
            if let Some((at, report)) = guard.as_ref()
                && at.elapsed() < USAGE_CACHE_TTL
            {
                return Some(report.clone());
            }
        }
        let report = provider.collect_usage(&UsageScope::all()).ok()?;
        *self.usage_cache.lock_or_recover() = Some((Instant::now(), report.clone()));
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
                let analysis = client.analyze_capacity()?;
                *self.analysis.lock_or_recover() = Some(analysis);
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
