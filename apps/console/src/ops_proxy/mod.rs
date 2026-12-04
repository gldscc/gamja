#![forbid(unsafe_code)]
//! Console API proxies for Events/SSE, Native Hooks + DLQ, Telemetry rollups,
//! Doctor/Preflight, Quotas, ILM, Backup Schedules, and `ErasurePolicy::Auto` summary.

pub mod backend;
mod hooks;
pub mod ports;
mod telemetry;

pub use backend::{ControllerOpsBackend, InMemoryOpsBackend};
pub use ports::{OpsBackend, OpsPolicyBackend};

use crate::provider::ClusterProvider;
use ::hooks::{HookDispatcherConfig, HookEngine};
use contracts::{
    events::HookUpsertRequest,
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AutoSchemeResolution, ErasurePolicy},
};
use model::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use transport::ControllerClient;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookTestRequest {
    #[serde(default)]
    pub hook_id: Option<String>,
    #[serde(default)]
    pub hook: Option<HookUpsertRequest>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ErasureSummaryReply {
    pub policy: ErasurePolicy,
    pub healthy_nodes: usize,
    pub resolution: AutoSchemeResolution,
    pub active_policy_id: String,
    pub parity_layout: String,
    pub node_tolerance: usize,
}

/// Proxy service delegating control-plane operations to an injected [`OpsBackend`]
/// (`ControllerOpsBackend` in cluster mode, `InMemoryOpsBackend` in standalone/test mode).
pub struct OpsProxyService {
    pub(super) provider: Arc<ClusterProvider>,
    pub(super) hook_engine: Arc<HookEngine>,
    pub(super) backend: Arc<dyn OpsBackend>,
    pub(super) allow_loopback_hooks: bool,
}

impl OpsProxyService {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        allow_loopback_hooks: bool,
    ) -> Result<Self> {
        let hook_engine = Arc::new(HookEngine::new(HookDispatcherConfig {
            max_retries: 0,
            allow_loopback: allow_loopback_hooks,
            ..HookDispatcherConfig::default()
        })?);
        let backend: Arc<dyn OpsBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerOpsBackend::new(
                ctrl,
                Arc::clone(&provider),
                allow_loopback_hooks,
            )),
            None => Arc::new(InMemoryOpsBackend::new(
                Arc::clone(&provider),
                Arc::clone(&hook_engine),
            )),
        };
        Ok(Self::with_backend(
            provider,
            hook_engine,
            backend,
            allow_loopback_hooks,
        ))
    }

    pub fn with_backend(
        provider: Arc<ClusterProvider>,
        hook_engine: Arc<HookEngine>,
        backend: Arc<dyn OpsBackend>,
        allow_loopback_hooks: bool,
    ) -> Self {
        Self {
            provider,
            hook_engine,
            backend,
            allow_loopback_hooks,
        }
    }

    pub(crate) fn provider(&self) -> &Arc<ClusterProvider> {
        &self.provider
    }

    pub fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.backend.list_quotas()
    }

    pub fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        self.backend.upsert_quota(quota)
    }

    pub fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.backend.list_ilm()
    }

    pub fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        self.backend.upsert_ilm(policy)
    }

    pub fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.backend.list_backup_schedules()
    }

    pub fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        self.backend.upsert_backup_schedule(schedule)
    }
}
