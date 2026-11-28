#![forbid(unsafe_code)]
//! Console API proxies for Events/SSE, Native Hooks + DLQ, Telemetry rollups,
//! Doctor/Preflight, Quotas, ILM, Backup Schedules, and `ErasurePolicy::Auto` summary.

mod hooks;
mod telemetry;

use crate::provider::ClusterProvider;
use ::hooks::{HookDispatcherConfig, HookEngine};
use contracts::{
    events::{HookUpsertRequest, OutboxEventRecord},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AutoSchemeResolution, ErasurePolicy},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use transport::ControllerClient;

const MAX_FALLBACK_OUTBOX: usize = 512;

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

#[derive(Default)]
pub(super) struct DirectFallbackState {
    pub(super) next_seq: u64,
    pub(super) outbox: VecDeque<OutboxEventRecord>,
    quotas: BTreeMap<String, TenantQuota>,
    ilm: BTreeMap<String, IlmPolicy>,
    schedules: BTreeMap<String, SnapshotSchedule>,
}

/// Proxy service backed by `ControllerClient` when available, with clean
/// metadata-derived fallback in direct single-agent mode.
pub struct OpsProxyService {
    pub(super) provider: Arc<ClusterProvider>,
    pub(super) controller: Option<ControllerClient>,
    pub(super) hook_engine: HookEngine,
    pub(super) fallback: Mutex<DirectFallbackState>,
}

impl OpsProxyService {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
    ) -> Result<Self> {
        let hook_engine = HookEngine::new(HookDispatcherConfig {
            max_retries: 0,
            ..HookDispatcherConfig::default()
        })
        .map_err(|e| Error::Backend(Box::new(std::io::Error::other(e.to_string()))))?;
        Ok(Self {
            provider,
            controller,
            hook_engine,
            fallback: Mutex::new(DirectFallbackState::default()),
        })
    }

    pub(crate) fn provider(&self) -> &Arc<ClusterProvider> {
        &self.provider
    }

    pub fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.list_or_fallback(
            |ctrl| ctrl.list_tenant_quotas(),
            "quota lock poisoned",
            |s| &s.quotas,
        )
    }

    pub fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        self.upsert_or_fallback(
            quota,
            |ctrl, q| ctrl.upsert_tenant_quota(q),
            "quota lock poisoned",
            |s| &mut s.quotas,
            |q| q.tenant_id.clone(),
        )
    }

    pub fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.list_or_fallback(
            |ctrl| ctrl.list_ilm_policies(),
            "ilm lock poisoned",
            |s| &s.ilm,
        )
    }

    pub fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        self.upsert_or_fallback(
            policy,
            |ctrl, p| ctrl.upsert_ilm_policy(p),
            "ilm lock poisoned",
            |s| &mut s.ilm,
            |p| p.policy_id.clone(),
        )
    }

    pub fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.list_or_fallback(
            |ctrl| ctrl.list_snapshot_schedules(),
            "schedules lock poisoned",
            |s| &s.schedules,
        )
    }

    pub fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        self.upsert_or_fallback(
            schedule,
            |ctrl, s| ctrl.upsert_snapshot_schedule(s),
            "schedules lock poisoned",
            |s| &mut s.schedules,
            |s| s.schedule_id.clone(),
        )
    }

    fn list_or_fallback<T: Clone>(
        &self,
        ctrl_fn: impl FnOnce(&ControllerClient) -> Result<Vec<T>>,
        lock_msg: &'static str,
        map_fn: impl FnOnce(&DirectFallbackState) -> &BTreeMap<String, T>,
    ) -> Result<Vec<T>> {
        if let Some(ctrl) = &self.controller {
            return ctrl_fn(ctrl);
        }
        let guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted(lock_msg.into()))?;
        Ok(map_fn(&guard).values().cloned().collect())
    }

    fn upsert_or_fallback<T: Clone>(
        &self,
        item: T,
        ctrl_fn: impl FnOnce(&ControllerClient, &T) -> Result<T>,
        lock_msg: &'static str,
        map_fn: impl FnOnce(&mut DirectFallbackState) -> &mut BTreeMap<String, T>,
        key_fn: impl FnOnce(&T) -> String,
    ) -> Result<T> {
        if let Some(ctrl) = &self.controller {
            return ctrl_fn(ctrl, &item);
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted(lock_msg.into()))?;
        map_fn(&mut guard).insert(key_fn(&item), item.clone());
        Ok(item)
    }
}
