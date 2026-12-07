use super::delta_helpers::apply_arc_map_delta;
use crate::store::MAX_OUTBOX_EVENTS;
use contracts::{
    events::{HookDlqEntry, HookUpsertRequest, OutboxEventRecord},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

/// Operational policies, event outbox/hooks, and runtime limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshot {
    pub(in crate::store) outbox: Arc<VecDeque<Arc<OutboxEventRecord>>>,
    pub(in crate::store) hooks: Arc<BTreeMap<Arc<str>, Arc<HookUpsertRequest>>>,
    pub(in crate::store) hook_dlq: Arc<BTreeMap<Arc<str>, Arc<HookDlqEntry>>>,
    pub(in crate::store) quotas: Arc<BTreeMap<Arc<str>, Arc<TenantQuota>>>,
    pub(in crate::store) ilm_policies: Arc<BTreeMap<Arc<str>, Arc<IlmPolicy>>>,
    pub(in crate::store) snapshot_schedules: Arc<BTreeMap<Arc<str>, Arc<SnapshotSchedule>>>,
    pub(in crate::store) scrub_iops_limits: Arc<BTreeMap<Arc<str>, Arc<ScrubIopsLimitRecord>>>,
    pub(in crate::store) rebalance_throttles: Arc<BTreeMap<Arc<str>, Arc<RebalanceThrottleRecord>>>,
}

/// Incremental operational state mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshotDelta {
    pub(in crate::store) outbox_events: Vec<OutboxEventRecord>,
    pub(in crate::store) upsert_hooks: Vec<HookUpsertRequest>,
    pub(in crate::store) delete_hooks: Vec<String>,
    pub(in crate::store) upsert_hook_dlq: Vec<HookDlqEntry>,
    pub(in crate::store) delete_hook_dlq: Vec<String>,
    pub(in crate::store) upsert_quotas: Vec<TenantQuota>,
    pub(in crate::store) upsert_ilm_policies: Vec<IlmPolicy>,
    pub(in crate::store) upsert_snapshot_schedules: Vec<SnapshotSchedule>,
    pub(in crate::store) upsert_scrub_iops: Vec<ScrubIopsLimitRecord>,
    pub(in crate::store) upsert_rebalance_throttles: Vec<RebalanceThrottleRecord>,
}

impl OpsSnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        self.outbox_events.extend(other.outbox_events);
        self.upsert_hooks.extend(other.upsert_hooks);
        self.delete_hooks.extend(other.delete_hooks);
        self.upsert_hook_dlq.extend(other.upsert_hook_dlq);
        self.delete_hook_dlq.extend(other.delete_hook_dlq);
        self.upsert_quotas.extend(other.upsert_quotas);
        self.upsert_ilm_policies.extend(other.upsert_ilm_policies);
        self.upsert_snapshot_schedules
            .extend(other.upsert_snapshot_schedules);
        self.upsert_scrub_iops.extend(other.upsert_scrub_iops);
        self.upsert_rebalance_throttles
            .extend(other.upsert_rebalance_throttles);
    }
}

impl OpsSnapshot {
    pub(in crate::store) fn apply_delta(&mut self, delta: OpsSnapshotDelta) {
        if !delta.outbox_events.is_empty() {
            let outbox = Arc::make_mut(&mut self.outbox);
            for evt in delta.outbox_events {
                outbox.push_back(Arc::new(evt));
                while outbox.len() > MAX_OUTBOX_EVENTS {
                    outbox.pop_front();
                }
            }
        }
        apply_arc_map_delta(
            &mut self.hooks,
            delta.upsert_hooks,
            delta.delete_hooks,
            |h| h.id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.hook_dlq,
            delta.upsert_hook_dlq,
            delta.delete_hook_dlq,
            |e| e.entry_id.as_str(),
        );
        apply_arc_map_delta(&mut self.quotas, delta.upsert_quotas, Vec::new(), |q| {
            q.tenant_id.as_str()
        });
        apply_arc_map_delta(
            &mut self.ilm_policies,
            delta.upsert_ilm_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.snapshot_schedules,
            delta.upsert_snapshot_schedules,
            Vec::new(),
            |s| s.schedule_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.scrub_iops_limits,
            delta.upsert_scrub_iops,
            Vec::new(),
            |r| r.target_node_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.rebalance_throttles,
            delta.upsert_rebalance_throttles,
            Vec::new(),
            |r| r.target.as_str(),
        );
    }
}
