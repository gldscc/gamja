use super::delta_helpers::apply_arc_map_delta;
use crate::store::{MAX_OUTBOX_EVENTS, commands::StoredHookConfig};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats},
    branch::BranchRef,
    events::{HookDlqEntry, OutboxEventRecord},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    unified_view::ProjectionRef,
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

/// Operational policies, branches, projections, Auto-RAG, event outbox/hooks, and runtime limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshot {
    pub(in crate::store) outbox: Arc<VecDeque<Arc<OutboxEventRecord>>>,
    pub(in crate::store) hooks: Arc<BTreeMap<Arc<str>, Arc<StoredHookConfig>>>,
    pub(in crate::store) hook_dlq: Arc<BTreeMap<Arc<str>, Arc<HookDlqEntry>>>,
    pub(in crate::store) quotas: Arc<BTreeMap<Arc<str>, Arc<TenantQuota>>>,
    pub(in crate::store) ilm_policies: Arc<BTreeMap<Arc<str>, Arc<IlmPolicy>>>,
    pub(in crate::store) snapshot_schedules: Arc<BTreeMap<Arc<str>, Arc<SnapshotSchedule>>>,
    pub(in crate::store) branches: Arc<BTreeMap<Arc<str>, Arc<BranchRef>>>,
    pub(in crate::store) branch_timestamps: Arc<BTreeMap<u64, u64>>,
    pub(in crate::store) projections: Arc<BTreeMap<Arc<str>, Arc<ProjectionRef>>>,
    pub(in crate::store) autorag_policies: Arc<BTreeMap<Arc<str>, Arc<AutoRagPolicy>>>,
    pub(in crate::store) autorag_stats: Arc<BTreeMap<Arc<str>, Arc<AutoRagStats>>>,
    pub(in crate::store) autorag_dlq: Arc<BTreeMap<Arc<str>, Arc<AutoRagDlqEntry>>>,
    pub(in crate::store) scrub_iops_limits: Arc<BTreeMap<Arc<str>, Arc<ScrubIopsLimitRecord>>>,
    pub(in crate::store) rebalance_throttles: Arc<BTreeMap<Arc<str>, Arc<RebalanceThrottleRecord>>>,
}

/// Incremental operational state mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshotDelta {
    pub(in crate::store) outbox_events: Vec<OutboxEventRecord>,
    pub(in crate::store) upsert_hooks: Vec<StoredHookConfig>,
    pub(in crate::store) delete_hooks: Vec<String>,
    pub(in crate::store) upsert_hook_dlq: Vec<HookDlqEntry>,
    pub(in crate::store) delete_hook_dlq: Vec<String>,
    pub(in crate::store) upsert_quotas: Vec<TenantQuota>,
    pub(in crate::store) upsert_ilm_policies: Vec<IlmPolicy>,
    pub(in crate::store) upsert_snapshot_schedules: Vec<SnapshotSchedule>,
    pub(in crate::store) upsert_branches: Vec<BranchRef>,
    pub(in crate::store) delete_branches: Vec<String>,
    pub(in crate::store) upsert_branch_timestamps: Vec<(u64, u64)>,
    pub(in crate::store) upsert_projections: Vec<ProjectionRef>,
    pub(in crate::store) delete_projections: Vec<String>,
    pub(in crate::store) upsert_autorag_policies: Vec<AutoRagPolicy>,
    pub(in crate::store) delete_autorag_policies: Vec<String>,
    pub(in crate::store) upsert_autorag_stats: Vec<AutoRagStats>,
    pub(in crate::store) delete_autorag_stats: Vec<String>,
    pub(in crate::store) upsert_autorag_dlq: Vec<AutoRagDlqEntry>,
    pub(in crate::store) delete_autorag_dlq: Vec<String>,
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
        self.upsert_branches.extend(other.upsert_branches);
        self.delete_branches.extend(other.delete_branches);
        self.upsert_branch_timestamps
            .extend(other.upsert_branch_timestamps);
        self.upsert_projections.extend(other.upsert_projections);
        self.delete_projections.extend(other.delete_projections);
        self.upsert_autorag_policies
            .extend(other.upsert_autorag_policies);
        self.delete_autorag_policies
            .extend(other.delete_autorag_policies);
        self.upsert_autorag_stats.extend(other.upsert_autorag_stats);
        self.delete_autorag_stats.extend(other.delete_autorag_stats);
        self.upsert_autorag_dlq.extend(other.upsert_autorag_dlq);
        self.delete_autorag_dlq.extend(other.delete_autorag_dlq);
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
            &mut self.branches,
            delta.upsert_branches,
            delta.delete_branches,
            |b| b.branch_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.projections,
            delta.upsert_projections,
            delta.delete_projections,
            |p| p.projection_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.autorag_policies,
            delta.upsert_autorag_policies,
            delta.delete_autorag_policies,
            |p| p.policy_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.autorag_stats,
            delta.upsert_autorag_stats,
            delta.delete_autorag_stats,
            |s| s.policy_id.as_str(),
        );
        if !delta.delete_autorag_dlq.is_empty() || !delta.upsert_autorag_dlq.is_empty() {
            let map = Arc::make_mut(&mut self.autorag_dlq);
            for key in delta.delete_autorag_dlq {
                map.remove(key.as_str());
            }
            for item in delta.upsert_autorag_dlq {
                let k: Arc<str> = Arc::from(format!("{}/{}", item.policy_id, item.entry_id));
                map.insert(k, Arc::new(item));
            }
        }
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
        if !delta.upsert_branch_timestamps.is_empty() {
            let ts_map = Arc::make_mut(&mut self.branch_timestamps);
            for (ts, gen_num) in delta.upsert_branch_timestamps {
                ts_map
                    .entry(ts)
                    .and_modify(|cur| *cur = (*cur).max(gen_num))
                    .or_insert(gen_num);
            }
        }
    }
}
