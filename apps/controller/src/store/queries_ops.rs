use super::{ControllerStore, commands::StoredExternalAuthConfig};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    events::{HookConfig, HookDlqEntry, HookUpsertRequest, OutboxEventRecord},
    ops::{
        ClusterFeatureGate, ExternalAuthConfig, ExternalAuthRuntimeConfig, IlmPolicy,
        SnapshotSchedule, TenantQuota,
    },
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply, WormLockRecord},
    unified_view::{ProjectionId, ProjectionRef},
};
use model::{Error, Result};
use std::sync::Arc;
use transport::control::{RebalanceThrottleRecord, RuntimeLimitsReply, ScrubIopsLimitRecord};

impl ControllerStore {
    pub fn subscribe_outbox(&self) -> tokio::sync::broadcast::Receiver<OutboxEventRecord> {
        self.outbox_tx.subscribe()
    }

    /// Return the Raft-persisted monotonic webhook outbox dispatch cursor.
    pub fn outbox_dispatch_cursor(&self) -> u64 {
        self.snapshot.load().topology.meta.outbox_dispatch_cursor
    }

    /// Return `true` if at least one enabled webhook is configured in the replicated store.
    pub fn has_enabled_hooks(&self) -> bool {
        self.snapshot.load().ops.hooks.values().any(|h| h.enabled)
    }

    pub fn list_outbox_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<Arc<OutboxEventRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    pub fn replay_outbox_events(
        &self,
        from_seq: u64,
        to_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Arc<OutboxEventRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .outbox
            .iter()
            .filter(|rec| rec.seq >= from_seq && to_seq.is_none_or(|max_seq| rec.seq <= max_seq))
            .take(limit)
            .cloned()
            .collect())
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .hooks
            .values()
            .map(|h| h.to_masked_config())
            .collect())
    }

    pub fn list_hooks_internal(&self) -> Result<Vec<Arc<HookUpsertRequest>>> {
        Ok(self.snapshot.load().ops.hooks.values().cloned().collect())
    }

    pub fn get_hook_internal(&self, hook_id: &str) -> Result<Option<Arc<HookUpsertRequest>>> {
        Ok(self.snapshot.load().ops.hooks.get(hook_id).cloned())
    }

    pub fn list_hook_dlq(&self) -> Result<Vec<Arc<HookDlqEntry>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .hook_dlq
            .values()
            .cloned()
            .collect())
    }

    pub fn get_hook_dlq(&self, entry_id: &str) -> Result<Option<Arc<HookDlqEntry>>> {
        Ok(self.snapshot.load().ops.hook_dlq.get(entry_id).cloned())
    }

    pub fn list_tenant_quotas(&self) -> Result<Vec<Arc<TenantQuota>>> {
        Ok(self.snapshot.load().ops.quotas.values().cloned().collect())
    }

    pub fn list_ilm_policies(&self) -> Result<Vec<Arc<IlmPolicy>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .ilm_policies
            .values()
            .cloned()
            .collect())
    }

    pub fn list_snapshot_schedules(&self) -> Result<Vec<Arc<SnapshotSchedule>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .snapshot_schedules
            .values()
            .cloned()
            .collect())
    }

    pub fn feature_gate(&self) -> Arc<ClusterFeatureGate> {
        Arc::clone(&self.snapshot.load().topology.feature_gate)
    }

    pub fn external_auth_internal(&self) -> Arc<StoredExternalAuthConfig> {
        Arc::clone(&self.snapshot.load().security.external_auth)
    }

    pub fn external_auth_config(&self) -> ExternalAuthConfig {
        self.snapshot
            .load()
            .security
            .external_auth
            .to_masked_config()
    }

    pub fn external_auth_runtime_config(&self) -> ExternalAuthRuntimeConfig {
        self.snapshot
            .load()
            .security
            .external_auth
            .to_runtime_config()
    }

    pub fn get_branch_arc(&self, branch_id: &BranchId) -> Result<Arc<BranchRef>> {
        let snap = self.snapshot.load();
        if branch_id.is_main() {
            return Ok(Arc::new(BranchRef {
                branch_id: BranchId::main(),
                parent_branch: None,
                scope: BranchScope::Namespace("main".into()),
                base_generation: snap.topology.meta.revision,
                base_timestamp_ms: 0,
                created_at_ms: 0,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            }));
        }
        snap.ops
            .branches
            .get(branch_id.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.get_branch_arc(branch_id).map(|b| (*b).clone())
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .branches
            .values()
            .filter(|b| scope.is_none_or(|wanted| &b.scope == wanted))
            .map(|b| (**b).clone())
            .collect())
    }

    pub fn get_projection_arc(&self, projection_id: &ProjectionId) -> Result<Arc<ProjectionRef>> {
        self.snapshot
            .load()
            .ops
            .projections
            .get(projection_id.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.get_projection_arc(projection_id).map(|p| (*p).clone())
    }

    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .projections
            .values()
            .map(|p| (**p).clone())
            .collect())
    }

    pub fn shield_policy(&self) -> Arc<ShieldPolicy> {
        Arc::clone(&self.snapshot.load().security.shield_policy)
    }

    pub fn get_worm_lock(&self, lock_id: &str) -> Result<Arc<WormLockRecord>> {
        self.snapshot
            .load()
            .security
            .worm_locks
            .get(lock_id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn get_quarantined_principal(
        &self,
        principal_id: &str,
    ) -> Option<Arc<QuarantinedPrincipal>> {
        self.snapshot
            .load()
            .security
            .quarantined_principals
            .get(principal_id)
            .cloned()
    }

    pub fn shield_status(&self) -> ShieldStatusReply {
        let snap = self.snapshot.load();
        ShieldStatusReply {
            policy: (*snap.security.shield_policy).clone(),
            active_worm_locks: snap
                .security
                .worm_locks
                .values()
                .map(|l| (**l).clone())
                .collect(),
            quarantined_principals: snap
                .security
                .quarantined_principals
                .values()
                .map(|q| (**q).clone())
                .collect(),
            suspected_alerts_total: snap.security.shield_suspected_alerts_total,
        }
    }

    pub fn get_scrub_iops_limit(&self, target_node_id: &str) -> Option<Arc<ScrubIopsLimitRecord>> {
        self.snapshot
            .load()
            .ops
            .scrub_iops_limits
            .get(target_node_id)
            .cloned()
    }

    pub fn get_rebalance_throttle(&self, target: &str) -> Option<Arc<RebalanceThrottleRecord>> {
        self.snapshot
            .load()
            .ops
            .rebalance_throttles
            .get(target)
            .cloned()
    }

    pub fn runtime_limits(&self) -> RuntimeLimitsReply {
        let snap = self.snapshot.load();
        RuntimeLimitsReply {
            scrub_iops_limits: snap
                .ops
                .scrub_iops_limits
                .values()
                .map(|r| (**r).clone())
                .collect(),
            rebalance_throttles: snap
                .ops
                .rebalance_throttles
                .values()
                .map(|r| (**r).clone())
                .collect(),
        }
    }
}
