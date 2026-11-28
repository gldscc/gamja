use super::{
    ControllerStore,
    commands::{StoredExternalAuthConfig, StoredHookConfig},
};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply},
    branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus},
    events::{HookConfig, HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, ExternalAuthConfig, IlmPolicy, SnapshotSchedule, TenantQuota},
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

    pub fn list_hooks_internal(&self) -> Result<Vec<Arc<StoredHookConfig>>> {
        Ok(self.snapshot.load().ops.hooks.values().cloned().collect())
    }

    pub fn get_hook_internal(&self, hook_id: &str) -> Result<Option<Arc<StoredHookConfig>>> {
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

    pub fn list_branches_arc(&self, scope: Option<&BranchScope>) -> Result<Vec<Arc<BranchRef>>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .branches
            .values()
            .filter(|b| scope.is_none_or(|wanted| &b.scope == wanted))
            .cloned()
            .collect())
    }

    pub fn resolve_branch_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        let snap = self.snapshot.load();
        let current_rev = snap.topology.meta.revision;
        match as_of {
            AsOfPoint::Latest => Ok(current_rev),
            AsOfPoint::Generation(g) => {
                if g > current_rev {
                    Err(Error::NotFound)
                } else {
                    Ok(g)
                }
            }
            AsOfPoint::TimestampMs(ts) => snap
                .ops
                .branch_timestamps
                .range(..=ts)
                .next_back()
                .map(|(_, gen_num)| *gen_num)
                .ok_or(Error::NotFound),
        }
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

    pub fn list_projections_arc(&self) -> Result<Vec<Arc<ProjectionRef>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .projections
            .values()
            .cloned()
            .collect())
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

    pub fn list_autorag_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .autorag_policies
            .values()
            .map(|p| p.masked())
            .collect())
    }

    pub fn get_autorag_policy(&self, policy_id: &str) -> Result<AutoRagPolicy> {
        self.snapshot
            .load()
            .ops
            .autorag_policies
            .get(policy_id)
            .map(|p| p.masked())
            .ok_or(Error::NotFound)
    }

    pub fn get_autorag_stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        Ok(self
            .snapshot
            .load()
            .ops
            .autorag_stats
            .get(policy_id)
            .map(|s| (**s).clone())
            .unwrap_or_else(|| AutoRagStats {
                policy_id: policy_id.to_owned(),
                ..AutoRagStats::default()
            }))
    }

    pub fn list_autorag_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .autorag_dlq
            .values()
            .filter(|e| policy_id.is_none_or(|pid| e.policy_id == pid))
            .map(|e| (**e).clone())
            .collect())
    }

    pub fn get_autorag_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        let snap = self.snapshot.load();
        let policy = snap
            .ops
            .autorag_policies
            .get(policy_id)
            .map(|p| p.masked())
            .ok_or(Error::NotFound)?;
        let stats = snap
            .ops
            .autorag_stats
            .get(policy_id)
            .map(|s| (**s).clone())
            .unwrap_or_else(|| AutoRagStats {
                policy_id: policy_id.to_owned(),
                ..AutoRagStats::default()
            });
        let dlq_entries = snap
            .ops
            .autorag_dlq
            .values()
            .filter(|e| e.policy_id == policy_id)
            .map(|e| (**e).clone())
            .collect();
        Ok(AutoRagStatusReply {
            policy,
            stats,
            dlq_entries,
        })
    }

    pub fn list_autorag_statuses(&self) -> Result<Vec<AutoRagStatusReply>> {
        let snap = self.snapshot.load();
        let mut out = Vec::with_capacity(snap.ops.autorag_policies.len());
        for policy in snap.ops.autorag_policies.values() {
            let stats = snap
                .ops
                .autorag_stats
                .get(policy.policy_id.as_str())
                .map(|s| (**s).clone())
                .unwrap_or_else(|| AutoRagStats {
                    policy_id: policy.policy_id.clone(),
                    ..AutoRagStats::default()
                });
            let dlq_entries = snap
                .ops
                .autorag_dlq
                .values()
                .filter(|e| e.policy_id == policy.policy_id)
                .map(|e| (**e).clone())
                .collect();
            out.push(AutoRagStatusReply {
                policy: policy.masked(),
                stats,
                dlq_entries,
            });
        }
        Ok(out)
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

    pub fn list_worm_locks(&self) -> Vec<Arc<WormLockRecord>> {
        self.snapshot
            .load()
            .security
            .worm_locks
            .values()
            .cloned()
            .collect()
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

    pub fn list_quarantined_principals(&self) -> Vec<Arc<QuarantinedPrincipal>> {
        self.snapshot
            .load()
            .security
            .quarantined_principals
            .values()
            .cloned()
            .collect()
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
