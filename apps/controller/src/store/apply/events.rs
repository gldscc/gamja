//! Strongly typed outbox CloudEvent payloads for `gamja-controller` state mutations.

use contracts::{
    branch::{BranchId, BranchScope, MergeStrategy},
    unified_view::ProjectionId,
};
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct AgentStateChangePayload<'a> {
    pub replica_id: String,
    pub from: &'a str,
    pub to: &'a str,
}

#[derive(Serialize)]
pub(super) struct FailoverCompletedPayload {
    pub group_id: String,
    pub leader_replica: String,
    pub term: u64,
    pub sub_quorum_fail_closed: bool,
}

#[derive(Serialize)]
pub(super) struct ClusterEpochAdvancedPayload<'a> {
    pub epoch: u64,
    pub min_term: u64,
    pub failed_agents: Vec<String>,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PromotionRecordedPayload {
    pub epoch: u64,
    pub promoted_groups: usize,
}

#[derive(Serialize)]
pub(super) struct AgentStateUpdatedPayload<'a> {
    pub replica_id: String,
    pub state: &'a str,
}

#[derive(Serialize)]
pub(super) struct AdminAgentStatePayload<'a> {
    pub replica_id: String,
    pub state: &'a str,
    pub action: &'a str,
}

#[derive(Serialize)]
pub(super) struct AutoRagPolicyUpsertedPayload<'a> {
    pub policy_id: &'a str,
    pub source_bucket: &'a str,
    pub target_table: &'a str,
    pub enabled: bool,
    pub mode: &'static str,
}

#[derive(Serialize)]
pub(super) struct AutoRagPolicyDeletedPayload<'a> {
    pub policy_id: &'a str,
}

#[derive(Serialize)]
pub(super) struct AutoRagDlqReplayedPayload {
    pub replayed_count: usize,
}

#[derive(Serialize)]
pub(super) struct BranchCreatedPayload<'a> {
    pub branch_id: &'a BranchId,
    pub scope: &'a BranchScope,
    pub base_generation: u64,
}

#[derive(Serialize)]
pub(super) struct BranchMergedPayload<'a> {
    pub source_branch: &'a BranchId,
    pub target_branch: &'a BranchId,
    pub strategy: MergeStrategy,
    pub committed_generation: u64,
}

#[derive(Serialize)]
pub(super) struct BranchDeletedPayload<'a> {
    pub branch_id: &'a BranchId,
}

#[derive(Serialize)]
pub(super) struct QuotaUpdatedPayload<'a> {
    pub tenant_id: &'a str,
    pub soft_bytes: u64,
    pub hard_bytes: u64,
    pub max_iops: u64,
    pub max_bandwidth_bps: u64,
    pub warn_at_pct: u8,
}

#[derive(Serialize)]
pub(super) struct ScrubIopsAdjustedPayload<'a> {
    pub target_node_id: &'a str,
    pub iops_limit: u32,
}

#[derive(Serialize)]
pub(super) struct RebalanceThrottleAdjustedPayload<'a> {
    pub target: &'a str,
    pub mbps: u32,
}

#[derive(Serialize)]
pub(super) struct FeatureGateActivatedPayload<'a> {
    pub min_node_version: &'a str,
    pub active_features: &'a [String],
}

#[derive(Serialize)]
pub(super) struct ProjectionCreatedPayload<'a> {
    pub projection_id: &'a ProjectionId,
    pub export_path: &'a str,
    pub source_kind: &'static str,
}

#[derive(Serialize)]
pub(super) struct ProjectionDeletedPayload<'a> {
    pub projection_id: &'a ProjectionId,
}

#[derive(Serialize)]
pub(super) struct ShieldPolicyUpdatedPayload {
    pub enabled: bool,
    pub auto_worm_freeze: bool,
    pub auto_quarantine_principal: bool,
    pub compression_ratio_floor: f64,
    pub min_burst_ops: u32,
    pub min_burst_bytes: u64,
    pub window_secs: u64,
    pub worm_retain_secs: u64,
}

#[derive(Serialize)]
pub(super) struct WormSealedPayload<'a> {
    pub lock_id: &'a str,
    pub scope: &'a str,
    pub snapshot_id: &'a str,
    pub base_generation: u64,
    pub retain_until_ms: u64,
    pub principal_id: &'a str,
}

#[derive(Serialize)]
pub(super) struct WormExpiredPayload<'a> {
    pub lock_id: &'a str,
    pub retain_until_ms: u64,
    pub deleted_at_ms: u64,
}

#[derive(Serialize)]
pub(super) struct WormRestoredPayload<'a> {
    pub lock_id: &'a str,
    pub snapshot_id: &'a str,
    pub target_scope: &'a str,
    pub target_generation: u64,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PrincipalQuarantinedPayload<'a> {
    pub principal_id: &'a str,
    pub incident_id: &'a str,
    pub worm_lock_id: Option<&'a str>,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct PrincipalUnquarantinedPayload<'a> {
    pub principal_id: &'a str,
    pub incident_id: &'a str,
    pub released_at_ms: u64,
}

pub(super) fn encode_event_data<T: Serialize>(payload: &T) -> model::Result<serde_json::Value> {
    serde_json::to_value(payload).map_err(model::Error::backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_outbox_payloads_preserve_expected_wire_fields() {
        let quota_val = encode_event_data(&QuotaUpdatedPayload {
            tenant_id: "acme",
            soft_bytes: 100,
            hard_bytes: 200,
            max_iops: 500,
            max_bandwidth_bps: 1024,
            warn_at_pct: 80,
        })
        .unwrap();
        assert_eq!(quota_val["tenant_id"], "acme");
        assert_eq!(quota_val["soft_bytes"], 100);
        assert_eq!(quota_val["hard_bytes"], 200);
        assert_eq!(quota_val["max_iops"], 500);
        assert_eq!(quota_val["max_bandwidth_bps"], 1024);
        assert_eq!(quota_val["warn_at_pct"], 80);

        let worm_val = encode_event_data(&WormSealedPayload {
            lock_id: "wl-1",
            scope: "bucket/a",
            snapshot_id: "snap-1",
            base_generation: 42,
            retain_until_ms: 9999,
            principal_id: "user-1",
        })
        .unwrap();
        assert_eq!(worm_val["lock_id"], "wl-1");
        assert_eq!(worm_val["scope"], "bucket/a");
        assert_eq!(worm_val["snapshot_id"], "snap-1");
        assert_eq!(worm_val["base_generation"], 42);
        assert_eq!(worm_val["retain_until_ms"], 9999);
        assert_eq!(worm_val["principal_id"], "user-1");

        let gate_val = encode_event_data(&FeatureGateActivatedPayload {
            min_node_version: "0.3.2",
            active_features: &["typed_store".to_owned()],
        })
        .unwrap();
        assert_eq!(gate_val["min_node_version"], "0.3.2");
        assert_eq!(gate_val["active_features"][0], "typed_store");
    }
}
