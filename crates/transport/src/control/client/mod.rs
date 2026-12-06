//! Multi-seed `gamja-controller:7443` mTLS client with leader redirect & quorum failover.

mod delivery;
mod enroll;
mod rpc;

pub use rpc::ConsensusPeerClient;

use super::types::{
    ErasureStatusReply, LivenessDeltaReply, Owner, Placement, PlacementPolicyGetRequest,
    PromotionAuditReply, PromotionAuditRequest, TreePositionReply, TreePositionRequest,
};
use crate::rpc::http_ctrl::HttpCtrlClient;
use contracts::{
    controller::{
        AdminOpReply, AdminOpRequest, AggregatedLivenessReport, AuditListReply, AuditListRequest,
        ClusterSnapshot, DiscoverReply, DiscoverRequest, DrainNodeReply, DrainNodeRequest,
        ForceRecoverReply, ForceRecoverRequest, HeartbeatReply, HeartbeatRequest, IssuedJoinToken,
        JoinTokenSpec, JoinTokenSummary, PlacementPolicyRecord, RevokeJoinTokenRequest,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest, validate_node_id,
    },
    events::CloudEvent,
};
use model::Result;
use parking_lot::RwLock;
use std::{sync::Arc, time::Duration};

pub(super) const MAX_CTRL_REPLY_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct ControllerClientInner {
    pub(super) seeds: Vec<String>,
    pub(super) preferred_leader: Option<String>,
    pub(super) http: HttpCtrlClient,
    pub(super) spiffe_uri: Option<String>,
    pub(super) timeout: Duration,
}

/// Thread-safe, multi-seed mTLS client for `gamja-controller:7443`.
///
/// Follows HTTP `421` [`contracts::controller::LeaderRedirect`] hints and fails over across the
/// configured controller seeds. Mutations move to another seed only after a definite
/// non-delivery; an attempt that may have been applied returns
/// [`model::Error::OutcomeUnknown`] instead of being replayed (see `delivery`).
#[derive(Clone)]
pub struct ControllerClient {
    pub(super) inner: Arc<RwLock<ControllerClientInner>>,
}

impl ControllerClient {
    pub fn discover(&self, request: &DiscoverRequest) -> Result<DiscoverReply> {
        request.validate()?;
        let extra = Duration::from_millis(request.wait_timeout_ms.saturating_add(5_000));
        self.query_json("/v1/ctrl/discover", request, Some(extra))
    }

    pub fn heartbeat(&self, request: &HeartbeatRequest) -> Result<HeartbeatReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/heartbeat", request, None)
    }

    pub fn cluster_snapshot(&self) -> Result<ClusterSnapshot> {
        self.query_json("/v1/ctrl/cluster/snapshot", &serde_json::json!({}), None)
    }

    pub fn issue_join_token(&self, spec: &JoinTokenSpec) -> Result<IssuedJoinToken> {
        spec.validate()?;
        self.post_json("/v1/ctrl/tokens/issue", spec, None)
    }

    pub fn issue_join_token_with_request_id(
        &self,
        spec: &JoinTokenSpec,
        request_id: &str,
    ) -> Result<IssuedJoinToken> {
        spec.validate()?;
        self.post_json_with_request_id("/v1/ctrl/tokens/issue", spec, request_id, None)
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        self.query_json("/v1/ctrl/tokens/list", &serde_json::json!({}), None)
    }

    pub fn revoke_join_token(&self, token_id: [u8; 16]) -> Result<()> {
        let req = RevokeJoinTokenRequest { token_id };
        req.validate()?;
        let _: serde_json::Value = self.post_json("/v1/ctrl/tokens/revoke", &req, None)?;
        Ok(())
    }

    pub fn list_audit(&self, request: &AuditListRequest) -> Result<AuditListReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/audit", request, None)
    }

    pub fn admin_execute(&self, request: &AdminOpRequest) -> Result<AdminOpReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/execute",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn force_recover(&self, request: &ForceRecoverRequest) -> Result<ForceRecoverReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/force-recover",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn register_owner(&self, owner: &Owner) -> Result<()> {
        owner.validate()?;
        let _: serde_json::Value = self.post_json("/v1/owners", owner, None)?;
        Ok(())
    }

    pub fn create_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let _: serde_json::Value = self.post_json("/v1/placements", placement, None)?;
        Ok(())
    }

    pub fn authorize_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let _: serde_json::Value = self.query_json("/v1/authorize", placement, None)?;
        Ok(())
    }

    pub fn watch_topology_delta(
        &self,
        request: &WatchTopologyDeltaRequest,
    ) -> Result<WatchTopologyDeltaReply> {
        request.validate()?;
        let extra = Duration::from_millis(request.wait_timeout_ms.saturating_add(5_000));
        self.query_json("/v1/ctrl/watch-delta", request, Some(extra))
    }

    pub fn report_liveness_delta(
        &self,
        request: &AggregatedLivenessReport,
    ) -> Result<LivenessDeltaReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/liveness-delta", request, None)
    }

    pub fn advance_drain(&self, request: &DrainNodeRequest) -> Result<DrainNodeReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/drain", request, Some(Duration::from_secs(30)))
    }

    pub fn get_erasure_status(&self) -> Result<ErasureStatusReply> {
        self.query_json("/v1/ctrl/erasure-status", &serde_json::json!({}), None)
    }

    pub fn upsert_placement_policy(
        &self,
        policy: &PlacementPolicyRecord,
    ) -> Result<PlacementPolicyRecord> {
        policy.validate()?;
        self.post_json("/v1/ctrl/placement-policy", policy, None)
    }

    pub fn get_placement_policy(&self, policy_id: Option<&str>) -> Result<PlacementPolicyRecord> {
        let req = PlacementPolicyGetRequest {
            policy_id: policy_id.map(str::to_owned),
        };
        self.query_json("/v1/ctrl/placement-policy/get", &req, None)
    }

    pub fn report_promotion_audit(
        &self,
        request: &PromotionAuditRequest,
    ) -> Result<PromotionAuditReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/promotion-audit", request, None)
    }

    pub fn tree_position(&self, node_id: Option<&str>) -> Result<TreePositionReply> {
        if let Some(id) = node_id {
            validate_node_id(id)?;
        }
        let req = TreePositionRequest {
            node_id: node_id.map(str::to_owned),
        };
        self.query_json("/v1/ctrl/tree-position", &req, None)
    }

    pub fn list_events(&self) -> Result<Vec<CloudEvent>> {
        self.query_json("/v1/ctrl/events", &serde_json::json!({}), None)
    }
}
