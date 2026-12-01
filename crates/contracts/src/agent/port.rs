//! Synchronous agent observability and operator-admin RPC port (`/v1/agent/*`).

use super::{
    AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome, DeviceOpRequest, NodeState,
    NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply, PromoteTermRequest,
    SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest,
};
use crate::replication::{ReconcileReport, ReplicationStatus};
use model::Result;
use std::sync::Arc;

/// Synchronous agent observability and operator-admin RPC port (`/v1/agent/*`).
pub trait AgentAdmin: Send + Sync {
    fn status(&self) -> Result<AgentStatus>;
    fn telemetry(&self) -> Result<AgentTelemetry>;
    fn replication_status(&self) -> Result<Option<ReplicationStatus>>;
    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport>;
    fn trigger_reconcile(&self) -> Result<ReconcileReport>;
    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState>;
    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply>;
    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply>;
    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport>;
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto>;
    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome>;
}

impl<T: AgentAdmin + ?Sized> AgentAdmin for Arc<T> {
    fn status(&self) -> Result<AgentStatus> {
        (**self).status()
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        (**self).telemetry()
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        (**self).replication_status()
    }
    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        (**self).trigger_online_gc(request)
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        (**self).trigger_reconcile()
    }
    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        (**self).set_node_state(request)
    }
    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        (**self).planned_step_down(request)
    }
    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        (**self).promote_term(request)
    }
    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        (**self).seal_segment(request)
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        (**self).analyze_capacity()
    }
    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        (**self).device_op(request)
    }
}
