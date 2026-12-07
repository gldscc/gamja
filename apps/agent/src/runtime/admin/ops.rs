use super::AgentAdminService;
use crate::runtime::microstore_routing::MicroStoreTableRouter;
use arc_swap::ArcSwapOption;
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    replication::{ReconcileReport, ReplicationStatus},
    table::TableTelemetrySummary,
};
use model::Result;
use std::sync::Arc;
use transport::RpcMetrics;

/// Decorator around [`AgentAdminService`] that enriches authenticated `/v1/agent/telemetry`
/// responses with live [`TableTelemetrySummary`] from [`MicroStoreTableRouter`] and `:7000` [`RpcMetrics`].
pub(in crate::runtime) struct TableTelemetryAgentAdmin {
    inner: Arc<AgentAdminService>,
    table_router: Arc<MicroStoreTableRouter>,
    rpc_metrics: ArcSwapOption<RpcMetrics>,
}

impl TableTelemetryAgentAdmin {
    pub(in crate::runtime) fn new(
        inner: Arc<AgentAdminService>,
        table_router: Arc<MicroStoreTableRouter>,
    ) -> Self {
        Self {
            inner,
            table_router,
            rpc_metrics: ArcSwapOption::empty(),
        }
    }

    pub(in crate::runtime) fn attach_rpc_metrics(&self, rpc_metrics: Arc<RpcMetrics>) {
        self.rpc_metrics.store(Some(rpc_metrics));
    }
}

impl AgentAdmin for TableTelemetryAgentAdmin {
    fn status(&self) -> Result<AgentStatus> {
        self.inner.status()
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        let mut telemetry = self.inner.telemetry()?;
        let rpc_table = self
            .rpc_metrics
            .load()
            .as_deref()
            .map_or_else(TableTelemetrySummary::default, RpcMetrics::table_snapshot);
        telemetry.table = Some(self.table_router.telemetry_snapshot(rpc_table));
        Ok(telemetry)
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.inner.replication_status()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.inner.trigger_online_gc(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.inner.trigger_reconcile()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        self.inner.set_node_state(request)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.inner.planned_step_down(request)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.inner.promote_term(request)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.inner.seal_segment(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.inner.analyze_capacity()
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.inner.device_op(request)
    }
}
