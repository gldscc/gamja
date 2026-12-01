//! Agent observability, node lifecycle, and operator control-plane RPC contracts.
//!
//! Shared by `gamja-agent` (`/v1/agent/*`), `gamja-controller`, `gamja-console`,
//! `crates/dashboard`, and the `gamja` CLI. Pure POD types + `AgentAdmin` trait.

mod commands;
mod port;
mod telemetry;
#[cfg(test)]
mod tests;

pub use commands::{
    CapacityAnalysisDto, DeviceOpOutcome, DeviceOpRequest, MAX_AGENT_REASON_BYTES,
    MAX_ONLINE_GC_TIMEOUT_MS, MAX_STEP_DOWN_TIMEOUT_MS, NodeStateRequest, OnlineGcReport,
    OnlineGcRequest, PromotePeer, PromoteTermReply, PromoteTermRequest, SealSegmentReport,
    SealSegmentRequest, StepDownReply, StepDownRequest,
};
pub use port::AgentAdmin;
pub(crate) use telemetry::latency_histogram_serde;
pub use telemetry::{
    AgentStatus, AgentTelemetry, DeviceTelemetry, DiskGcStats, ElasticMemoryStats,
    IoTelemetryCounters, MaintenanceKind, NodeState, StoreActivity,
};
