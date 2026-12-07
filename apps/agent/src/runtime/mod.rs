//! Live `gamja-agent` node runtime: `:7000` mTLS multiplex, `AgentAdmin`, `:9090` metrics,
//! controller 5s heartbeat loop, live `ServerHandle::reload_tls`, and clean shutdown drain.

mod admin;
mod maintenance;
pub mod microstore_routing;
mod node;
mod projection_state;
pub mod quota;
pub mod shield;
mod shield_service;
mod slab;
mod slab_backend;
mod slab_rpc;
pub mod sqs;
mod start;
mod telemetry;
mod tree;
mod workers;

pub use slab_backend::LocalSlabBackend;

pub use admin::AgentAdminService;
pub use contracts::QuarantineSet;
pub use maintenance::{ActiveMaintenanceTracker, MaintenanceGuard};
pub use node::AgentNode;
pub use projection_state::ProjectionStateHandler;
pub use quota::{AgentQuotaRuntime, QuotaFilesPort, QuotaObjectService, parse_quota_scope};
pub use shield::{
    AgentShieldRuntime, SHIELD_STATE_NS, ShieldEventSink, with_principal as with_shield_principal,
};
pub use shield_service::ShieldStateHandler;
pub use slab::PeerTransport;
pub use slab_rpc::SlabRpcService;
pub use telemetry::{AgentTelemetryEngine, resolve_telemetry_state_dir};
pub use tree::{HeartbeatTarget, TreeSyncState};

use model::{Error, Result};

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
