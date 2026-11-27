//! Live `gamja-agent` node runtime: `:7000` mTLS multiplex, `AgentAdmin`, `:9090` metrics,
//! controller 5s heartbeat loop, live `ServerHandle::reload_tls`, and clean shutdown drain.

mod admin;
mod maintenance;
mod node;
mod start;
mod telemetry_engine;
mod tree;
mod workers;

pub use admin::AgentAdminService;
pub use maintenance::{ActiveMaintenanceTracker, MaintenanceGuard};
pub use node::AgentNode;
pub use telemetry_engine::{AgentTelemetryEngine, resolve_telemetry_state_dir};
pub use tree::{HeartbeatTarget, TreeSyncState};

use model::{Error, Result};

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
