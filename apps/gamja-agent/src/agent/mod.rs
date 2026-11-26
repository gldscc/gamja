//! Live `gamja-agent` node runtime: `:7000` mTLS multiplex, `AgentAdmin`, `:9090` metrics,
//! controller 5s heartbeat loop, live `ServerHandle::reload_tls`, and clean shutdown drain.

mod admin;
mod node;
mod start;
mod workers;

pub use admin::AgentAdminService;
pub use node::AgentNode;

use model::{Error, Result};

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
