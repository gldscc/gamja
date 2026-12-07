//! Typed `:7000` `ShieldRpcHandler` exposing shield status, policy, quarantine, events, and WORM RPCs.

use super::super::shield::AgentShieldRuntime;
use model::Result;
use std::sync::Arc;
use transport::{ShieldRpcHandler, ShieldRpcReq, ShieldRpcResp};

/// Typed `:7000` handler replacing `__gamja_shield` `StateStore` tunnel.
pub struct AgentShieldRpc {
    pub(super) runtime: Arc<AgentShieldRuntime>,
}

impl AgentShieldRpc {
    pub fn new(runtime: Arc<AgentShieldRuntime>) -> Self {
        Self { runtime }
    }
}

impl ShieldRpcHandler for AgentShieldRpc {
    fn handle(&self, req: ShieldRpcReq) -> Result<ShieldRpcResp> {
        match req {
            ShieldRpcReq::Status => Ok(ShieldRpcResp::Status(self.runtime.status_reply())),
            ShieldRpcReq::GetPolicy => Ok(ShieldRpcResp::Policy(self.runtime.detector().policy())),
            ShieldRpcReq::ListQuarantine => Ok(ShieldRpcResp::QuarantineList(
                self.runtime.quarantine().list(),
            )),
            ShieldRpcReq::ListEvents => Ok(ShieldRpcResp::Events(self.runtime.recent_events())),
            ShieldRpcReq::RecordEvent(event) => {
                self.runtime.record_external_event(event)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::UpdatePolicy(policy) => {
                self.runtime.detector().update_policy(policy)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::Quarantine(record) => {
                self.runtime.quarantine().quarantine(record)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::Unquarantine { principal_id } => {
                let _ = self.runtime.quarantine().unquarantine(&principal_id);
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::ReplaceQuarantineList(records) => {
                self.runtime.quarantine().replace_list(records)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::WormSeal(seal) => {
                self.handle_worm_seal(&seal)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::WormRestore(restore) => {
                self.handle_worm_restore(&restore)?;
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::WormDelete { lock_id } => {
                self.handle_worm_delete(&lock_id)?;
                Ok(ShieldRpcResp::Unit)
            }
        }
    }
}
