//! `__gamja_shield` `StateStore` adapter exposing shield policy, quarantine, events, and WORM RPCs.

use super::super::shield::AgentShieldRuntime;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    events::CloudEvent,
    security_shield::{
        QuarantinedPrincipal, ShieldPolicy, WORM_DELETE_PREFIX, WORM_RESTORE_KEY, WORM_SEAL_KEY,
    },
    state::RecordVisit,
};
use model::{Error, Result};
use std::sync::Arc;

/// [`StateStore`] adapter exposing `__gamja_shield` over `:7000` for gateways and ops.
pub struct ShieldStateHandler {
    pub(super) runtime: Arc<AgentShieldRuntime>,
}

impl ShieldStateHandler {
    pub fn new(runtime: Arc<AgentShieldRuntime>) -> Self {
        Self { runtime }
    }
}

impl StateStore for ShieldStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        match key {
            "status" => {
                let raw =
                    serde_json::to_vec(&self.runtime.status_reply()).map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "policy" => {
                let raw = serde_json::to_vec(&self.runtime.detector().policy())
                    .map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "quarantine_list" => {
                let raw = serde_json::to_vec(&self.runtime.quarantine().list())
                    .map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            "events" => {
                let raw =
                    serde_json::to_vec(&self.runtime.recent_events()).map_err(Error::backend)?;
                Ok(Some(StateValue::from(raw)))
            }
            _ => Ok(None),
        }
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            "policy" => {
                let policy: ShieldPolicy = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ShieldPolicy JSON".into()))?;
                self.runtime.detector().update_policy(policy)
            }
            "quarantine_list" => {
                let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON".into()))?;
                self.runtime.quarantine().replace_list(records)
            }
            "quarantine" => {
                let record: QuarantinedPrincipal = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid QuarantinedPrincipal JSON".into())
                })?;
                self.runtime.quarantine().quarantine(record)
            }
            "event" => {
                let event = CloudEvent::from_json_bytes(bytes)?;
                self.runtime.record_external_event(event)
            }
            WORM_SEAL_KEY => self.handle_worm_seal(bytes),
            WORM_RESTORE_KEY => self.handle_worm_restore(bytes),
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_shield key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(principal) = key.strip_prefix("quarantine/") {
            let _ = self.runtime.quarantine().unquarantine(principal);
            return Ok(());
        }
        if let Some(lock_id) = key.strip_prefix(WORM_DELETE_PREFIX) {
            return self.handle_worm_delete(lock_id);
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_shield remove key".into(),
        ))
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        let keys = self
            .runtime
            .quarantine()
            .list()
            .into_iter()
            .map(|r| format!("quarantine/{}", r.target.principal_id))
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_shield".into(),
        ))
    }
}
