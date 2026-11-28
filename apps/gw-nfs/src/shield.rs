#![forbid(unsafe_code)]
//! Fast-path principal quarantine enforcement & `__gamja_shield` sync for `gamja-gw-nfs`.

pub use contracts::QuarantineSet;
use contracts::{StateStore, security_shield::QuarantinedPrincipal};
use model::{Error, Result};

const SHIELD_STATE_NS: &str = "__gamja_shield";

pub(crate) fn sync_quarantine_from_agent(
    pool: &transport::AgentPool,
    quarantine: &QuarantineSet,
) -> Result<()> {
    let store = pool.pooled_state(SHIELD_STATE_NS)?;
    let Some(bytes) = store.load("quarantine_list")? else {
        return Ok(());
    };
    let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON from agent"))?;
    quarantine.replace_list(records)
}
