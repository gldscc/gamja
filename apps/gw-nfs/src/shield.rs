#![forbid(unsafe_code)]
//! Fast-path principal quarantine enforcement & `__gamja_shield` sync for `gamja-gw-nfs`.

use contracts::{StateStore, security_shield::QuarantinedPrincipal};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

const SHIELD_STATE_NS: &str = "__gamja_shield";

/// Fast-path atomic + `RwLock` quarantine set for `gamja-gw-nfs`.
pub struct NfsQuarantineSet {
    has_entries: AtomicBool,
    block_reads: AtomicBool,
    entries: RwLock<BTreeMap<String, QuarantinedPrincipal>>,
}

impl Default for NfsQuarantineSet {
    fn default() -> Self {
        Self {
            has_entries: AtomicBool::new(false),
            block_reads: AtomicBool::new(false),
            entries: RwLock::new(BTreeMap::new()),
        }
    }
}

impl NfsQuarantineSet {
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        if !self.has_entries.load(Ordering::Acquire) {
            return false;
        }
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(principal_id)
    }

    pub fn quarantine(&self, record: QuarantinedPrincipal) -> Result<()> {
        record.validate()?;
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(record.principal_id.clone(), record);
        self.has_entries.store(true, Ordering::Release);
        Ok(())
    }

    pub fn unquarantine(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let removed = guard.remove(principal_id);
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        removed
    }

    pub fn replace_list(&self, records: Vec<QuarantinedPrincipal>) -> Result<()> {
        let mut next = BTreeMap::new();
        for record in records {
            record.validate()?;
            next.insert(record.principal_id.clone(), record);
        }
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        Ok(())
    }

    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        if !self.has_entries.load(Ordering::Acquire) {
            return Vec::new();
        }
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn set_block_reads(&self, block: bool) {
        self.block_reads.store(block, Ordering::Release);
    }

    pub fn blocks_reads(&self) -> bool {
        self.block_reads.load(Ordering::Acquire)
    }
}

pub(crate) fn sync_quarantine_from_agent(
    pool: &transport::AgentPool,
    quarantine: &NfsQuarantineSet,
) -> Result<()> {
    let store = pool.pooled_state(SHIELD_STATE_NS)?;
    let Some(bytes) = store.load("quarantine_list")? else {
        return Ok(());
    };
    let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON from agent"))?;
    quarantine.replace_list(records)
}
