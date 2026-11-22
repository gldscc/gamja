use super::{Inner, Permit, Value};
use crate::{
    Address, Error, Result,
    budget::{Lease, WriteCost},
    device::{FaultInjection, Group},
    tree::Tree,
};
use std::sync::{
    Arc, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
mod admission;
mod commit;
mod geometry;
mod mutation;
mod overlay;
mod payload;
mod read;
mod writer;

/// Trusted bounded metadata operations. Never wait for client input while holding this writer.
pub struct Transaction<'a> {
    group: MutexGuard<'a, Group>,
    inner: &'a Inner,
    tree: Tree,
    overlay: overlay::Overlay,
    operations: usize,
    logical_bytes: usize,
    appended_bytes: usize,
    dirty: bool,
    failed: bool,
    closed: bool,
    checkpoint: Option<Arc<CheckpointPublication>>,
    _working: Lease,
    _permit: Permit,
}

/// Evidence from the transaction that carries a journal checkpoint cursor.
pub(crate) struct CheckpointPublication {
    committed: AtomicBool,
    _memory: Lease,
}

impl CheckpointPublication {
    pub(crate) fn committed(&self) -> bool {
        self.committed.load(Ordering::Acquire)
    }
}

impl Transaction<'_> {
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.inner, store.inner.as_ref())
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
    }

    pub(crate) fn checkpoint_publication(&mut self) -> Result<Arc<CheckpointPublication>> {
        if let Some(publication) = &self.checkpoint {
            return Ok(publication.clone());
        }
        let memory = self.inner.reserve(
            size_of::<CheckpointPublication>() + 64,
            crate::budget::Class::General,
        )?;
        let publication = Arc::new(CheckpointPublication {
            committed: AtomicBool::new(false),
            _memory: memory,
        });
        self.checkpoint = Some(publication.clone());
        Ok(publication)
    }
    pub fn limits(&self) -> &crate::budget::Limits {
        self.inner.budget.limits()
    }
    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        super::read::retain_value(self.inner, bytes)
    }
    fn run<T>(
        &mut self,
        bytes: usize,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.charge(WriteCost {
            operations: 1,
            bytes,
        })?;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn charge(&mut self, cost: WriteCost) -> Result<()> {
        if self.failed {
            return Err(Error::Conflict(
                "raw transaction is already failed".to_owned(),
            ));
        }
        let limit = self.limits().write_limit();
        let used = self.write_cost();
        let remaining = WriteCost {
            operations: limit.operations - used.operations,
            bytes: limit.bytes - used.bytes,
        };
        if let Err(error) = cost.check(remaining) {
            self.failed = true;
            return Err(error);
        }
        self.operations += cost.operations;
        self.logical_bytes += cost.bytes;
        Ok(())
    }

    /// Charge trusted lookups from the same committed view before using their
    /// decoded results. Any pending metadata edits require normal reads.
    pub fn accept_prepared_lookups(
        &mut self,
        store: &crate::Store,
        generation: u64,
        root: Option<Address>,
        cost: WriteCost,
    ) -> Result<bool> {
        if !self.belongs_to(store)
            || self.generation() != generation
            || self.root() != root
            || self.overlay.len() != 0
        {
            return Ok(false);
        }
        self.charge(cost)?;
        Ok(true)
    }

    /// Committed base root; deferred metadata receives its new physical root only during commit.
    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }
    pub fn generation(&self) -> u64 {
        self.group.generation()
    }
    pub fn operations(&self) -> usize {
        self.operations
    }
    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations,
            bytes: self.logical_bytes,
        }
    }
    pub fn appended_bytes(&self) -> usize {
        self.appended_bytes
    }

    /// Deterministic recovery-test hook, matching the underlying Group's fault interface.
    pub fn inject_fault(&mut self, fault: Option<FaultInjection>) -> Result<()> {
        self.group.inject_fault(fault)
    }
}
