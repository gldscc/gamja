use super::{Inner, LOCK_LEVEL_GROUP, Permit, Value};
use crate::{
    Address, Error, Result,
    budget::{Lease, WriteCost},
    device::{FaultInjection, Group},
    tree::Tree,
};
use model::OrderedMutexGuard;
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
    group: OrderedMutexGuard<'a, LOCK_LEVEL_GROUP, Group>,
    inner: &'a Inner,
    tree: Tree,
    overlay: overlay::Overlay,
    operations: usize,
    logical_bytes: usize,
    appended_bytes: usize,
    dirty: bool,
    failed: bool,
    closed: bool,
    _working: Lease,
    _permit: Permit,
}

impl Transaction<'_> {
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.inner, store.inner.as_ref())
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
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
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let limit = self.limits().write_limit();
        let used = self.write_cost();
        let remaining = WriteCost {
            operations: limit.operations - used.operations,
            bytes: limit.bytes - used.bytes,
        };
        if let Err(error) = (WriteCost {
            operations: 1,
            bytes,
        })
        .check(remaining)
        {
            self.failed = true;
            return Err(error);
        }
        self.operations += 1;
        self.logical_bytes += bytes;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Committed base root; deferred metadata receives its new physical root only during commit.
    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }
    pub fn generation(&self) -> u64 {
        self.group.generation()
    }
    /// Check for modifications, including deletions, in this writer's overlay.
    pub fn has_pending_prefix(&self, prefix: &[u8]) -> bool {
        self.overlay.has_prefix(prefix)
    }

    /// Conservative O(1) prefix existence check against this writer's overlay and committed filter.
    pub fn may_contain_prefix(&self, prefix: &[u8]) -> bool {
        if self.overlay.has_prefix(prefix) {
            return true;
        }
        let filter = self.inner.reads.filter_state.lock();
        if prefix.is_empty() {
            return !filter.is_empty();
        }
        filter.may_contain_prefix(prefix)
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
