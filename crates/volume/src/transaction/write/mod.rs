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

pub(super) use admission::KvPageBudget;
pub use writer::AppendedPageBudgetExceeded;

/// RAII resource guard bound to an uncommitted KV transaction's commit boundary.
///
/// The guard stays armed until [`CommitGuard::disarm`] is invoked after the authoritative
/// KV commit succeeds (or returns `Error::OutcomeUnknown`). If the transaction is aborted,
/// fails to commit, or is dropped before committing, the guard is dropped while still armed
/// so it releases staged external resources (such as `SlabPort` extents).
pub trait CommitGuard: Send {
    fn disarm(&mut self);
}

/// Ordered collection of [`CommitGuard`]s owned by a KV write transaction.
///
/// Must be declared as the **last** field of the owning transaction struct so that on
/// rollback/drop, transaction locks and writer permits are released before any guard's
/// `Drop` performs external rollback I/O.
#[derive(Default)]
pub struct CommitGuards(Vec<Box<dyn CommitGuard>>);

impl CommitGuards {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, guard: Box<dyn CommitGuard>) {
        self.0.push(guard);
    }

    /// Disarm every attached guard and release the list without triggering rollback.
    pub fn disarm_all(&mut self) {
        for guard in &mut self.0 {
            guard.disarm();
        }
        self.0.clear();
    }
}

impl Drop for CommitGuards {
    fn drop(&mut self) {
        while let Some(guard) = self.0.pop() {
            drop(guard);
        }
    }
}

/// Trusted bounded metadata operations. Never wait for client input while holding this writer.
pub struct Transaction<'a> {
    group: OrderedMutexGuard<'a, LOCK_LEVEL_GROUP, Group>,
    inner: &'a Inner,
    tree: Tree,
    overlay: overlay::Overlay,
    operations: usize,
    logical_bytes: usize,
    reserved: WriteCost,
    appended_bytes: usize,
    dirty: bool,
    failed: bool,
    closed: bool,
    _working: Lease,
    _permit: Permit,
    /// Must remain the last field so rollback guards drop after `group` and `_permit`.
    commit_guards: CommitGuards,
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
            operations: limit.operations.saturating_sub(used.operations),
            bytes: limit.bytes.saturating_sub(used.bytes),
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
        self.operations.saturating_add(self.reserved.operations)
    }
    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations.saturating_add(self.reserved.operations),
            bytes: self.logical_bytes.saturating_add(self.reserved.bytes),
        }
    }
    /// Reserve write-budget headroom for internal tail work (such as journal override
    /// retirement) so caller-side budget checks and `run()` enforcement account for it.
    pub(crate) fn set_reserved_write_cost(&mut self, reserved: WriteCost) {
        self.reserved = reserved;
    }
    pub fn appended_bytes(&self) -> usize {
        self.appended_bytes
    }

    /// Attach an armed external-resource rollback guard to this transaction's commit boundary.
    pub fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        self.commit_guards.push(guard);
    }

    /// Deterministic recovery-test hook, matching the underlying Group's fault interface.
    pub fn inject_fault(&mut self, fault: Option<FaultInjection>) -> Result<()> {
        self.group.inject_fault(fault)
    }
}
