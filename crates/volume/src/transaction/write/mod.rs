use super::{Inner, Permit, Value};
use crate::{
    Address, Error, Result,
    budget::Lease,
    device::{FaultInjection, Group},
    tree::Tree,
};
use std::sync::MutexGuard;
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
    _working: Lease,
    _permit: Permit,
}
impl Transaction<'_> {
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
            return Err(Error::Conflict(
                "raw transaction is already failed".to_owned(),
            ));
        }
        if self.operations >= self.inner.budget.limits().max_write_operations
            || self
                .logical_bytes
                .checked_add(bytes)
                .is_none_or(|bytes| bytes > self.inner.budget.limits().max_write_bytes)
        {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "raw write batch exceeds operation/byte limits".to_owned(),
            ));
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
    pub fn operations(&self) -> usize {
        self.operations
    }
    pub fn appended_bytes(&self) -> usize {
        self.appended_bytes
    }

    /// Deterministic recovery-test hook, matching the underlying Group's fault interface.
    pub fn inject_fault(&mut self, fault: Option<FaultInjection>) -> Result<()> {
        self.group.inject_fault(fault)
    }
}
