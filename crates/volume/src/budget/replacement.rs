//! Allocation replacement accounting shared by caller staging and WAL arenas.

use super::{Budget, MemoryLease};
use crate::Result;

/// A lease able to independently reserve, split and transfer replacement allocations.
pub(crate) trait ReplacementLease: Sized {
    fn reserve_like(&self, bytes: usize) -> Result<Self>;
    fn split(&mut self, bytes: usize) -> Self;
    fn merge(&mut self, other: Self);

    /// Charge the full new allocation while the old allocation is still live.
    /// The replacement must leave the old buffers intact on error and free the
    /// replaced buffers on success before their charge is returned.
    fn replace_allocations(
        &mut self,
        new_bytes: usize,
        released_bytes: usize,
        replace: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let growth = if new_bytes != 0 {
            Some(self.reserve_like(new_bytes)?)
        } else {
            None
        };
        replace()?;
        if released_bytes != 0 {
            drop(self.split(released_bytes));
        }
        if let Some(growth) = growth {
            self.merge(growth);
        }
        Ok(())
    }
}

impl ReplacementLease for MemoryLease {
    fn reserve_like(&self, bytes: usize) -> Result<Self> {
        Budget::reserve_in_state(&self.state, bytes, self.class)
    }

    fn split(&mut self, bytes: usize) -> Self {
        MemoryLease::split(self, bytes)
    }

    fn merge(&mut self, other: Self) {
        MemoryLease::merge(self, other);
    }
}

impl MemoryLease {
    /// Reserve the full new allocation before copying, then release the charge
    /// of the old allocations after replacement frees them. On error, the
    /// replacement must leave the old allocations intact.
    pub fn replace_allocations(
        &mut self,
        new_bytes: usize,
        released_bytes: usize,
        replace: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ReplacementLease::replace_allocations(self, new_bytes, released_bytes, replace)
    }
}
