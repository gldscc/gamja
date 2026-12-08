#![forbid(unsafe_code)]
//! Scoped node-wide [`super::MemoryBudget`] binding so every `Store` opened for a
//! `MicroStoreRouter` shares one `1.0x limits.memory_bytes` budget pool.

use super::{Limits, MemoryBudget};
use crate::{Error, Result};
use std::{cell::RefCell, sync::Arc};

thread_local! {
    static ACTIVE_SHARED_BUDGET: RefCell<Option<Arc<MemoryBudget>>> = const { RefCell::new(None) };
}

struct SharedBudgetResetGuard {
    previous: Option<Arc<MemoryBudget>>,
}

impl Drop for SharedBudgetResetGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ACTIVE_SHARED_BUDGET.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

/// Bind `budget` as the shared [`MemoryBudget`] for all `Store`s opened on the current thread
/// during `f`, restoring any previous binding on return or unwind.
pub fn with_shared_budget<T>(budget: &Arc<MemoryBudget>, f: impl FnOnce() -> T) -> T {
    let previous = ACTIVE_SHARED_BUDGET.with(|slot| slot.borrow_mut().replace(Arc::clone(budget)));
    let _guard = SharedBudgetResetGuard { previous };
    f()
}

pub(super) fn try_clone_scoped_budget(limits: &Limits) -> Result<Option<MemoryBudget>> {
    let active = ACTIVE_SHARED_BUDGET.with(|slot| slot.borrow().clone());
    let Some(shared) = active else {
        return Ok(None);
    };
    if shared.limits() != limits {
        return Err(Error::InvalidArgument(
            "shared MemoryBudget limits do not match requested Store limits".into(),
        ));
    }
    Ok(Some((*shared).clone()))
}
