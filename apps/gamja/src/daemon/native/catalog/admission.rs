use model::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
const CLOSED: usize = usize::MAX;
#[derive(Default)]
pub(super) struct Gate(Arc<AtomicUsize>);
pub(super) struct Lease(Arc<AtomicUsize>);
pub(super) struct Closed(Arc<AtomicUsize>);
impl Gate {
    pub fn enter(&self) -> Result<Lease> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n >= CLOSED - 1 { None } else { Some(n + 1) }
            })
            .map_err(|_| Error::Conflict("container is closing".into()))?;
        Ok(Lease(self.0.clone()))
    }
    pub fn close(&self) -> Result<Closed> {
        self.0
            .compare_exchange(0, CLOSED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                Error::Conflict("container has active requests; retry when idle".into())
            })?;
        Ok(Closed(self.0.clone()))
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
impl Drop for Closed {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}
