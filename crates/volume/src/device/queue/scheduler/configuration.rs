use super::{DeviceQueue, IoLimits};
use crate::{Error, Result};
use parking_lot::Mutex;

impl DeviceQueue {
    pub(in crate::device::queue) fn enable(&self, limits: IoLimits) -> Result<()> {
        Self::enable_all(&[self], limits)
    }

    pub(in crate::device::queue) fn enable_all(queues: &[&Self], limits: IoLimits) -> Result<()> {
        // All limit writers share this lock. I/O submission only reads the OnceLocks.
        static CONFIGURATION: Mutex<()> = Mutex::new(());
        let _configuration = CONFIGURATION.lock();
        if queues
            .iter()
            .any(|queue| queue.limits().is_some_and(|current| current != limits))
        {
            return Err(Error::Conflict(
                "incompatible limits on a shared device queue".into(),
            ));
        }
        for queue in queues {
            queue.limits.get_or_init(|| limits);
        }
        Ok(())
    }
}
