//! Process-local submission credits shared by handles on an identified backing device.

mod io_file;
mod scheduler;
#[cfg(test)]
mod tests;
mod trace;

pub(crate) use io_file::IoFile;
pub(crate) use scheduler::IoLimits;
pub use scheduler::{DeviceIoCounters, DeviceIoStats, IoDomain, IoOp};
pub(super) use trace::observe_commit_stage;
pub(crate) use trace::{JournalPhase, journal_phase_probe_enabled};

use super::Group;
use crate::{Error, Result, Store};
use std::sync::OnceLock;

impl Group {
    /// Configure before serving; all handles on shared backing must agree on limits.
    fn configure_io_queue(&self, limits: IoLimits) -> Result<()> {
        for device in &self.devices {
            device.physical.file.enable_queue(limits)?;
        }
        Ok(())
    }

    fn io_limits(&self) -> Option<IoLimits> {
        self.devices.first()?.physical.file.queue.limits()
    }

    pub(super) fn configure_new_io_file(&self, file: &IoFile) -> Result<()> {
        if let Some(limits) = self.io_limits() {
            file.enable_queue(limits)?;
        }
        Ok(())
    }

    pub fn device_io_stats(&self) -> Vec<DeviceIoStats> {
        let mut out = Vec::new();
        for device in &self.devices {
            if let Some(stats) = device.physical.file.queue_stats()
                && !out
                    .iter()
                    .any(|seen: &DeviceIoStats| seen.domain == stats.domain)
            {
                out.push(stats);
            }
        }
        out
    }
}

impl Store {
    /// Identify Files checkpoint I/O for queue ordering and optional phase diagnostics.
    pub fn observe_files_checkpoint_io<T>(&self, work: impl FnOnce() -> T) -> T {
        JournalPhase::FilesCheckpoint.observe_store(work)
    }

    /// Opt in before serving or configuring a different group on the same backing.
    pub fn enable_device_queue(&self) -> Result<()> {
        self.enable_device_queue_with_limits(self.limits())
    }

    /// Stores on the same device may partition views while sharing the original node I/O queue.
    pub fn enable_device_queue_with_limits(&self, limits: &crate::Limits) -> Result<()> {
        self.enable_device_queue_with_queue_limits(crate::DeviceQueueLimits::from_limits(limits))
    }

    /// Configure the shared backing-device QoS queue from explicit [`crate::DeviceQueueLimits`].
    pub fn enable_device_queue_with_queue_limits(
        &self,
        limits: crate::DeviceQueueLimits,
    ) -> Result<()> {
        let limits = IoLimits::new(limits.max_inflight, limits.max_transfer_bytes)?;
        {
            let group = self
                .inner
                .group
                .lock()
                .map_err(|_| Error::Corruption("device group lock poisoned".into()))?;
            group.configure_io_queue(limits)?;
        }
        for segments in self.inner.journal.segments.iter().filter_map(OnceLock::get) {
            segments.enable_io_queue(limits)?;
        }
        Ok(())
    }

    pub(crate) fn attach_journal_io_file(&self, file: &mut IoFile) -> Result<()> {
        if let Some(expected) = self.inner.journal.approved_backings.get() {
            if !file.metadata()?.is_dir()
                || !file
                    .stable_backing_id()
                    .is_some_and(|id| expected.contains(&id))
            {
                return Err(Error::Conflict(
                    "journal directory is outside the approved Store backing devices".into(),
                ));
            }
            file.restrict_members();
        }
        let limits = self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .io_limits();
        if let Some(limits) = limits {
            file.enable_queue(limits)?;
        }
        Ok(())
    }

    pub fn device_io_stats(&self) -> Result<Vec<DeviceIoStats>> {
        let mut stats = self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .device_io_stats();
        for segments in self.inner.journal.segments.iter().filter_map(OnceLock::get) {
            if let Some(other) = segments.device_io_stats()
                && !stats.iter().any(|seen| seen.domain == other.domain)
            {
                stats.push(other);
            }
        }
        Ok(stats)
    }
}
