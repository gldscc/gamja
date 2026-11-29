//! Fast, bounded snapshots only. Providers must never scan chunk indexes or object manifests.
mod performance;
pub use performance::Window as PerformanceWindow;

use crate::model::Snapshot;
use ::model::Result;

pub trait Provider: Send + Sync + 'static {
    fn snapshot(&self) -> Result<Snapshot>;
    fn preview_placement(&self, _bytes: &[u8]) -> Result<Vec<u8>> {
        Err(::model::Error::NotFound)
    }
    fn execute(
        &self,
        _command: crate::management::Command,
        _cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<crate::management::Outcome> {
        Err(::model::Error::NotFound)
    }
}

pub use ::model::time::unix_now_ms as now_ms;
