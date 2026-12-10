//! Fast, bounded snapshots only. Providers must never scan chunk indexes or object manifests.
mod performance;
pub use performance::{TelemetrySource, Window as PerformanceWindow};

use crate::model::Snapshot;
use ::model::Result;

/// Telemetry and management data provider backing the Gamja dashboard service.
///
/// Implementations must return fast, bounded [`Snapshot`] summaries without scanning
/// chunk indexes or object manifests; optional placement preview and management command
/// execution default to [`::model::Error::NotFound`].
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

pub use ::model::time::now_ms;
