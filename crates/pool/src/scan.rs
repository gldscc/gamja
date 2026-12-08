#![forbid(unsafe_code)]
//! Bounded cursor-paginated prefix-scan iterator re-exported from [`volume::scan`].

use crate::SCAN_PAGE;
use volume::{Scan, Snapshot};

pub use volume::{AsScanPage, PageCursorIter, PageFetcher, SnapshotPageFetcher};

/// Convenience constructor for a bounded [`PageCursorIter`] over a [`Snapshot`].
pub fn scan_prefix_paged<'a>(
    snap: &'a Snapshot,
    prefix: &'a [u8],
) -> PageCursorIter<'a, Scan, SnapshotPageFetcher<'a>> {
    snap.scan_prefix_iter(prefix, SCAN_PAGE)
}
