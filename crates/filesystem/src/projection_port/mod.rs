#![forbid(unsafe_code)]
//! `contracts::files::FilesPort` adapter over `contracts::unified_view::ProjectionPort`.
//!
//! Delegates directly to [`contracts::unified_view::files_adapter::ProjectedFilesAdapter`].

pub use contracts::unified_view::files_adapter::ProjectedFilesAdapter;
