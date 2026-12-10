#![forbid(unsafe_code)]
//! O(1) Zero-Copy Projection Catalog (`\x82proj/` & `\x82proj_inode/`) backed by `volume::Store`.

mod state;
mod sync;

pub use state::ProjectionStore;
pub(crate) use state::is_confirmed_reclaimed_entry;
