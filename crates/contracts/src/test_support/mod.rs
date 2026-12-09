//! Reusable in-memory port fakes for unit and integration tests across the workspace.
//!
//! Enabled via the opt-in `test-support` Cargo feature (`contracts = { ..., features = ["test-support"] }`)
//! and during `contracts`'s own `#[cfg(test)]` runs. Uses only dependencies already present in
//! `contracts` (`std`, `model`, `blake3`) so default builds and MSA DAG isolation stay untouched.

#[cfg(feature = "files")]
mod mem_files;
#[cfg(feature = "object")]
mod mem_objects;
#[cfg(feature = "table")]
mod mem_table;
pub mod prop;
#[cfg(feature = "control")]
mod watch_delta;

#[cfg(feature = "files")]
pub use mem_files::MemFiles;
#[cfg(feature = "object")]
pub use mem_objects::MemObjects;
#[cfg(feature = "table")]
pub use mem_table::MemTable;
pub use prop::{
    DEFAULT_PROP_SEED, PropRng, assert_no_panic, prop_cases, prop_seed, run_prop, splitmix64,
};
#[cfg(feature = "control")]
pub use watch_delta::watch_delta_snapshot_body;

#[cfg(all(test, feature = "object", feature = "files"))]
mod tests;
