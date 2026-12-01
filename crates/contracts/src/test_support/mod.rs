//! Reusable in-memory port fakes for unit and integration tests across the workspace.
//!
//! Enabled via the opt-in `test-support` Cargo feature (`contracts = { ..., features = ["test-support"] }`)
//! and during `contracts`'s own `#[cfg(test)]` runs. Uses only dependencies already present in
//! `contracts` (`std`, `model`, `blake3`) so default builds and MSA DAG isolation stay untouched.

mod mem_files;
mod mem_objects;

pub use mem_files::MemFiles;
pub use mem_objects::MemObjects;

#[cfg(test)]
mod tests;
