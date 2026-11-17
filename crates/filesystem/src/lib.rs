//! Persistent inode namespace and sparse block mappings, independent of network protocols.
mod data;
mod directory;
mod format;
mod lifecycle;
pub mod model;
mod object;
mod properties;
mod store;
mod trees;

pub use data::atomic::{AtomicBlockPlan, AtomicBlockWriter, PreparedBatch};
pub use store::FileSystem;

#[cfg(test)]
mod tests;

pub mod roots;
