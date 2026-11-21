//! Durable namespace and operation decisions. Cache limits do not bound redb allocator state.
mod database;
mod error;
mod format;
mod namespace;
mod native;
pub use native::{NativeCheckpointObservation, NativeCommit, NativeObjectTarget};
mod operation;
mod outbox;
#[cfg(test)]
mod tests;
pub use database::MetadataStore;
pub use format::SCHEMA_VERSION;

pub use namespace::visit_snapshot_receipts;

pub use outbox::visit_snapshot_outbox_receipts;
