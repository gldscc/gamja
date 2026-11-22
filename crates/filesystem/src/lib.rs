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

pub use data::atomic::{
    ApprovedBatch, ApprovedBlockEdit, ApprovedPayload, ApprovedView, AtomicBlockPlan,
    AtomicBlockWriter, JournalAccess, JournalApproval, JournalBlockEdit, JournalEditKind,
    JournalGroupApproval, JournalReplayReuse, MAX_JOURNAL_OVERWRITES, PreparedBatch,
    PreparedGroupError, PreparedJournalReplay, journal_edit_survives,
};
pub use format::BLOCK_BYTES;
pub use object::{NativeListing, NativeListingNode, PinnedFile, PinnedObject};
pub use store::{FileSystem, read_export_identity};

#[cfg(test)]
mod tests;

pub mod roots;
