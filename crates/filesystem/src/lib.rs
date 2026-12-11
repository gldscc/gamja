#![forbid(unsafe_code)]
//! Persistent inode namespace and sparse block mappings, independent of network protocols.
mod approval;
mod data;
mod directory;
mod format;
mod lifecycle;
pub mod model;
mod object;
mod port;
mod projection_port;
mod properties;
mod store;
mod trees;

pub use approval::{ApprovedWriteCheck, ApprovedWriteOutcome, CowBarrierScope, FilesApproval};
pub use data::atomic::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, AtomicBlockPlan,
    AtomicBlockWriter, PreparedBatch, WriteFragment, WriteSource,
};
pub use format::BLOCK_BYTES;
pub use object::{
    NativeListing, NativeListingNode, NativeObjectHead, PinnedObject, VersionBaseFramesRequest,
};
pub use projection_port::ProjectedFilesAdapter;
pub use store::{FileSystem, read_export_identity};
pub use trees::LinkBytePrecondition;

#[cfg(test)]
mod tests;

pub mod roots;
