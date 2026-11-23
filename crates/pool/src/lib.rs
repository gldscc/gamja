//! Embedded raw volume pool. One owner publishes all logical tables through one COW root.
pub mod approval;
pub mod blob;
pub mod block;
pub mod evacuation;
mod filesystem;
pub mod gc;
pub mod migration;
mod objects;
mod owner;
mod protocol;
pub mod roots;
pub use objects::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES;
pub use objects::journal::{
    CheckpointReadiness, ObjectCheckpointSelection, S3JournalLaneProgress,
    approval as object_approval,
};
pub use owner::{Files, Objects, Pool, SharedPool, files_approval};
pub use protocol::SYSTEM_DATASET;
