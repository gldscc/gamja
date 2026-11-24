//! Embedded raw volume pool. One owner publishes all logical tables through one COW root.
pub mod approval;
pub mod blob;
pub mod block;
pub mod evacuation;
mod filesystem;
pub mod gc;
mod objects;
mod owner;
mod protocol;
pub mod replication;
pub mod roots;
pub use objects::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES;
pub use objects::journal::approval as object_approval;
pub use owner::{Files, Objects, OfflinePool, Pool, SharedPool, files_approval};
pub use protocol::SYSTEM_DATASET;
pub use storage::{Finalization, UploadOutcome};
