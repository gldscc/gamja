mod listing;
mod metadata;
mod pinned;
mod publish;
mod read;
mod stage;

pub(crate) use pinned::NativeReads;
pub use pinned::{NativeObjectHead, PinnedObject};
pub(crate) use publish::check_condition;
pub use read::VersionBaseFramesRequest;

pub(crate) mod ledger;

enum StageOutcome {
    New(contracts::files::FileAttributes, ::model::ChunkId),
    Published(::model::ObjectInfo),
    Replay(::model::ObjectInfo),
}
pub use listing::{NativeListing, NativeListingNode};
