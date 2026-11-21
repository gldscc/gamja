mod listing;
mod metadata;
mod pinned;
mod publish;
mod read;
mod stage;

pub(crate) use pinned::{NativeReads, project_pending_node};
pub use pinned::{PinnedFile, PinnedObject};
pub(crate) use publish::check_condition;

mod ledger;

pub(crate) enum StageOutcome {
    New(crate::model::Attributes, ::model::ChunkId),
    Published(::model::ObjectInfo),
    Replay(::model::ObjectInfo),
}
pub use listing::{NativeListing, NativeListingNode};
