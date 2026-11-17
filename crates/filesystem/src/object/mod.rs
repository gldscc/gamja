mod metadata;
mod publish;
mod read;
mod stage;

pub(crate) use publish::check_condition;

mod ledger;

pub(crate) enum StageOutcome {
    New(crate::model::Attributes, ::model::ChunkId),
    Published(::model::ObjectInfo),
    Replay(::model::ObjectInfo),
}
