use contracts::{
    ObjectService,
    shard::{Command, ReadReply, ReadRequest, Reply, ShardService},
};
use model::{Error, Result};
use std::sync::Arc;
/// One local owner's already scoped services; no additional scheduler or storage authority.
pub struct Owner {
    pub(crate) objects: Arc<dyn ObjectService>,
}
impl Owner {
    pub fn new(objects: Arc<dyn ObjectService>) -> Self {
        Self { objects }
    }
}
impl ShardService for Owner {
    fn read(&self, request: ReadRequest<'_>) -> Result<ReadReply> {
        contracts::shard::open_local(&self.objects, request)
    }
    fn execute(&self, command: Command<'_>) -> Result<Reply> {
        match command {
            Command::Put {
                dataset,
                key,
                input,
                condition,
                metadata,
            } => self
                .objects
                .put_object(dataset, key, input, condition, metadata)
                .map(Reply::Object),
            Command::PutBytes {
                dataset,
                key,
                input,
                condition,
                metadata,
            } => self
                .objects
                .put_object_bytes(dataset, key, input, condition, metadata)
                .map(Reply::Object),
            Command::PutVerifiedBuffered {
                dataset,
                key,
                input,
                condition,
                metadata,
            } => self
                .objects
                .put_verified_buffered(dataset, key, input, condition, metadata)
                .map(Reply::Object),
            Command::Delete {
                dataset,
                key,
                condition,
            } => self
                .objects
                .delete_object(dataset, key, condition)
                .map(|()| Reply::Done),
            Command::Rename {
                dataset,
                source,
                target,
            } => self
                .objects
                .rename_object(dataset, source, target)
                .map(|()| Reply::Done),
            Command::List {
                dataset,
                prefix,
                after,
                limit,
            } => {
                if limit == 0 || limit > contracts::MAX_OBJECT_BATCH {
                    return Err(Error::InvalidArgument("shard list limit must be1..=128"));
                }
                self.objects
                    .list_objects(dataset, prefix, after, limit)
                    .map(Reply::Page)
            }
        }
    }
}
