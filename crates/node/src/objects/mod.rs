mod ranges;
pub use ranges::{ObjectRange, RangeObjects};

use crate::Owner;
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::VerifiedFrameSource,
    shard::{Command, ReadReply, ReadRequest, Reply, ShardService},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use std::{
    io::{Read, Write},
    sync::Arc,
};
/// Local ObjectService facade over coarse owner calls; immutable receipt reads stay delegated.
pub struct LocalObjects {
    owner: Arc<Owner>,
}
impl LocalObjects {
    pub fn new(owner: Arc<Owner>) -> Self {
        Self { owner }
    }
}
impl ObjectService for LocalObjects {
    fn shard(&self) -> Option<&dyn ShardService> {
        Some(self.owner.as_ref())
    }
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(self.owner.read(ReadRequest {
            dataset,
            key,
            expected_version: None,
        }))
    }
    fn open_whole_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(contracts::shard::read_whole(
            &self.owner.objects,
            ReadRequest {
                dataset,
                key,
                expected_version: None,
            },
        ))
    }
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.owner.objects.cloning()
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.owner.objects.publication()
    }
    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.owner.objects.verified_frames(object)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.owner.objects.head_object(dataset, key)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        self.owner.objects.get_range(object, offset, length, out)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        match self.owner.execute(Command::Put {
            dataset,
            key,
            input,
            condition,
            metadata,
        })? {
            Reply::Object(object) => Ok(object),
            _ => Err(Error::Corruption("owner returned wrong put reply".into())),
        }
    }
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<contracts::puts::PutPreparation>> {
        self.owner.objects.clone().prepare_put(dataset, key, bytes)
    }
    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        match self.owner.execute(Command::PutBytes {
            dataset,
            key,
            input,
            condition,
            metadata,
        })? {
            Reply::Object(object) => Ok(object),
            _ => Err(Error::Corruption("owner returned wrong put reply".into())),
        }
    }
    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: contracts::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        match self.owner.execute(Command::PutVerifiedBuffered {
            dataset,
            key,
            input,
            condition,
            metadata,
        })? {
            Reply::Object(object) => Ok(object),
            _ => Err(Error::Corruption("owner returned wrong put reply".into())),
        }
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        done(self.owner.execute(Command::Delete {
            dataset,
            key,
            condition,
        })?)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        done(self.owner.execute(Command::Rename {
            dataset,
            source,
            target,
        })?)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        match self.owner.execute(Command::List {
            dataset,
            prefix,
            after,
            limit,
        })? {
            Reply::Page(page) => Ok(page),
            _ => Err(Error::Corruption("owner returned wrong list reply".into())),
        }
    }
}
fn done(reply: Reply) -> Result<()> {
    match reply {
        Reply::Done => Ok(()),
        _ => Err(Error::Corruption(
            "owner returned wrong mutation reply".into(),
        )),
    }
}
