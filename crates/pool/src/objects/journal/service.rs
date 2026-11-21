use super::{
    Journal,
    entry::{Body, corrupt, key_hash},
};
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    puts::{PreparingPut, PutPreparation},
    shard::ReadReply,
};
use model::*;
use std::{
    io::{Cursor, Read, Write},
    sync::{Arc, atomic::Ordering},
};

pub(super) struct Service {
    pub journal: Arc<Journal>,
    pub base: Arc<dyn ObjectService>,
    pub threshold: usize,
}

impl Service {
    fn body(
        &self,
        dataset: DatasetId,
        key: &str,
        version: Option<ObjectVersion>,
    ) -> Result<Option<ReadReply>> {
        let hash = key_hash(dataset, key);
        let index = Journal::index(hash);
        let log = &self.journal.logs[index];
        let pending = log.entries()?;
        for entry in pending.iter().rev().filter(|entry| entry.key_hash == hash) {
            let super::entry::Descriptor {
                object,
                frames,
                memory,
            } = entry.describe(&log.shard, &self.journal.store)?;
            if object.dataset_id != dataset || object.key != key {
                return Err(corrupt("Native S3 journal key identity collision"));
            }
            if version.is_some_and(|expected| object.version != expected) {
                continue;
            }
            let ObjectReference::Blob(receipt) = &object.reference else {
                return Err(corrupt("missing Native S3 receipt"));
            };
            let receipt = receipt.clone();
            let snapshot = self.journal.store.snapshot()?;
            log.readers.fetch_add(1, Ordering::AcqRel);
            return Ok(Some(ReadReply {
                object,
                body: Box::new(Body {
                    entry: *entry,
                    receipt,
                    frames,
                    journal: self.journal.clone(),
                    index,
                    _memory: memory,
                    snapshot,
                }),
            }));
        }
        Ok(None)
    }
}

struct Prepared {
    journal: Arc<Journal>,
    ingest: crate::blob::ingest::Ingest,
    key: String,
}
impl PreparingPut for Prepared {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.ingest.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: contracts::puts::VerifiedPut,
        worker: &'a dyn contracts::puts::PutWorker,
    ) -> contracts::puts::PutFuture<'a, ObjectInfo> {
        let Self {
            journal,
            ingest,
            key,
        } = *self;
        Box::pin(async move {
            let encoded = ingest.finish()?;
            journal.submit_put(key, encoded, put, worker).await
        })
    }
}

impl ObjectService for Service {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        let result = (|| {
            let _access = self.journal.access()?;
            if let Some(body) = self.body(dataset, key, None)? {
                return Ok(Some(Ok(body)));
            }
            Ok(self.base.open_read(dataset, key))
        })();
        match result {
            Ok(result) => result,
            Err(e) => Some(Err(e)),
        }
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        if bytes == 0 || bytes > self.threshold {
            return Ok(None);
        }
        super::publish::validate_key(key)?;
        let ingest =
            match crate::blob::ingest::Ingest::new((*self.journal.blob).clone(), dataset, bytes) {
                Ok(ingest) => ingest,
                Err(Error::ResourceExhausted(_)) => return Ok(None),
                Err(error) => return Err(error),
            };
        Ok(Some(PutPreparation::Ingest(Box::new(Prepared {
            journal: self.journal.clone(),
            ingest,
            key: key.to_owned(),
        }))))
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let _access = self.journal.access()?;
        let hash = key_hash(dataset, key);
        let log = &self.journal.logs[Journal::index(hash)];
        let pending = log.entries()?;
        self.journal
            .current(log, &pending, hash, dataset, key)?
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if self.threshold == 0 {
            return self.journal.barrier(|| {
                self.base
                    .put_object(dataset, key, input, condition, metadata)
            });
        }
        validate_application_metadata(metadata)?;
        if key.is_empty() || key.len() > 4096 {
            return Err(Error::InvalidArgument(
                "key must contain 1..=4096 UTF-8 bytes",
            ));
        }
        if condition != ObjectCondition::Any {
            let current = match self.head_object(dataset, key) {
                Ok(object) => Some(object),
                Err(Error::NotFound) => None,
                Err(e) => return Err(e),
            };
            super::check_condition(condition, current.as_ref())?;
        }
        let (prefix, memory) =
            super::super::read_bounded_prefix(input, self.threshold, &self.journal.store)?;
        if prefix.len() <= self.threshold {
            self.journal
                .put_with(dataset, key, condition, metadata, || {
                    self.journal
                        .blob
                        .encode_owned_small(dataset, prefix, memory)
                })
        } else {
            let _memory = memory;
            self.journal.barrier(|| {
                self.journal.objects.put_object(
                    dataset,
                    key,
                    &mut Cursor::new(prefix).chain(input),
                    condition,
                    metadata,
                )
            })
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if self.threshold != 0 && input.len() <= self.threshold {
            self.journal.put(dataset, key, input, condition, metadata)
        } else {
            self.journal.barrier(|| {
                self.base
                    .put_object_bytes(dataset, key, input, condition, metadata)
            })
        }
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        let _access = self.journal.access()?;
        if let Some(reply) = self.body(object.dataset_id, &object.key, Some(object.version))? {
            return reply.body.copy(offset, length, out);
        }
        self.base.get_range(object, offset, length, out)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.journal
            .barrier(|| self.base.delete_object(dataset, key, condition))
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.journal
            .barrier(|| self.base.list_objects(dataset, prefix, after, limit))
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.journal
            .barrier(|| self.base.rename_object(dataset, source, target))
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.base
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.base.cloning().map(|_| self as &dyn ObjectCloning)
    }
}

impl ObjectPublication for Service {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.base
            .publication()
            .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.journal.barrier(|| {
            self.base
                .publication()
                .ok_or(Error::InvalidArgument("publication receiver unavailable"))?
                .put_object_once(request, input)
        })
    }
}

impl ObjectCloning for Service {
    fn domain_id(&self) -> [u8; 16] {
        self.journal.store.id()
    }

    fn max_bytes(&self) -> u64 {
        self.base.cloning().map_or(0, ObjectCloning::max_bytes)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.journal.barrier(|| {
            self.base
                .cloning()
                .ok_or(Error::InvalidArgument("clone receiver unavailable"))?
                .clone_object(domain, source, key, condition, metadata)
        })
    }
}
