//! Ordinary small user-object PUTs share one native root; service-port publication is unchanged.
mod clone;
use crate::{Objects, blob::NativeBlob};
use contracts::{ObjectPublication, ObjectService, OperationAllocator};
use metadata::{MetadataStore, NativeCommit};
use model::*;
use std::{
    io::{Cursor, Read, Write},
    sync::Arc,
};
pub const DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES: usize = 64 * 1024;
const _: () = assert!(DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES <= crate::blob::MAX_SMALL_BYTES);
const RETRIES: usize = 8;
pub(crate) struct SmallObjects {
    inner: Arc<Objects>,
    metadata: Arc<MetadataStore>,
    blob: Arc<NativeBlob>,
    threshold: usize,
}
impl SmallObjects {
    pub(crate) fn new(
        inner: Arc<Objects>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        threshold: usize,
    ) -> Self {
        Self {
            inner,
            metadata,
            blob,
            threshold,
        }
    }
    fn conditional(&self, dataset: DatasetId, key: &str, condition: ObjectCondition) -> Result<()> {
        if condition == ObjectCondition::Any {
            return Ok(());
        }
        let current = match self.inner.head_object(dataset, key) {
            Ok(value) => Some(value),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        match condition {
            ObjectCondition::Missing if current.is_some() => {
                Err(Error::Conflict("object exists".into()))
            }
            ObjectCondition::Version(version)
                if current
                    .as_ref()
                    .is_none_or(|object| object.version != version) =>
            {
                Err(Error::Conflict("object version changed".into()))
            }
            _ => Ok(()),
        }
    }
    fn small_put(
        &self,
        dataset: DatasetId,
        key: &str,
        bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        for _ in 0..RETRIES {
            let encoded = self.blob.encode_small(dataset, bytes)?;
            let mut prepared = false;
            let result = self.metadata.commit_native_object(
                self.blob.store().id(),
                dataset,
                key,
                condition,
                metadata,
                |tx| {
                    prepared = true;
                    let receipt =
                        tx.with_native(|raw| self.blob.prepare_encoded_in(raw, &encoded))?;
                    if receipt.dataset_id != dataset
                        || receipt.content_hash != encoded.content_hash()
                        || receipt.logical_bytes != encoded.logical_bytes()
                    {
                        return Err(Error::Corruption(
                            "atomic Blob returned mismatched content".into(),
                        ));
                    }
                    Ok(receipt)
                },
            );
            match result {
                Ok(NativeCommit::Published(object)) => {
                    return ObjectInfo::from_blob(object, metadata.to_vec());
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    drop(encoded);
                    self.blob.allocate_operation(dataset)?;
                }
                Err(Error::Conflict(_)) if prepared => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "atomic publication collision/dedup retry limit reached".into(),
        ))
    }
}
impl ObjectService for SmallObjects {
    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some((|| {
            // Reserve bounded namespace decoding/head ownership before its allocations.
            let mut memory = self
                .blob
                .store()
                .reserve_memory(MAX_APPLICATION_METADATA_BYTES + 4 * 4096)?;
            let snapshot = self.blob.store().snapshot()?;
            let (object, metadata, snapshot) = self.metadata.describe_at(snapshot, dataset, key)?;
            let object = ObjectInfo::from_blob(object, metadata)?;
            let retained = object.key.capacity()
                + object.application_metadata.capacity()
                + std::mem::size_of::<ObjectInfo>()
                + 1024;
            memory.resize(retained)?;
            let ObjectReference::Blob(receipt) = &object.reference else {
                return Err(Error::Corruption(
                    "native namespace is not Blob data".into(),
                ));
            };
            let body = self.blob.pinned_body(snapshot, receipt.clone(), memory)?;
            Ok(contracts::shard::ReadReply { object, body })
        })())
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        self.inner.verified_frames(object)
    }
    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        Some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.inner.publication()
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.inner.head_object(d, k)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        validate_application_metadata(metadata)?;
        if k.is_empty() || k.len() > 4096 {
            return Err(Error::InvalidArgument(
                "key must contain 1..=4096 UTF-8 bytes",
            ));
        }
        self.conditional(d, k, condition)?;
        let _memory = self.blob.store().reserve_memory(self.threshold + 1)?;
        let mut prefix = vec![0; self.threshold + 1];
        let mut used = 0;
        while used < prefix.len() {
            match input.read(&mut prefix[used..]) {
                Ok(0) => break,
                Ok(count) => used += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        prefix.truncate(used);
        if used <= self.threshold {
            self.small_put(d, k, &prefix, condition, metadata)
        } else {
            self.inner.put_object(
                d,
                k,
                &mut Cursor::new(prefix).chain(input),
                condition,
                metadata,
            )
        }
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        self.inner.get_range(o, p, n, w)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        self.inner.list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.inner.rename_object(d, s, t)
    }
}
