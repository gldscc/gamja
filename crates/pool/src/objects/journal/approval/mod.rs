//! Bounded S3 PUT preparation, publication and typed checkpoint staging.
mod view;
pub use view::View;

use super::{
    check_condition,
    entry::{self, DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash},
    validate_key,
};
use crate::{
    Pool,
    approval::{Footprint, ObjectKey, Resource},
    blob::{
        EncodedBlob,
        journal::{self, Frame},
    },
};
use bytes::Bytes;
use model::{
    CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectReference, OperationId,
    PreparedReceipt, Result, validate_application_metadata,
};
use volume::{
    Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, BatchPublication, Decision, Payload},
    },
};

/// The ingress path can register the exact key before it has the body.
pub struct Request {
    dataset: DatasetId,
    key: ObjectKey,
    condition: ObjectCondition,
    metadata: Vec<u8>,
    store: [u8; 16],
    _memory: MemoryLease,
}

impl Request {
    pub fn new(
        pool: &Pool,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
    ) -> Result<Self> {
        validate_key(&key)?;
        validate_application_metadata(&metadata)?;
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        let memory = pool.store.reserve_memory(metadata.capacity())?;
        Ok(Self {
            dataset,
            key: ObjectKey::new(&pool.store, key)?,
            condition,
            metadata,
            store: pool.store.id(),
            _memory: memory,
        })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::Single([Access {
            resource: Resource::Object(self.dataset.0, self.key.clone()),
            start: 0,
            end: 1,
            write: true,
        }])
    }

    /// Compression and deduplication probes finish before acquiring a proof lane.
    pub fn prepare(self, pool: &Pool, body: &Bytes) -> Result<Mutation> {
        if self.store != pool.store.id() {
            return Err(Error::Conflict(
                "object request belongs to another Store".into(),
            ));
        }
        let mut encoded = pool.blob.encode_frozen_small(self.dataset, body)?;
        pool.blob.refresh_journal_encoded(&mut encoded)?;
        Ok(Mutation {
            target: self,
            encoded,
        })
    }
}

pub struct Mutation {
    target: Request,
    encoded: EncodedBlob,
}

/// Validated S3 PUT split into staging buffers and projection context for group commit.
pub struct PreparedStage {
    encoded_blob: EncodedBlob,
    descriptor: Vec<u8>,
    encoded: [u8; Decision::HEADER_BYTES + MUTATION_BYTES],
    epoch: u64,
    _memory: MemoryLease,
}

pub struct PreparedContext {
    object: Option<ObjectInfo>,
}

impl PreparedStage {
    pub fn batch_parts(
        &mut self,
    ) -> (
        u64,
        &mut [u8],
        &[u8],
        impl Iterator<Item = &[u8]> + Clone + '_,
    ) {
        (
            self.epoch,
            &mut self.encoded,
            &self.descriptor,
            self.encoded_blob.payload_frames(),
        )
    }
}

impl PreparedContext {
    pub fn project(&self, view: &View, payload: Payload<'_>, record: &Record) -> Result<()> {
        view.project(payload, record, Decision::decode(record)?)
    }

    pub fn take_object(&mut self) -> Result<ObjectInfo> {
        self.object
            .take()
            .ok_or_else(|| Error::Conflict("S3 approval result already consumed".into()))
    }
}

impl Mutation {
    /// Phase 1: check object condition and `validate_epoch` BEFORE deriving `operation_id`
    /// at `survivor_offset` so rejected items never skew sibling sequence identities.
    pub fn prepare_batch(
        self,
        pool: &Pool,
        view: &View,
        publication: &BatchPublication<'_>,
        survivor_offset: usize,
        validate_epoch: impl FnOnce() -> Result<u64>,
    ) -> Result<(PreparedStage, PreparedContext)> {
        let target = &self.target;
        if !publication.belongs_to(&pool.store)
            || !view.belongs_to(pool)
            || target.store != pool.store.id()
        {
            return Err(Error::Conflict(
                "S3 request requires this Store's shared approval view".into(),
            ));
        }
        let key = target.key.as_str();
        let current = match view.head(pool, target.dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        check_condition(target.condition, current.as_ref())?;
        let generation = current
            .as_ref()
            .map_or(0, |object| object.generation)
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("namespace generation exhausted".into()))?;
        drop(current);
        pool.blob.verify_reused_indices(&self.encoded)?;
        let epoch = validate_epoch()?;
        let receipt = PreparedReceipt {
            dataset_id: target.dataset,
            operation_id: OperationId(publication.operation_id(survivor_offset, 0)?),
            content_hash: self.encoded.content_hash(),
            logical_bytes: self.encoded.logical_bytes(),
        };
        let memory = pool.store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let object = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: target.dataset,
                key: key.to_owned(),
                generation,
                receipt: receipt.clone(),
            },
            target.metadata.clone(),
        )?;
        let descriptor = encode_descriptor(&object, &self.encoded)?;
        let (_, specs) = entry::descriptor_parts(&descriptor)?;
        let frames = specs
            .iter()
            .map(Frame::decode)
            .collect::<Result<Vec<_>>>()?;
        let cost = checkpoint_cost(pool, &object, &receipt, &frames)?;
        if !cost.fits(pool.store.limits().write_limit()) {
            return Err(Error::ResourceExhausted(
                "S3 approval does not fit a checkpoint".into(),
            ));
        }

        let mut encoded = [0; Decision::HEADER_BYTES + MUTATION_BYTES];
        encoded[Decision::HEADER_BYTES..].copy_from_slice(&Entry::mutation(
            key_hash(target.dataset, key),
            &descriptor,
        )?);
        Ok((
            PreparedStage {
                encoded_blob: self.encoded,
                descriptor,
                encoded,
                epoch,
                _memory: memory,
            },
            PreparedContext {
                object: Some(object),
            },
        ))
    }
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(super::OBJ2_MAGIC)
}

fn checkpoint_cost(
    pool: &Pool,
    object: &ObjectInfo,
    receipt: &PreparedReceipt,
    frames: &[Frame],
) -> Result<WriteCost> {
    let (registry, object_cost) = pool.metadata.checkpoint_object_cost(object)?;
    Ok(registry
        + object_cost
        + journal::checkpoint_cost(receipt, frames)
        + journal::checkpoint_counter_cost(object.dataset_id)
        + WriteCost {
            operations: 3,
            bytes: 256,
        })
}

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(&pool.store) {
        return Err(entry::corrupt(
            "S3 checkpoint received proof from another Store",
        ));
    }
    let (entry, description) = describe(&pool.store, &payload, record, &decision)?;
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(entry::corrupt("S3 approval has no Blob receipt"));
    };
    let cost = checkpoint_cost(pool, &description.object, receipt, &description.frames)?;
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    let address = |offset, bytes| payload.segment_address(entry.body_offset() + offset, bytes);
    let encoded = pool.blob.restore_encoded(
        receipt,
        &description.frames,
        |_, _| Err(entry::corrupt("S3 checkpoint requires canonical frames")),
        Some(&address),
    )?;
    pool.metadata
        .stage_native_objects(tx, &[&description.object], |raw| {
            pool.blob
                .prepare_named_encoded_in(raw, &[&encoded], Some(&[receipt.operation_id]))
        })
        .map(|tx| (tx, true))
}

fn describe(
    store: &volume::Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<(Entry, entry::Descriptor)> {
    let entry = Entry::decode_shared(record, decision.mutation)?;
    let description = entry.describe_with(store, |out| payload.read_part(0, out))?;
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(entry::corrupt("S3 approval has no Blob identity"));
    };
    if receipt.operation_id != OperationId(payload.operation_id_for(decision, 0)) {
        return Err(entry::corrupt(
            "S3 approval operation differs from its lane",
        ));
    }
    Ok((entry, description))
}

#[cfg(test)]
mod tests;
