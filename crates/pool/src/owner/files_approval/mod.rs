//! Files publication and typed checkpoint staging through Store-wide approvals.
mod view;

use super::{
    Files, Pool,
    files_journal::file_error,
    files_write::{EDIT_BYTES, FileWrite, decode_edit, encode_edit},
};
use crate::approval::{Footprint, Resource};
use bytes::Bytes;
use filesystem::{
    BLOCK_BYTES, JournalBlockEdit, JournalEditKind,
    model::{Attributes, Time},
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::sync::Arc;
pub use view::View;
use view::reserve_block;
use volume::{
    Transaction,
    budget::WriteCost,
    journal::{
        Record,
        approval::{Access, Decision, Payload, Publication},
    },
};

const KIND: &[u8; 4] = b"NFS1";
const MUTATION_BYTES: usize = 13 + EDIT_BYTES;

pub(crate) fn commit_barrier(dataset: DatasetId, inode: u64) -> Footprint {
    Footprint::Single([inode_access(dataset, inode, false)])
}

pub(crate) fn validate_commit(files: &Files, inode: u64, offset: u64, count: u32) -> Result<()> {
    files.commit(inode, offset, count).map_err(file_error)
}

fn inode_access(dataset: DatasetId, inode: u64, write: bool) -> Access<Resource> {
    Access {
        resource: Resource::FilesInode(dataset.0, inode),
        start: 0,
        end: 1,
        write,
    }
}

pub struct Request {
    dataset: DatasetId,
    inode: u64,
    offset: u64,
}

impl Request {
    pub fn new(dataset: DatasetId, inode: u64, offset: u64) -> Result<Self> {
        if dataset == crate::SYSTEM_DATASET
            || inode == 0
            || !offset.is_multiple_of(BLOCK_BYTES as u64)
            || offset
                .checked_add(BLOCK_BYTES as u64)
                .is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(Error::InvalidArgument("invalid aligned Files approval"));
        }
        Ok(Self {
            dataset,
            inode,
            offset,
        })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::InodeAndData([
            inode_access(self.dataset, self.inode, true),
            Access {
                resource: Resource::FilesData(self.dataset.0, self.inode),
                start: self.offset,
                end: self.offset + BLOCK_BYTES as u64,
                write: true,
            },
        ])
    }

    /// The ingress caller retains its existing byte credit for this owned block.
    pub fn prepare(self, body: Bytes) -> Result<Mutation> {
        if body.len() != BLOCK_BYTES {
            return Err(Error::InvalidArgument(
                "Files body differs from admitted block size",
            ));
        }
        Ok(Mutation {
            request: self,
            body,
        })
    }
}

pub struct Mutation {
    request: Request,
    body: Bytes,
}

impl Mutation {
    pub fn approve(
        self,
        pool: &Pool,
        files: &Files,
        view: &View,
        publication: Publication<'_>,
        check: impl Fn(&Attributes) -> filesystem::model::Result<()>,
    ) -> Result<()> {
        let request = &self.request;
        if request.dataset != files.dataset_id()
            || !publication.belongs_to(&pool.store)
            || !Arc::ptr_eq(&view.store, &pool.store)
            || pool
                .files_journal
                .as_ref()
                .is_some_and(|journal| journal.dataset() == request.dataset)
        {
            return Err(Error::Conflict(
                "Files request requires this Store's shared approval view".into(),
            ));
        }
        let now = Time::now();
        let describe = || {
            let (snapshot, pending) = view.capture(request.dataset, request.inode)?;
            Pool::check_files_move_with(request.dataset, |key| snapshot.get(key))?;
            files
                .describe_approved_block(
                    snapshot,
                    pending,
                    request.inode,
                    request.offset,
                    now,
                    &check,
                )
                .map_err(file_error)
        };
        let edit = describe()?;
        let hash = ChunkId([0; 32]);
        let raw_frame = [crate::blob::journal::Frame::raw(hash, BLOCK_BYTES as u32)];
        // Named receipt IDs come from the durable lane sequence. Use a placeholder
        // here because preflight only needs the maximum encoded key and value sizes.
        let receipt = PreparedReceipt {
            dataset_id: request.dataset,
            operation_id: OperationId(1),
            content_hash: hash,
            logical_bytes: BLOCK_BYTES as u64,
        };
        let (operations, bytes) = files
            .journal_checkpoint_cost(&[(edit, receipt.clone())], &[])
            .map_err(file_error)?;
        let cost = WriteCost {
            operations: operations + 3,
            bytes: bytes + 256,
        } + crate::blob::journal::checkpoint_cost(&receipt, &raw_frame)
            + crate::blob::journal::checkpoint_counter_cost(request.dataset);
        if !cost.fits(pool.store.limits().write_limit()) {
            return Err(Error::ResourceExhausted(
                "Files approval does not fit a checkpoint".into(),
            ));
        }
        let memory = reserve_block(&pool.store)?;
        let mut encoded = [0; Decision::HEADER_BYTES + MUTATION_BYTES];
        let descriptor = &mut encoded[Decision::HEADER_BYTES..];
        descriptor[..4].copy_from_slice(KIND);
        descriptor[4..12].copy_from_slice(&request.dataset.0.to_be_bytes());
        descriptor[12] = u8::from(edit.kind == JournalEditKind::AppendAtEof);
        encode_edit(edit, &mut descriptor[13..]);
        publication.approve(
            &mut encoded,
            |lane| lane.append_single_transfer(&self.body),
            || {
                if describe()? != edit {
                    return Err(Error::Conflict(
                        "Files approval changed while staging its body".into(),
                    ));
                }
                Ok(edit.generation)
            },
            |payload, record| view.install(payload, record, Decision::decode(record)?, memory),
        )?;
        Ok(())
    }
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(KIND)
}

pub(crate) fn dataset(decision: &Decision<'_>) -> Result<DatasetId> {
    if !matches(decision) || decision.mutation.len() != MUTATION_BYTES {
        return Err(corrupt());
    }
    Ok(DatasetId(u64::from_be_bytes(
        decision.mutation[4..12].try_into().unwrap(),
    )))
}

fn decode(
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<(JournalBlockEdit, PreparedReceipt)> {
    let bytes = decision.mutation;
    if bytes.len() != MUTATION_BYTES
        || !matches(decision)
        || record.is_framed()
        || record.payload_bytes() != BLOCK_BYTES as u64
    {
        return Err(corrupt());
    }
    let dataset = dataset(decision)?;
    let kind = match bytes[12] {
        0 => JournalEditKind::Overwrite,
        1 => JournalEditKind::AppendAtEof,
        _ => return Err(corrupt()),
    };
    let edit = decode_edit(&bytes[13..], kind);
    let operation = OperationId(payload.operation_id(0));
    if dataset == crate::SYSTEM_DATASET
        || edit.generation != decision.epoch
        || (FileWrite { edit, operation }).validate().is_err()
    {
        return Err(corrupt());
    }
    Ok((
        edit,
        PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash: ChunkId(record.extent().hash()),
            logical_bytes: BLOCK_BYTES as u64,
        },
    ))
}

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<Transaction<'store>> {
    let (edit, receipt) = decode(&payload, record, &decision)?;
    if receipt.dataset_id != files.dataset_id() || !payload.belongs_to(&pool.store) {
        return Err(corrupt());
    }
    Pool::check_files_move_with(receipt.dataset_id, |key| tx.get_committed(key))?;
    let frame = [crate::blob::journal::Frame::raw(
        receipt.content_hash,
        BLOCK_BYTES as u32,
    )];
    let resolve = |offset, bytes| payload.segment_address(offset, bytes);
    let encoded =
        pool.blob
            .restore_encoded(&receipt, &frame, |_, _| Err(corrupt()), Some(&resolve))?;
    let operation = receipt.operation_id;
    let writer = files.adopt_journal_checkpoint(tx).map_err(file_error)?;
    let receipts = writer.with_native(|raw| {
        pool.blob
            .prepare_files_encoded_in(raw, &[&encoded], &[operation], None)
    })?;
    files
        .stage_journal_edits(&writer, &[(edit, receipt)], receipts, &[], None)
        .map_err(file_error)?;
    writer.into_staged_native()
}

fn corrupt() -> Error {
    Error::Corruption("invalid shared Files approval".into())
}

#[cfg(test)]
mod tests;
