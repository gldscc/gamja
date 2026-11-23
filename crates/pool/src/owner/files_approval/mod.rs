//! Files publication and typed checkpoint staging through Store-wide approvals.
mod range;
mod view;

use super::{
    Files, Pool,
    files_journal::file_error,
    files_write::{EDIT_BYTES, FileWrite, decode_edit},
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
    bytes: usize,
}

impl Request {
    pub fn new(dataset: DatasetId, inode: u64, offset: u64, bytes: usize) -> Result<Self> {
        if dataset == crate::SYSTEM_DATASET || inode == 0 {
            return Err(Error::InvalidArgument("invalid Files approval inode"));
        }
        range::check_range(offset, bytes)?;
        Ok(Self {
            dataset,
            inode,
            offset,
            bytes,
        })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::InodeAndData([
            inode_access(self.dataset, self.inode, true),
            Access {
                resource: Resource::FilesData(self.dataset.0, self.inode),
                start: self.offset,
                end: self.offset + self.bytes as u64,
                write: true,
            },
        ])
    }

    /// The ingress caller retains its existing byte credit for this payload.
    pub fn prepare(self, body: Bytes) -> Result<Mutation> {
        if body.len() != self.bytes {
            return Err(Error::InvalidArgument(
                "Files body differs from admitted range",
            ));
        }
        let mut hashes = [ChunkId([0; 32]); range::FRAGMENTS];
        let first = (BLOCK_BYTES - (self.offset % BLOCK_BYTES as u64) as usize).min(body.len());
        if first < body.len() {
            hashes[0] = ChunkId::from_bytes(&body[..first]);
            for (hash, block) in hashes[1..]
                .iter_mut()
                .zip(body[first..].chunks(BLOCK_BYTES))
            {
                *hash = ChunkId::from_bytes(block);
            }
        }
        Ok(Mutation {
            request: self,
            body,
            hashes,
        })
    }
}

pub struct Mutation {
    request: Request,
    body: Bytes,
    hashes: [ChunkId; range::FRAGMENTS],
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
                .describe_approved_write(
                    snapshot,
                    pending,
                    request.inode,
                    request.offset..request.offset + request.bytes as u64,
                    now,
                    &check,
                )
                .map_err(file_error)
        };
        let edit = describe()?;
        let fragments = range::count(request.offset, request.bytes);
        let cost = range::checkpoint_cost(files, edit)?;
        if !cost.fits(pool.store.limits().write_limit()) {
            return Err(Error::ResourceExhausted(
                "Files approval does not fit a checkpoint".into(),
            ));
        }
        let memory = view::reserve_range(&pool.store)?;
        let mut encoded = [0; Decision::HEADER_BYTES + range::MAX_DESCRIPTOR];
        let encoded = &mut encoded[..Decision::HEADER_BYTES + range::descriptor_bytes(fragments)];
        range::encode(
            request.dataset,
            edit,
            &self.hashes[..range::stored_hashes(fragments)],
            &mut encoded[Decision::HEADER_BYTES..],
        );
        publication.approve(
            encoded,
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
    decision.mutation.starts_with(KIND) || is_range(decision)
}

fn is_range(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(range::KIND)
}

pub(crate) fn dataset(decision: &Decision<'_>) -> Result<DatasetId> {
    if !matches(decision) || decision.mutation.len() < 12 {
        return Err(corrupt());
    }
    let dataset = DatasetId(u64::from_be_bytes(
        decision.mutation[4..12].try_into().unwrap(),
    ));
    if dataset == crate::SYSTEM_DATASET {
        return Err(corrupt());
    }
    Ok(dataset)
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
) -> Result<(Transaction<'store>, bool)> {
    let dataset = dataset(&decision)?;
    if dataset != files.dataset_id() || !payload.belongs_to(&pool.store) {
        return Err(corrupt());
    }
    Pool::check_files_move_with(dataset, |key| tx.get_committed(key))?;
    if is_range(&decision) {
        let (edit, hashes) = range::decode(record, decision.mutation, decision.epoch)?;
        if !(tx.write_cost() + range::checkpoint_cost(files, edit)?).fits(tx.limits().write_limit())
        {
            return Ok((tx, false));
        }
        return range::checkpoint(tx, pool, files, payload, edit, hashes).map(|tx| (tx, true));
    }
    let (edit, receipt) = decode(&payload, record, &decision)?;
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
    if receipts.as_slice() != std::slice::from_ref(&receipt) {
        return Err(corrupt());
    }
    files
        .stage_approved_block(&writer, edit, receipt)
        .map_err(file_error)?;
    writer.into_staged_native().map(|tx| (tx, true))
}

fn corrupt() -> Error {
    Error::Corruption("invalid shared Files approval".into())
}

#[cfg(test)]
mod tests;
