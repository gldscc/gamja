//! Exact Files write descriptor and its independently verified body fragments.
use super::*;
use filesystem::{ApprovedWrite, WriteFragment, WriteSource};
use model::PreparedReceipt;
use std::io::Write;
use volume::{Address, Snapshot, budget::MemoryLease};

pub(super) const KIND: &[u8; 4] = b"NFS2";
const HEADER: usize = 56;
pub(super) const FRAGMENTS: usize = ApprovedWrite::MAX_BYTES.div_ceil(BLOCK_BYTES) + 1;
pub(super) const MAX_DESCRIPTOR: usize = HEADER + FRAGMENTS * 32;

pub(super) fn check_range(offset: u64, bytes: usize) -> Result<u64> {
    if bytes == 0 || bytes > ApprovedWrite::MAX_BYTES {
        return Err(Error::InvalidArgument("Files WRITE outside transfer bound"));
    }
    offset
        .checked_add(bytes as u64)
        .filter(|&end| end <= i64::MAX as u64)
        .ok_or(Error::InvalidArgument("Files WRITE overflow"))
}

pub(super) fn count(offset: u64, bytes: usize) -> usize {
    ((offset % BLOCK_BYTES as u64) as usize + bytes).div_ceil(BLOCK_BYTES)
}

pub(super) fn encode(
    dataset: DatasetId,
    edit: ApprovedWrite,
    hashes: &[ChunkId],
    bytes: &mut [u8],
) {
    bytes[..4].copy_from_slice(KIND);
    bytes[4..12].copy_from_slice(&dataset.0.to_be_bytes());
    bytes[12..20].copy_from_slice(&edit.inode.to_be_bytes());
    bytes[20..28].copy_from_slice(&edit.generation.to_be_bytes());
    bytes[28..36].copy_from_slice(&edit.predecessor_change.to_be_bytes());
    bytes[36..44].copy_from_slice(&edit.offset.to_be_bytes());
    bytes[44..52].copy_from_slice(&edit.timestamp.seconds.to_be_bytes());
    bytes[52..56].copy_from_slice(&edit.timestamp.nanos.to_be_bytes());
    for (hash, target) in hashes.iter().zip(bytes[HEADER..].as_chunks_mut::<32>().0) {
        *target = hash.0;
    }
}

pub(super) struct Hashes<'a> {
    singleton: Option<ChunkId>,
    explicit: &'a [[u8; 32]],
}

impl Hashes<'_> {
    fn iter(&self) -> impl Iterator<Item = ChunkId> {
        self.singleton
            .into_iter()
            .chain(self.explicit.iter().copied().map(ChunkId))
    }
}

pub(super) fn decode<'a>(
    record: &Record,
    bytes: &'a [u8],
    epoch: u64,
) -> Result<(ApprovedWrite, Hashes<'a>)> {
    if bytes.len() < HEADER || !bytes.starts_with(KIND) {
        return Err(corrupt());
    }
    let read64 = |at| model::binary::read_u64_be(&bytes[at..at + 8]);
    let edit = ApprovedWrite {
        inode: read64(12)?,
        generation: read64(20)?,
        predecessor_change: read64(28)?,
        offset: read64(36)?,
        timestamp: contracts::files::FileTime {
            seconds: read64(44)? as i64,
            nanos: model::binary::read_u32_be(&bytes[52..56])?,
        },
        bytes: u32::try_from(record.payload_bytes()).map_err(|_| corrupt())?,
    };
    let (hashes, tail) = bytes[HEADER..].as_chunks::<32>();
    if edit.inode == 0
        || edit.generation == 0
        || edit.generation != epoch
        || edit.timestamp.nanos >= 1_000_000_000
        || check_range(edit.offset, edit.bytes as usize).is_err()
        || !tail.is_empty()
    {
        return Err(corrupt());
    }
    let fragments = count(edit.offset, edit.bytes as usize);
    if hashes.len() != stored_hashes(fragments) {
        return Err(corrupt());
    }
    Ok((
        edit,
        Hashes {
            singleton: (fragments == 1).then(|| ChunkId(record.extent().hash())),
            explicit: hashes,
        },
    ))
}

pub(super) fn descriptor_bytes(fragments: usize) -> usize {
    HEADER + 32 * stored_hashes(fragments)
}

pub(super) fn stored_hashes(fragments: usize) -> usize {
    if fragments == 1 { 0 } else { fragments }
}

pub(super) struct RangeBody {
    edit: ApprovedWrite,
    address: Address,
    hashes: [ChunkId; FRAGMENTS],
    _memory: MemoryLease,
}

impl RangeBody {
    pub fn new(
        edit: ApprovedWrite,
        payload: &Payload<'_>,
        hashes: Hashes<'_>,
        memory: MemoryLease,
    ) -> Result<Self> {
        let address = payload.segment_address(0, edit.bytes as usize)?;
        let mut retained = [ChunkId([0; 32]); FRAGMENTS];
        for (target, hash) in retained.iter_mut().zip(hashes.iter()) {
            *target = hash;
        }
        Ok(Self {
            edit,
            address,
            hashes: retained,
            _memory: memory,
        })
    }
}

impl filesystem::ApprovedPayload for RangeBody {
    fn copy_range(
        &self,
        snapshot: &Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= u64::from(self.edit.bytes))
            .ok_or_else(corrupt)?;
        let wanted = offset as usize..end as usize;
        let _scratch = snapshot.reserve_memory(BLOCK_BYTES)?;
        let mut block = [0; BLOCK_BYTES];
        for (fragment, hash) in self.edit.fragments().map_err(file_error)?.zip(&self.hashes) {
            let from = wanted.start.max(fragment.payload.start);
            let through = wanted.end.min(fragment.payload.end);
            if from >= through {
                continue;
            }
            let mut address = self.address;
            address.offset += fragment.payload.start as u32;
            let bytes = &mut block[..fragment.payload.len()];
            snapshot.read_bytes(address, bytes)?;
            verify(bytes, *hash)?;
            output.write_all(
                &bytes[from - fragment.payload.start..through - fragment.payload.start],
            )?;
        }
        Ok(())
    }
}

fn verify(bytes: &[u8], hash: ChunkId) -> Result<()> {
    if ChunkId::from_bytes(bytes) == hash {
        Ok(())
    } else {
        Err(corrupt())
    }
}

pub(super) fn checkpoint_cost(files: &Files, edit: ApprovedWrite) -> Result<WriteCost> {
    let hash = ChunkId([0; 32]);
    let raw_frame = [crate::blob::journal::Frame::raw(hash, BLOCK_BYTES as u32)];
    // Named receipt IDs come from the durable lane sequence. Use a placeholder
    // here because preflight only needs the maximum encoded key and value sizes.
    let receipt = PreparedReceipt {
        dataset_id: files.dataset_id(),
        operation_id: OperationId(1),
        content_hash: hash,
        logical_bytes: BLOCK_BYTES as u64,
    };
    let fragments = count(edit.offset, edit.bytes as usize);
    let (operations, bytes) = files
        .approved_write_checkpoint_cost(edit)
        .map_err(file_error)?;
    let per_block = crate::blob::journal::checkpoint_cost(&receipt, &raw_frame)
        + crate::blob::journal::checkpoint_counter_cost(files.dataset_id());
    let edges = edit
        .fragments()
        .map_err(file_error)?
        .filter(|part| !part.is_full())
        .count();
    let block_cost = WriteCost {
        operations: (per_block.operations + 5) * fragments,
        bytes: (per_block.bytes + 256 + 2 * BLOCK_BYTES) * fragments,
    };
    let edge_cost = WriteCost {
        operations: 24 * edges,
        bytes: 3 * BLOCK_BYTES * edges + 4096 * edges,
    };
    Ok(WriteCost {
        operations: operations + 8,
        bytes: bytes + 512,
    } + block_cost
        + edge_cost)
}

pub(super) fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    decision: &Decision<'_>,
    edit: ApprovedWrite,
    hashes: Hashes<'_>,
) -> Result<Transaction<'store>> {
    let writer = files.adopt_journal_checkpoint(tx).map_err(file_error)?;
    let mut hashes = hashes.iter().enumerate();
    let mut edge_scratch: Option<(Vec<u8>, MemoryLease)> = None;
    files
        .stage_approved_write(&writer, edit, |fragment, source| {
            let (part, hash) = hashes
                .next()
                .ok_or_else(|| filesystem::model::Error::Storage(corrupt()))?;
            writer
                .with_native(|raw| {
                    stage_fragment(StageFragmentInput {
                        tx: raw,
                        pool,
                        payload: &payload,
                        fragment,
                        source,
                        receipt: PreparedReceipt {
                            dataset_id: files.dataset_id(),
                            operation_id: OperationId(
                                payload.operation_id_for(decision, part as u8),
                            ),
                            content_hash: hash,
                            logical_bytes: BLOCK_BYTES as u64,
                        },
                        edge_scratch: &mut edge_scratch,
                    })
                })
                .map_err(filesystem::model::Error::Storage)
        })
        .map_err(file_error)?;
    writer.into_staged_native()
}

struct StageFragmentInput<'a, 'p, 'store> {
    tx: &'a mut Transaction<'store>,
    pool: &'a Pool,
    payload: &'a Payload<'p>,
    fragment: WriteFragment,
    source: Option<WriteSource>,
    receipt: PreparedReceipt,
    edge_scratch: &'a mut Option<(Vec<u8>, MemoryLease)>,
}

fn stage_fragment(input: StageFragmentInput<'_, '_, '_>) -> Result<PreparedReceipt> {
    let StageFragmentInput {
        tx,
        pool,
        payload,
        fragment,
        source,
        mut receipt,
        edge_scratch,
    } = input;
    let start = fragment.payload.start as u64;
    let hash = receipt.content_hash;
    let frame = |hash| [crate::blob::journal::Frame::raw(hash, BLOCK_BYTES as u32)];
    let (encoded, reclaim_edge) = if fragment.is_full() {
        (
            pool.blob.restore_encoded(
                &receipt,
                &frame(hash),
                |_, _| unreachable!(),
                Some(&|offset, length| payload.segment_address(start + offset, length)),
            )?,
            false,
        )
    } else {
        let (mut block, memory) = match edge_scratch.take() {
            Some((mut reused, lease)) => {
                reused.fill(0);
                (reused, lease)
            }
            None => {
                let lease = pool.store.reserve_memory(BLOCK_BYTES)?;
                (vec![0; BLOCK_BYTES], lease)
            }
        };
        match source {
            Some(WriteSource::Block(old)) => {
                let block_arr: &mut [u8; BLOCK_BYTES] =
                    block.as_mut_slice().try_into().map_err(|_| corrupt())?;
                pool.blob.read_files_block_in(tx, &old, block_arr)?;
            }
            Some(WriteSource::Base {
                receipt,
                offset,
                visible,
            }) => {
                let view = pool.store.snapshot()?;
                pool.blob.read_range_at(
                    &view,
                    &receipt,
                    offset,
                    visible as u64,
                    &mut std::io::Cursor::new(&mut block[..visible]),
                )?;
            }
            None => {}
        }
        let modified = &mut block[fragment.within..fragment.within + fragment.payload.len()];
        payload.read_part(start, modified)?;
        verify(modified, hash)?;
        let encoded = pool
            .blob
            .encode_checkpoint_block(receipt.dataset_id, block, memory)?;
        receipt.content_hash = encoded.content_hash();
        (encoded, true)
    };
    let prepared = pool
        .blob
        .prepare_files_encoded_in(tx, &[&encoded], &[receipt.operation_id])?;
    if reclaim_edge {
        *edge_scratch = encoded.reclaim_checkpoint_block();
    }
    if prepared.as_slice() != std::slice::from_ref(&receipt) {
        return Err(corrupt());
    }
    Ok(receipt)
}
