//! Bounded Files overwrite records stored as one approved Volume extent.
use filesystem::{BLOCK_BYTES, JournalBlockEdit, JournalEditKind, model::Time};
use model::{ChunkId, Error, OperationId, PreparedReceipt, Result};
use std::{
    cell::Cell,
    num::NonZeroU128,
    time::{Duration, Instant},
};
use volume::{
    PAGE_BYTES, Store,
    journal::{Append, ApprovedExtent, Record, Shard},
};

fn publish(
    append: Append<'_>,
    mutation: &[u8],
    edits: usize,
    started: Option<Instant>,
    install: impl FnOnce(&Record) -> Result<()>,
) -> Result<()> {
    let Some(started) = started else {
        return append.publish_projecting(mutation, None, install);
    };
    let staged = Instant::now();
    let flush = Cell::new((Duration::ZERO, Duration::ZERO));
    let observe = |payload, proof| flush.set((payload, proof));
    append.publish_projecting(mutation, Some(&observe), |record| {
        let visible = Instant::now();
        install(record)?;
        let (payload, proof) = flush.get();
        eprintln!("files_approval seq={} edits={edits} stage_ns={} payload_sync_ns={} proof_ns={} install_ns={}",
            record.sequence(), (staged-started).as_nanos(), payload.as_nanos(), proof.as_nanos(), visible.elapsed().as_nanos());
        Ok(())
    })
}

const MAGIC: &[u8; 8] = b"GJFW0001";
const GROUP_MAGIC: &[u8; 8] = b"GJFW0002";
const MIXED_GROUP_MAGIC: &[u8; 8] = b"GJFW0003";
const REUSE_MAGIC: &[u8; 8] = b"GJFW0004";
const REUSE_GROUP_MAGIC: &[u8; 8] = b"GJFW0005";
const EOF_APPEND_MAGIC: &[u8; 8] = b"GJFW0006";
const REUSE_BYTES: usize = MUTATION_BYTES + 16 + 32;
const MUTATION_BYTES: usize = 68;
const WRITE_BYTES: usize = MUTATION_BYTES - MAGIC.len();
pub(super) const EDIT_BYTES: usize = WRITE_BYTES - 16;
const GROUP_EDIT_BYTES: usize = WRITE_BYTES + 32;
const REUSE_GROUP_EDIT_BYTES: usize = GROUP_EDIT_BYTES + 16;
const MAX_GROUP_WRITES: usize = 4;
const _: () = assert!(MAX_GROUP_WRITES <= filesystem::MAX_JOURNAL_OVERWRITES);
const MAX_GROUP_MUTATION_BYTES: usize = GROUP_MAGIC.len() + MAX_GROUP_WRITES * GROUP_EDIT_BYTES;
const MAX_REUSE_GROUP_MUTATION_BYTES: usize =
    REUSE_GROUP_MAGIC.len() + MAX_GROUP_WRITES * REUSE_GROUP_EDIT_BYTES;
const _: () = assert!(MAX_REUSE_GROUP_MUTATION_BYTES <= volume::journal::MAX_MUTATION_BYTES);

#[derive(Clone, Copy)]
enum GroupFormat {
    SingleInode,
    MixedInodes,
    Reused,
}

impl GroupFormat {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::SingleInode => GROUP_MAGIC,
            Self::MixedInodes => MIXED_GROUP_MAGIC,
            Self::Reused => REUSE_GROUP_MAGIC,
        }
    }

    fn valid(self, writes: &[FileWrite]) -> bool {
        match self {
            Self::SingleInode => valid_group(writes),
            Self::MixedInodes => valid_mixed_group(writes),
            Self::Reused => valid_group(writes) || valid_mixed_group(writes),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileWrite {
    pub edit: JournalBlockEdit,
    pub operation: OperationId,
}

impl FileWrite {
    pub(super) fn validate(self) -> Result<()> {
        if !self.valid() {
            return Err(Error::InvalidArgument("invalid Files journal block edit"));
        }
        Ok(())
    }
    fn valid(self) -> bool {
        let block = BLOCK_BYTES as u64;
        let edit = self.edit;
        edit.inode != 0
            && edit.generation != 0
            && self.operation.0 != 0
            && (1..u64::MAX).contains(&edit.predecessor_change)
            && edit.offset.is_multiple_of(block)
            && edit
                .offset
                .checked_add(block)
                .is_some_and(|end| end <= i64::MAX as u64)
            && edit.timestamp.nanos < 1_000_000_000
    }

    fn encode(self) -> Result<[u8; MUTATION_BYTES]> {
        self.validate()?;
        let edit = self.edit;
        let mut bytes = [0; MUTATION_BYTES];
        let magic = match edit.kind {
            JournalEditKind::Overwrite => MAGIC,
            JournalEditKind::AppendAtEof => EOF_APPEND_MAGIC,
        };
        bytes[..8].copy_from_slice(magic);
        encode_edit(edit, &mut bytes[8..52]);
        bytes[52..68].copy_from_slice(&self.operation.0.to_be_bytes());
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ApprovedWrite {
    pub write: FileWrite,
    pub approved: ApprovedExtent,
}

pub(super) fn decode(record: &Record) -> Result<ApprovedWrite> {
    let bytes = record.mutation();
    if record.is_framed()
        || record.payload_bytes() != BLOCK_BYTES as u64
        || bytes.len() != MUTATION_BYTES
    {
        return Err(corrupt());
    }
    let kind = match &bytes[..8] {
        magic if magic == MAGIC => JournalEditKind::Overwrite,
        magic if magic == EOF_APPEND_MAGIC => JournalEditKind::AppendAtEof,
        _ => return Err(corrupt()),
    };
    Ok(ApprovedWrite {
        write: decode_write(&bytes[MAGIC.len()..], kind)?,
        approved: record.approved_extent(),
    })
}

pub(super) fn encode_edit(edit: JournalBlockEdit, out: &mut [u8]) {
    out[0..8].copy_from_slice(&edit.inode.to_be_bytes());
    out[8..16].copy_from_slice(&edit.generation.to_be_bytes());
    out[16..24].copy_from_slice(&edit.offset.to_be_bytes());
    out[24..32].copy_from_slice(&edit.predecessor_change.to_be_bytes());
    out[32..40].copy_from_slice(&edit.timestamp.seconds.to_be_bytes());
    out[40..44].copy_from_slice(&edit.timestamp.nanos.to_be_bytes());
}

pub(super) fn decode_edit(bytes: &[u8], kind: JournalEditKind) -> JournalBlockEdit {
    JournalBlockEdit {
        kind,
        inode: u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        generation: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        offset: u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        predecessor_change: u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        timestamp: Time {
            seconds: i64::from_be_bytes(bytes[32..40].try_into().unwrap()),
            nanos: u32::from_be_bytes(bytes[40..44].try_into().unwrap()),
        },
    }
}

fn decode_write(bytes: &[u8], kind: JournalEditKind) -> Result<FileWrite> {
    let write = FileWrite {
        edit: decode_edit(bytes, kind),
        operation: OperationId(u128::from_be_bytes(
            bytes[EDIT_BYTES..WRITE_BYTES].try_into().unwrap(),
        )),
    };
    if !write.valid() {
        return Err(corrupt());
    }
    Ok(write)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ApprovedEdit {
    pub write: FileWrite,
    pub payload_offset: u64,
    pub hash: ChunkId,
    pub reused_operation: Option<OperationId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GroupEdit {
    write: FileWrite,
    hash: ChunkId,
    reuse: Option<NonZeroU128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ApprovedGroup {
    pub approved: ApprovedExtent,
    edits: [GroupEdit; MAX_GROUP_WRITES],
    len: usize,
}

impl ApprovedGroup {
    pub(super) fn singleton(single: ApprovedWrite) -> Self {
        Self {
            approved: single.approved,
            edits: [GroupEdit {
                write: single.write,
                hash: ChunkId(single.approved.extent().hash()),
                reuse: None,
            }; MAX_GROUP_WRITES],
            len: 1,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn edits(&self) -> impl ExactSizeIterator<Item = ApprovedEdit> + '_ {
        let mut offset = 0;
        self.edits[..self.len()].iter().map(move |edit| {
            let payload_offset = offset;
            if edit.reuse.is_none() {
                offset += BLOCK_BYTES as u64;
            }
            ApprovedEdit {
                write: edit.write,
                payload_offset,
                hash: edit.hash,
                reused_operation: edit.reuse.map(|id| OperationId(id.get())),
            }
        })
    }
}

fn valid_group(writes: &[FileWrite]) -> bool {
    let first = writes[0].edit;
    writes.iter().enumerate().all(|(index, write)| {
        let current = write.edit;
        write.valid()
            && current.kind == JournalEditKind::Overwrite
            && current.inode == first.inode
            && current.generation == first.generation
            && first.predecessor_change.checked_add(index as u64)
                == Some(current.predecessor_change)
            && !writes[..index].iter().any(|previous| {
                previous.edit.offset == current.offset || previous.operation == write.operation
            })
    })
}

fn valid_mixed_group(writes: &[FileWrite]) -> bool {
    if !writes[1..]
        .iter()
        .any(|write| write.edit.inode != writes[0].edit.inode)
    {
        return false;
    }
    writes.iter().enumerate().all(|(index, write)| {
        let current = write.edit;
        if !write.valid() || current.kind != JournalEditKind::Overwrite {
            return false;
        }
        let mut predecessor = None;
        for previous in writes[..index].iter().rev() {
            if previous.operation == write.operation {
                return false;
            }
            if previous.edit.inode == current.inode {
                if previous.edit.generation != current.generation
                    || previous.edit.offset == current.offset
                {
                    return false;
                }
                predecessor.get_or_insert(previous.edit.predecessor_change);
            }
        }
        predecessor.is_none_or(|change| change.checked_add(1) == Some(current.predecessor_change))
    })
}

pub(super) fn decode_group(record: &Record) -> Result<ApprovedGroup> {
    let approved = record.approved_extent();
    let bytes = record.mutation();
    let (format, entries) = if bytes.starts_with(REUSE_MAGIC) {
        if !record.is_framed() || record.payload_bytes() != 0 || bytes.len() != REUSE_BYTES {
            return Err(corrupt());
        }
        let stored = NonZeroU128::new(u128::from_be_bytes(
            bytes[MUTATION_BYTES..][..16].try_into().unwrap(),
        ))
        .ok_or_else(corrupt)?;
        let write = decode_write(&bytes[8..MUTATION_BYTES], JournalEditKind::Overwrite)?;
        if stored.get() == write.operation.0 {
            return Err(corrupt());
        }
        let mut group = ApprovedGroup::singleton(ApprovedWrite { write, approved });
        group.edits[0].hash = ChunkId(bytes[MUTATION_BYTES + 16..].try_into().unwrap());
        group.edits[0].reuse = Some(stored);
        return Ok(group);
    } else if let Some(entries) = bytes.strip_prefix(REUSE_GROUP_MAGIC) {
        if !record.is_framed() {
            return Err(corrupt());
        }
        (GroupFormat::Reused, entries)
    } else if let Some(entries) = bytes.strip_prefix(GROUP_MAGIC) {
        (GroupFormat::SingleInode, entries)
    } else if let Some(entries) = bytes.strip_prefix(MIXED_GROUP_MAGIC) {
        if !record.is_framed() {
            return Err(corrupt());
        }
        (GroupFormat::MixedInodes, entries)
    } else {
        return decode(record).map(ApprovedGroup::singleton);
    };
    let reused_format = matches!(format, GroupFormat::Reused);
    let entry_bytes = if reused_format {
        REUSE_GROUP_EDIT_BYTES
    } else {
        GROUP_EDIT_BYTES
    };
    let len = entries.len() / entry_bytes;
    if !(2..=MAX_GROUP_WRITES).contains(&len)
        || !entries.len().is_multiple_of(entry_bytes)
        || (!record.is_framed() && approved.extent().hash() == [0; 32])
    {
        return Err(corrupt());
    }
    let first = decode_write(&entries[..WRITE_BYTES], JournalEditKind::Overwrite)?;
    let mut writes = [first; MAX_GROUP_WRITES];
    let mut group = ApprovedGroup {
        approved,
        edits: [GroupEdit {
            write: first,
            hash: ChunkId([0; 32]),
            reuse: None,
        }; MAX_GROUP_WRITES],
        len,
    };
    let mut raw_count = 0;
    for (index, entry) in entries.chunks_exact(entry_bytes).enumerate() {
        let write = if index == 0 {
            first
        } else {
            decode_write(&entry[..WRITE_BYTES], JournalEditKind::Overwrite)?
        };
        writes[index] = write;
        let reuse = if reused_format {
            NonZeroU128::new(u128::from_be_bytes(
                entry[GROUP_EDIT_BYTES..].try_into().unwrap(),
            ))
        } else {
            None
        };
        raw_count += usize::from(reuse.is_none());
        group.edits[index] = GroupEdit {
            write,
            hash: ChunkId(entry[WRITE_BYTES..GROUP_EDIT_BYTES].try_into().unwrap()),
            reuse,
        };
    }
    if !format.valid(&writes[..len])
        || record.payload_bytes() != (raw_count * BLOCK_BYTES) as u64
        || (reused_format
            && (raw_count == len
                || group.edits[..len].iter().any(|edit| {
                    edit.reuse.is_some_and(|id| {
                        writes[..len]
                            .iter()
                            .any(|write| write.operation.0 == id.get())
                    })
                })))
    {
        return Err(corrupt());
    }
    Ok(group)
}

/// Reopen a framed Files group by authenticating every block of its exact payload.
pub(super) fn verify_group_frames(
    record: &Record,
    store: &Store,
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    if !record.is_framed() {
        return Err(corrupt());
    }
    let group = decode_group(record)?;
    let mut scratch = [0; PAGE_BYTES];
    let read_limit = PAGE_BYTES.min(store.limits().max_transfer_bytes);
    for edit in group.edits().filter(|edit| edit.reused_operation.is_none()) {
        let mut hash = blake3::Hasher::new();
        let mut remaining = BLOCK_BYTES;
        let mut offset = edit.payload_offset;
        while remaining != 0 {
            let count = remaining.min(read_limit);
            read(offset, &mut scratch[..count])?;
            hash.update(&scratch[..count]);
            offset += count as u64;
            remaining -= count;
        }
        if hash.finalize().as_bytes() != &edit.hash.0 {
            return Err(Error::Corruption(
                "approved Files journal block digest differs".into(),
            ));
        }
    }
    Ok(())
}

/// Approve ordered, disjoint writes as one Volume extent with checked blocks.
/// The caller holds the Files mutation gate while deriving operation IDs and publishing.
pub(super) fn append_group(
    shard: &Shard,
    overwrites: &[JournalBlockEdit],
    blocks: &[&[u8; BLOCK_BYTES]],
    install: impl FnOnce(ApprovedGroup) -> Result<()>,
) -> Result<()> {
    let started = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
    let (mutation, used) = encode_group(shard, overwrites, blocks)?;
    let append =
        shard.append_frames_with_proof(&[], blocks.iter().map(|block| block.as_slice()))?;
    publish(
        append,
        &mutation[..used],
        overwrites.len(),
        started,
        |record| install(decode_group(record)?),
    )
}

/// Publish one group, carrying bodies only for edits that need a new block receipt.
pub(super) fn append_group_reusing(
    shard: &Shard,
    overwrites: &[JournalBlockEdit],
    blocks: &[&[u8; BLOCK_BYTES]],
    reused: &[Option<PreparedReceipt>],
    install: impl FnOnce(ApprovedGroup) -> Result<()>,
) -> Result<()> {
    if reused.len() != overwrites.len() {
        return Err(Error::InvalidArgument("invalid Files group reuse count"));
    }
    if reused.iter().all(Option::is_none) {
        return append_group(shard, overwrites, blocks, install);
    }
    let started = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
    let (writes, _) = group_writes(shard, overwrites, blocks.len())?;
    let writes = &writes[..overwrites.len()];
    let mut mutation = [0; MAX_REUSE_GROUP_MUTATION_BYTES];
    mutation[..REUSE_GROUP_MAGIC.len()].copy_from_slice(REUSE_GROUP_MAGIC);
    let used = REUSE_GROUP_MAGIC.len() + writes.len() * REUSE_GROUP_EDIT_BYTES;
    for (((entry, write), block), receipt) in mutation[REUSE_GROUP_MAGIC.len()..used]
        .chunks_exact_mut(REUSE_GROUP_EDIT_BYTES)
        .zip(writes)
        .zip(blocks)
        .zip(reused)
    {
        let hash = if let Some(receipt) = receipt {
            if receipt.logical_bytes != BLOCK_BYTES as u64
                || receipt.operation_id.0 == 0
                || writes
                    .iter()
                    .any(|write| write.operation == receipt.operation_id)
            {
                return Err(Error::InvalidArgument(
                    "invalid retained Files group receipt",
                ));
            }
            entry[GROUP_EDIT_BYTES..].copy_from_slice(&receipt.operation_id.0.to_be_bytes());
            receipt.content_hash
        } else {
            ChunkId::from_bytes(block.as_slice())
        };
        entry[..WRITE_BYTES].copy_from_slice(&write.encode()?[MAGIC.len()..]);
        entry[WRITE_BYTES..GROUP_EDIT_BYTES].copy_from_slice(&hash.0);
    }
    let append = if reused.iter().all(Option::is_some) {
        shard.append_proof_only()?
    } else {
        let raw = blocks
            .iter()
            .zip(reused)
            .filter_map(|(block, reuse)| reuse.is_none().then_some(block.as_slice()));
        shard.append_frames_with_proof(&[], raw)?
    };
    publish(
        append,
        &mutation[..used],
        overwrites.len(),
        started,
        |record| install(decode_group(record)?),
    )
}

fn encode_group(
    shard: &Shard,
    overwrites: &[JournalBlockEdit],
    blocks: &[&[u8; BLOCK_BYTES]],
) -> Result<([u8; MAX_GROUP_MUTATION_BYTES], usize)> {
    let len = overwrites.len();
    let (writes, format) = group_writes(shard, overwrites, blocks.len())?;
    let mut mutation = [0; MAX_GROUP_MUTATION_BYTES];
    mutation[..GROUP_MAGIC.len()].copy_from_slice(format.magic());
    let used = GROUP_MAGIC.len() + len * GROUP_EDIT_BYTES;
    for ((entry, write), block) in mutation[GROUP_MAGIC.len()..used]
        .chunks_exact_mut(GROUP_EDIT_BYTES)
        .zip(writes)
        .zip(blocks)
    {
        entry[..WRITE_BYTES].copy_from_slice(&write.encode()?[MAGIC.len()..]);
        entry[WRITE_BYTES..].copy_from_slice(&ChunkId::from_bytes(block.as_slice()).0);
    }
    Ok((mutation, used))
}

fn group_writes(
    shard: &Shard,
    overwrites: &[JournalBlockEdit],
    blocks: usize,
) -> Result<([FileWrite; MAX_GROUP_WRITES], GroupFormat)> {
    let len = overwrites.len();
    if !shard.is_segmented() || !(2..=MAX_GROUP_WRITES).contains(&len) || blocks != len {
        return Err(Error::InvalidArgument(
            "invalid Files journal overwrite group",
        ));
    }
    let mut writes = [FileWrite {
        edit: overwrites[0],
        operation: OperationId(0),
    }; MAX_GROUP_WRITES];
    let mut operations = [0; MAX_GROUP_WRITES];
    shard.next_operation_ids(&mut operations[..len])?;
    for ((write, overwrite), operation) in writes.iter_mut().zip(overwrites).zip(operations) {
        *write = FileWrite {
            edit: *overwrite,
            operation: OperationId(operation),
        };
    }
    let format = if valid_group(&writes[..len]) {
        GroupFormat::SingleInode
    } else if valid_mixed_group(&writes[..len]) {
        GroupFormat::MixedInodes
    } else {
        return Err(Error::InvalidArgument(
            "invalid Files journal overwrite group",
        ));
    };
    Ok((writes, format))
}

/// Visit a bounded prefix in approval units. Each returned group occupies one cursor step.
pub(super) fn visit_pending_groups(
    shard: &Shard,
    maximum: u64,
    mut visit: impl FnMut(ApprovedGroup) -> Result<()>,
) -> Result<()> {
    shard.visit_pending_prefix(maximum, |record| visit(decode_group(record)?))
}

/// The Files owner validates the inode and serializes publication with installing its live view.
pub(super) fn append(
    shard: &Shard,
    write: FileWrite,
    bytes: &[u8; BLOCK_BYTES],
    install: impl FnOnce(ApprovedWrite) -> Result<()>,
) -> Result<()> {
    let started = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
    if !shard.is_segmented() {
        return Err(Error::InvalidArgument("Files journal must be segmented"));
    }
    let mutation = write.encode()?;
    publish(
        shard.append_single_transfer(bytes)?,
        &mutation,
        1,
        started,
        |record| install(decode(record)?),
    )
}

pub(super) fn append_reused(
    shard: &Shard,
    write: FileWrite,
    receipt: &model::PreparedReceipt,
    install: impl FnOnce(ApprovedGroup) -> Result<()>,
) -> Result<()> {
    if write.edit.kind != JournalEditKind::Overwrite
        || receipt.operation_id.0 == 0
        || receipt.operation_id == write.operation
    {
        return Err(corrupt());
    }
    let started = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
    let mut mutation = [0; REUSE_BYTES];
    mutation[..MUTATION_BYTES].copy_from_slice(&write.encode()?);
    mutation[..8].copy_from_slice(REUSE_MAGIC);
    mutation[MUTATION_BYTES..MUTATION_BYTES + 16]
        .copy_from_slice(&receipt.operation_id.0.to_be_bytes());
    mutation[MUTATION_BYTES + 16..].copy_from_slice(&receipt.content_hash.0);
    publish(
        shard.append_proof_only()?,
        &mutation,
        1,
        started,
        |record| install(decode_group(record)?),
    )
}

/// Visit only the approved, uncheckpointed prefix. The callback must not reenter the shard.
#[cfg(test)]
pub(super) fn visit_pending_prefix(
    shard: &Shard,
    maximum: u64,
    mut visit: impl FnMut(ApprovedWrite) -> Result<()>,
) -> Result<()> {
    shard.visit_pending_prefix(maximum, |record| visit(decode(record)?))
}

#[cfg(test)]
pub(super) fn read(
    shard: &Shard,
    write: ApprovedWrite,
    output: &mut [u8; BLOCK_BYTES],
) -> Result<()> {
    shard.read_payload(write.approved.extent(), output)
}

fn corrupt() -> Error {
    Error::Corruption("invalid Files journal overwrite record".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, os::unix::fs::FileExt, sync::Arc};
    use volume::{Limits, Store, device::Group};

    #[test]
    fn grouped_reuse_packs_only_raw_bodies_and_verifies_them_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let journal = dir.path().join("files");
        let store = Arc::new(Store::new(
            Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);
        let shard = Shard::create_segmented_with_frame_verifier(
            &journal,
            store.clone(),
            5,
            verify_group_frames,
        )?;
        let data = [vec![7; BLOCK_BYTES], vec![8; BLOCK_BYTES]];
        let blocks = data
            .each_ref()
            .map(|body| body.as_slice().try_into().unwrap());
        let receipts = std::array::from_fn::<_, 2, _>(|index| PreparedReceipt {
            dataset_id: model::DatasetId(9),
            operation_id: OperationId((1 << 127) | (index + 1) as u128),
            content_hash: ChunkId::from_bytes(&data[index]),
            logical_bytes: BLOCK_BYTES as u64,
        });
        let first = [2, 3].map(|inode| JournalBlockEdit {
            kind: JournalEditKind::Overwrite,
            inode,
            generation: 1,
            offset: 0,
            predecessor_change: 5,
            timestamp: Time {
                seconds: 9,
                nanos: 0,
            },
        });
        let mut collides = receipts[0].clone();
        collides.operation_id = OperationId(shard.next_operation_id_for_part(1)?);
        assert!(matches!(
            append_group_reusing(
                &shard,
                &first,
                &blocks,
                &[Some(collides), None],
                |_| unreachable!()
            ),
            Err(Error::InvalidArgument(_))
        ));
        let tail = shard.committed_payload_tail();
        let masks = [[true, true], [true, false], [false, true], [false, false]];
        for (index, mask) in masks.into_iter().enumerate() {
            let writes = first.map(|write| JournalBlockEdit {
                predecessor_change: write.predecessor_change + index as u64,
                ..write
            });
            let reused = std::array::from_fn::<_, 2, _>(|i| mask[i].then(|| receipts[i].clone()));
            append_group_reusing(&shard, &writes, &blocks, &reused, |group| {
                assert_eq!(group.approved.sequence(), index as u64 + 1);
                assert_eq!(group.len(), 2);
                Ok(())
            })?;
            if index == 0 {
                assert_eq!(shard.committed_payload_tail(), tail);
                assert!(!journal.join("payload-0000000000000000").exists());
            }
        }
        assert_eq!(
            shard.committed_payload_tail(),
            tail + (4 * BLOCK_BYTES) as u64
        );
        drop((shard, store));

        let reopen = || {
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(&image))?,
                Limits::default(),
            )?);
            Shard::open_with_frame_verifier(&journal, store, 5, verify_group_frames)
        };
        let shard = reopen()?;
        let mut position = 0;
        let mut damage = None;
        let mut output = vec![0; BLOCK_BYTES];
        shard.visit_pending(|record| {
            let mask = masks[position];
            let magic = if position == 3 {
                MIXED_GROUP_MAGIC
            } else {
                REUSE_GROUP_MAGIC
            };
            assert!(record.mutation().starts_with(magic));
            let group = decode_group(record)?;
            let mut raw = 0;
            for (i, edit) in group.edits().enumerate() {
                assert_eq!(edit.hash, receipts[i].content_hash);
                assert_eq!(
                    edit.reused_operation,
                    mask[i].then_some(receipts[i].operation_id)
                );
                if !mask[i] {
                    assert_eq!(edit.payload_offset, raw as u64 * BLOCK_BYTES as u64);
                    shard.read_part(group.approved.extent(), edit.payload_offset, &mut output)?;
                    assert_eq!(output, data[i]);
                    if position == 1 {
                        damage = Some(shard.segment_address(
                            group.approved.extent(),
                            edit.payload_offset,
                            BLOCK_BYTES,
                        )?);
                    }
                    raw += 1;
                }
            }
            assert_eq!(record.payload_bytes(), (raw * BLOCK_BYTES) as u64);
            position += 1;
            Ok(())
        })?;
        assert_eq!(position, masks.len());
        drop(shard);
        let address = damage.unwrap();
        let file = OpenOptions::new()
            .write(true)
            .open(journal.join(format!("payload-{:016x}", address.segment)))?;
        file.write_all_at(&[99], u64::from(address.offset))?;
        file.sync_data()?;
        assert!(
            matches!(reopen(), Err(Error::Corruption(message)) if message.contains("block digest differs"))
        );
        Ok(())
    }

    #[test]
    fn grouped_approval_reopens_with_individual_hashes_and_one_cursor_step() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let journal = dir.path().join("files");
        let store = Arc::new(Store::new(
            Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);
        let shard = Shard::create_segmented_with_frame_verifier(
            &journal,
            store.clone(),
            5,
            verify_group_frames,
        )?;
        let single = FileWrite {
            edit: JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: 8,
                generation: 2,
                offset: 0,
                predecessor_change: 5,
                timestamp: Time {
                    seconds: 9,
                    nanos: 0,
                },
            },
            operation: OperationId(shard.next_operation_id()?),
        };
        append(&shard, single, &[1; BLOCK_BYTES], |_| Ok(()))?;

        let writes = [0, 3, 1, 6].map(|block| JournalBlockEdit {
            offset: block * BLOCK_BYTES as u64,
            ..single.edit
        });
        let mut writes = writes;
        for (index, write) in writes.iter_mut().enumerate() {
            write.predecessor_change += index as u64 + 1;
        }
        let bodies = [
            [2; BLOCK_BYTES],
            [3; BLOCK_BYTES],
            [4; BLOCK_BYTES],
            [5; BLOCK_BYTES],
        ];
        let blocks = [&bodies[0], &bodies[1], &bodies[2], &bodies[3]];
        let mut duplicate = writes;
        duplicate[1].offset = duplicate[0].offset;
        assert!(matches!(
            append_group(&shard, &duplicate, &blocks, |_| unreachable!()),
            Err(Error::InvalidArgument(_))
        ));
        let operations = || {
            (0..MAX_GROUP_WRITES)
                .map(|part| {
                    shard
                        .next_operation_id_for_part(part as u8)
                        .map(OperationId)
                })
                .collect::<Result<Vec<_>>>()
        };
        let raw_operations = operations()?;
        let (legacy_mutation, used) = encode_group(&shard, &writes, &blocks)?;
        let raw = shard
            .append_frames(&[], blocks.iter().map(|block| block.as_slice()))?
            .publish(&legacy_mutation[..used])?;
        assert_eq!(raw.sequence(), 2);
        assert!(!raw.is_framed());
        let framed_writes = writes.map(|write| JournalBlockEdit {
            predecessor_change: write.predecessor_change + MAX_GROUP_WRITES as u64,
            ..write
        });
        let framed_operations = operations()?;
        append_group(&shard, &framed_writes, &blocks, |group| {
            assert_eq!(group.approved.sequence(), 3);
            assert_eq!(group.approved.extent().hash(), [0; 32]);
            assert_eq!(group.len(), 4);
            Ok(())
        })?;
        drop((raw, shard, store));

        let replay_limits = Limits {
            max_transfer_bytes: PAGE_BYTES / 2,
            ..Limits::default()
        };
        let store = Arc::new(Store::new(
            Group::open(&[image.clone()])?,
            replay_limits.clone(),
        )?);
        let shard =
            Shard::open_with_frame_verifier(&journal, store.clone(), 5, verify_group_frames)?;
        let mut seen = 0;
        let mut address = None;
        visit_pending_groups(&shard, 3, |group| {
            seen += 1;
            assert_eq!(group.approved.sequence(), seen);
            if seen == 1 {
                assert_eq!(group.len(), 1);
                let edit = group.edits().next().unwrap();
                assert_eq!(edit.write, single);
                assert_eq!(edit.payload_offset, 0);
                assert_eq!(edit.hash, ChunkId::from_bytes(&[1; BLOCK_BYTES]));
                return Ok(());
            }
            assert_eq!(group.len(), 4);
            let (expected_writes, expected_operations) = if seen == 2 {
                assert_ne!(group.approved.extent().hash(), [0; 32]);
                (&writes, &raw_operations)
            } else {
                assert_eq!(group.approved.extent().hash(), [0; 32]);
                (&framed_writes, &framed_operations)
            };
            for (index, edit) in group.edits().enumerate() {
                assert_eq!(edit.write.edit, expected_writes[index]);
                assert_eq!(edit.write.operation, expected_operations[index]);
                assert_eq!(edit.payload_offset, (index * BLOCK_BYTES) as u64);
                let mut payload = [0; BLOCK_BYTES];
                shard.read_part(group.approved.extent(), edit.payload_offset, &mut payload)?;
                assert_eq!(&payload, blocks[index]);
                assert_eq!(edit.hash, ChunkId::from_bytes(&payload));
                address = Some(shard.segment_address(
                    group.approved.extent(),
                    edit.payload_offset,
                    BLOCK_BYTES,
                )?);
            }
            Ok(())
        })?;
        assert_eq!(seen, 3);
        drop((shard, store));
        let address = address.unwrap();
        let file = OpenOptions::new()
            .write(true)
            .open(journal.join(format!("payload-{:016x}", address.segment)))?;
        file.write_all_at(&[0xff], u64::from(address.offset))?;
        file.sync_data()?;
        drop(file);
        let store = Arc::new(Store::new(Group::open(&[image])?, replay_limits)?);
        assert!(matches!(
            Shard::open_with_frame_verifier(&journal, store, 5, verify_group_frames),
            Err(Error::Corruption(message)) if message.contains("block digest differs")
        ));
        Ok(())
    }

    #[test]
    fn mixed_group_preserves_interleaved_inode_edits_and_verifies_each_block() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let journal = dir.path().join("files");
        let store = Arc::new(Store::new(
            Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);
        let shard = Shard::create_segmented_with_frame_verifier(
            &journal,
            store.clone(),
            5,
            verify_group_frames,
        )?;
        let writes = [(8, 2, 0, 5), (31, 9, 0, 41), (8, 2, 1, 6), (31, 9, 1, 42)].map(
            |(inode, generation, block, predecessor_change)| JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode,
                generation,
                offset: block * BLOCK_BYTES as u64,
                predecessor_change,
                timestamp: Time {
                    seconds: 9,
                    nanos: 0,
                },
            },
        );
        let bodies = [2, 3, 4, 5].map(|byte| [byte; BLOCK_BYTES]);
        let blocks = [&bodies[0], &bodies[1], &bodies[2], &bodies[3]];
        for invalid in [
            JournalBlockEdit {
                kind: JournalEditKind::AppendAtEof,
                ..writes[2]
            },
            JournalBlockEdit {
                generation: 3,
                ..writes[2]
            },
            JournalBlockEdit {
                predecessor_change: 7,
                ..writes[2]
            },
            JournalBlockEdit {
                offset: 0,
                ..writes[2]
            },
        ] {
            let mut edits = writes;
            edits[2] = invalid;
            assert!(matches!(
                append_group(&shard, &edits, &blocks, |_| unreachable!()),
                Err(Error::InvalidArgument(_))
            ));
        }
        assert!(shard.is_unused());
        let mut operations = [0; MAX_GROUP_WRITES];
        shard.next_operation_ids(&mut operations)?;
        let mut edits = std::array::from_fn::<_, MAX_GROUP_WRITES, _>(|index| FileWrite {
            edit: writes[index],
            operation: OperationId(operations[index]),
        });
        assert!(valid_mixed_group(&edits));
        edits[1].operation = edits[0].operation;
        assert!(!valid_mixed_group(&edits));
        append_group(&shard, &writes, &blocks, |approved| {
            assert_eq!(approved.approved.sequence(), 1);
            assert_eq!(approved.len(), writes.len());
            Ok(())
        })?;
        drop((shard, store));

        let limits = Limits {
            max_transfer_bytes: PAGE_BYTES / 2,
            ..Limits::default()
        };
        let store = Arc::new(Store::new(Group::open(&[image.clone()])?, limits.clone())?);
        let shard =
            Shard::open_with_frame_verifier(&journal, store.clone(), 5, verify_group_frames)?;
        let mut last = None;
        shard.visit_pending(|record| {
            assert!(last.is_none());
            assert!(record.is_framed());
            assert!(record.mutation().starts_with(MIXED_GROUP_MAGIC));
            let group = decode_group(record)?;
            for (index, edit) in group.edits().enumerate() {
                assert_eq!(edit.write.edit, writes[index]);
                assert_eq!(edit.write.operation, OperationId(operations[index]));
                assert_eq!(edit.payload_offset, (index * BLOCK_BYTES) as u64);
                assert_eq!(edit.hash, ChunkId::from_bytes(blocks[index]));
                let mut payload = [0; BLOCK_BYTES];
                shard.read_part(group.approved.extent(), edit.payload_offset, &mut payload)?;
                assert_eq!(&payload, blocks[index]);
                last = Some(shard.segment_address(
                    group.approved.extent(),
                    edit.payload_offset,
                    BLOCK_BYTES,
                )?);
            }
            Ok(())
        })?;
        drop((shard, store));
        let address = last.unwrap();
        let file = OpenOptions::new()
            .write(true)
            .open(journal.join(format!("payload-{:016x}", address.segment)))?;
        file.write_all_at(&[0xff], u64::from(address.offset))?;
        file.sync_data()?;
        drop(file);
        let store = Arc::new(Store::new(Group::open(&[image])?, limits)?);
        assert!(matches!(
            Shard::open_with_frame_verifier(&journal, store, 5, verify_group_frames),
            Err(Error::Corruption(message)) if message.contains("block digest differs")
        ));
        Ok(())
    }

    #[test]
    fn framed_reopen_rejects_a_singleton_and_a_truncated_group() -> Result<()> {
        for group in [false, true] {
            let dir = tempfile::tempdir()?;
            let image = dir.path().join("pool");
            let journal = dir.path().join("files");
            let store = Arc::new(Store::new(
                Group::create_image(&image, 64 << 20)?,
                Limits::default(),
            )?);
            let shard = Shard::create_segmented_with_frame_verifier(
                &journal,
                store.clone(),
                5,
                verify_group_frames,
            )?;
            let overwrite = JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: 8,
                generation: 2,
                offset: 0,
                predecessor_change: 5,
                timestamp: Time {
                    seconds: 9,
                    nanos: 0,
                },
            };
            let body = [7; BLOCK_BYTES];
            let second = JournalBlockEdit {
                offset: BLOCK_BYTES as u64,
                predecessor_change: 6,
                ..overwrite
            };
            let (mutation, used) = encode_group(&shard, &[overwrite, second], &[&body, &body])?;
            let single = FileWrite {
                edit: overwrite,
                operation: OperationId(shard.next_operation_id()?),
            }
            .encode()?;
            let descriptor = if group {
                &mutation[..used]
            } else {
                single.as_slice()
            };
            shard
                .append_frames_with_proof(&[], std::iter::once(body.as_slice()))?
                .publish(descriptor)?;
            drop((shard, store));

            let store = Arc::new(Store::new(Group::open(&[image])?, Limits::default())?);
            assert!(matches!(
                Shard::open_with_frame_verifier(&journal, store, 5, verify_group_frames),
                Err(Error::Corruption(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn approved_overwrite_replays_and_rejects_corruption() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let journal = dir.path().join("files");
        let store = Arc::new(Store::new(
            Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);
        let shard = Shard::create_segmented(&journal, store.clone(), 5)?;
        let write = FileWrite {
            edit: JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: 19,
                generation: 4,
                offset: BLOCK_BYTES as u64,
                predecessor_change: 27,
                timestamp: Time {
                    seconds: -92,
                    nanos: 345,
                },
            },
            operation: OperationId(shard.next_operation_id()?),
        };
        let encoded = write.encode()?;
        assert_eq!(encoded.len(), 68);
        assert_eq!(
            &encoded[..52],
            b"GJFW0001\
              \x00\x00\x00\x00\x00\x00\x00\x13\
              \x00\x00\x00\x00\x00\x00\x00\x04\
              \x00\x00\x00\x00\x00\x01\x00\x00\
              \x00\x00\x00\x00\x00\x00\x00\x1b\
              \xff\xff\xff\xff\xff\xff\xff\xa4\
              \x00\x00\x01\x59",
        );
        assert_eq!(&encoded[52..], &write.operation.0.to_be_bytes());
        let body = [7; BLOCK_BYTES];
        let misaligned = FileWrite {
            edit: JournalBlockEdit {
                offset: 1,
                ..write.edit
            },
            ..write
        };
        assert!(matches!(
            append(&shard, misaligned, &body, |_| Ok(())),
            Err(Error::InvalidArgument(_))
        ));
        assert!(shard.is_unused());

        append(&shard, write, &body, |record| {
            assert_eq!(record.write, write);
            assert_eq!(record.approved.sequence(), 1);
            Ok(())
        })?;
        drop((shard, store));

        let store = Arc::new(Store::new(Group::open(&[image])?, Limits::default())?);
        let shard = Shard::open(&journal, store, 5)?;
        let mut recovered = None;
        visit_pending_prefix(&shard, 1, |entry| {
            assert!(recovered.replace(entry).is_none());
            Ok(())
        })?;
        let recovered = recovered.unwrap();
        assert_eq!(recovered.write, write);
        let mut output = [0; BLOCK_BYTES];
        read(&shard, recovered, &mut output)?;
        assert_eq!(output, body);

        let address = shard.segment_address(recovered.approved.extent(), 0, BLOCK_BYTES)?;
        let file = OpenOptions::new()
            .write(true)
            .open(journal.join(format!("payload-{:016x}", address.segment)))?;
        file.write_all_at(&[9], u64::from(address.offset))?;
        assert!(matches!(
            read(&shard, recovered, &mut output),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
