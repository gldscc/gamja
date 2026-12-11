use crate::{
    FileSystem,
    directory::{node_in, save_node},
    format::*,
    model::*,
};
use ::model::PreparedReceipt;
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime};
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn publish_blocks(
        &self,
        inode: u64,
        prepared: &[(u64, PreparedReceipt)],
        size: Option<u64>,
        attributes: Option<&FileSetAttributes>,
        truncate: Option<u64>,
    ) -> Result<()> {
        let mut committed = false;
        for _ in 0..16 {
            let tx = self.begin_write()?;
            let mut node = node_in(&tx, inode)?;
            let old_size = node.attrs.size;
            if let Some(size) = size {
                if size < node.attrs.size {
                    node.base_visible = node.base_visible.min(size);
                }
                node.attrs.size = size;
            }
            if let Some(a) = attributes {
                if let Some(v) = a.mode {
                    node.attrs.mode = v & 0o7777;
                }
                if let Some(v) = a.uid {
                    node.attrs.uid = v;
                }
                if let Some(v) = a.gid {
                    node.attrs.gid = v;
                }
            }
            node.touch(size.is_some_and(|size| size != old_size) || !prepared.is_empty())?;
            if let Some(a) = attributes {
                if a.atime_now {
                    node.attrs.atime = FileTime::now();
                } else if let Some(v) = a.atime {
                    node.attrs.atime = v;
                }
                if a.mtime_now {
                    node.attrs.mtime = FileTime::now();
                } else if let Some(v) = a.mtime {
                    node.attrs.mtime = v;
                }
            }
            {
                let mut blocks = tx.open_table(BLOCKS).map_err(backend)?;
                let mut decisions = tx.open_table(DECISIONS).map_err(backend)?;
                let mut pending = tx.open_table(PREPARING).map_err(backend)?;
                for (block, receipt) in prepared {
                    let bytes = encode_receipt(receipt);
                    blocks
                        .insert(block_key(inode, *block).as_slice(), bytes.as_slice())
                        .map_err(backend)?;
                    let key = operation_key(receipt.dataset_id, receipt.operation_id);
                    decisions
                        .insert(key.as_slice(), bytes.as_slice())
                        .map_err(backend)?;
                    pending.remove(key.as_slice()).map_err(backend)?;
                }
            }
            if let Some(boundary) = truncate {
                tx.open_table(TRUNCATES)
                    .map_err(backend)?
                    .insert(inode, boundary)
                    .map_err(backend)?;
            }
            save_node(&tx, &node)?;
            if node.attrs.kind == FileKind::File
                && node.attrs.nlink > 0
                && node.attrs.size != old_size
            {
                self.stage_dataset_bytes_delta(
                    &tx,
                    contracts::ops::signed_usage_delta(node.attrs.size, old_size),
                )?;
            }
            if tx.commit_checked().map_err(uncertain)? {
                committed = true;
                break;
            }
        }
        if !committed {
            return Err(Error::Conflict);
        }
        for (_, receipt) in prepared {
            let _ = self.finalize(receipt);
        }
        Ok(())
    }

    pub fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.write_with_generation(inode, None, offset, input, false)
    }

    /// Write bytes to `inode`, verifying `attrs.kind == FileKind::File` and `attrs.generation == generation`.
    pub fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.write_with_generation(inode, Some(generation), offset, input, false)
    }

    pub(crate) fn write_stage_block(&self, inode: u64, offset: u64, input: &[u8]) -> Result<u64> {
        self.write_cow(inode, None, offset, input, true)
            .map(|(_, stored_bytes)| stored_bytes)
    }

    fn write_with_generation(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<usize> {
        if input.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let end = offset
            .checked_add(input.len() as u64)
            .ok_or(Error::Invalid)?;
        if !stage && let Some(approval) = &self.adapters.approval {
            if input.is_empty() {
                let (tx, pending) = self.read_transaction_for_inode(inode)?;
                let (node, _) = self.projected_node_at(&tx, inode, pending)?;
                check_write_target(&node.attrs, generation)?;
                return Ok(0);
            }
            if input.len() <= crate::ApprovedWrite::MAX_BYTES {
                if end > i64::MAX as u64 {
                    return Err(Error::Invalid);
                }
                approval.require_healthy()?;
                let check: crate::ApprovedWriteCheck =
                    Box::new(move |attrs| check_write_target(attrs, generation));
                match approval.write_approved(inode, offset, input, check)? {
                    crate::ApprovedWriteOutcome::Written(written) => return Ok(written),
                    crate::ApprovedWriteOutcome::FallbackCow => {
                        return self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
                            self.write_cow_or_atomic(inode, generation, offset, input, false)
                        });
                    }
                }
            }
            return self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
                self.write_cow_or_atomic(inode, generation, offset, input, false)
            });
        }
        self.write_cow_or_atomic(inode, generation, offset, input, stage)
    }

    fn write_cow_or_atomic(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<usize> {
        if self.adapters.atomic_writer.is_some() {
            return self.write_atomic(inode, generation, offset, input, stage);
        }
        self.write_cow(inode, generation, offset, input, stage)
            .map(|(written, _)| written)
    }

    fn write_cow(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<(usize, u64)> {
        if input.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let end = offset
            .checked_add(input.len() as u64)
            .ok_or(Error::Invalid)?;
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        self.finish_truncate(inode)?;
        let node = if stage {
            self.raw_node(inode)?
        } else {
            self.node(inode)?
        };
        check_write_target(&node.attrs, generation)?;
        if input.is_empty() {
            return Ok((0, 0));
        }
        let mut stored_bytes = 0u64;
        let mut prepared = Vec::with_capacity(input.len() / BLOCK_BYTES + 2);
        let mut buffer = [0; BLOCK_BYTES];
        let mut consumed = 0;
        while consumed < input.len() {
            let position = offset + consumed as u64;
            let block = position / BLOCK_BYTES as u64;
            let within = (position % BLOCK_BYTES as u64) as usize;
            let count = (BLOCK_BYTES - within).min(input.len() - consumed);
            self.load_block(inode, block, &mut buffer)?;
            buffer[within..within + count].copy_from_slice(&input[consumed..consumed + count]);
            match self.prepare_block(inode, block, &buffer) {
                Ok(blob) => {
                    stored_bytes += blob.stored_bytes;
                    prepared.push((block, blob.receipt));
                }
                Err(e) => {
                    for (_, r) in prepared {
                        let _ = self.abort_intent(&operation_key(r.dataset_id, r.operation_id));
                    }
                    return Err(e);
                }
            }
            consumed += count;
        }
        // An ambiguous DB commit must retain intents/decisions for restart recovery.
        self.publish_blocks(inode, &prepared, Some(node.attrs.size.max(end)), None, None)?;
        Ok((input.len(), stored_bytes))
    }
}

pub(crate) fn check_write_target(
    attrs: &FileAttributes,
    expected_generation: Option<u64>,
) -> Result<()> {
    if let Some(generation) = expected_generation
        && attrs.generation != generation
    {
        return Err(Error::Stale);
    }
    match attrs.kind {
        FileKind::File => Ok(()),
        FileKind::Directory => Err(Error::IsDirectory),
        FileKind::Symlink => Err(Error::Invalid),
    }
}
