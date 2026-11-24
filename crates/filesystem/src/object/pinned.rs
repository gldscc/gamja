//! Stream the selected file version from one admitted native root.
use super::{metadata::metadata_at, read::whole_base};
use crate::{ApprovedView, FileSystem, format::*, model::*};
use ::model::{ChunkId, DatasetId, PreparedReceipt};
use contracts::{BlobPort, NamespacePort, frames::FrameSink, shard::ReadBody};
use std::{
    io::{Cursor, Write},
    sync::Arc,
};

type CopyRange<B> =
    fn(&B, &kv::Snapshot, &PreparedReceipt, u64, u64, &mut dyn Write) -> ::model::Result<()>;
type WholeBody<B> =
    fn(&Arc<B>, kv::Snapshot, PreparedReceipt) -> ::model::Result<Box<dyn ReadBody>>;
type FrameRange<B> =
    fn(&B, &kv::Snapshot, &PreparedReceipt, u64, u64, &mut dyn FrameSink) -> ::model::Result<()>;

pub(crate) struct NativeReads<B> {
    copy: CopyRange<B>,
    whole: WholeBody<B>,
    frames: FrameRange<B>,
}

pub struct PinnedObject {
    pub attributes: Attributes,
    pub hash: Option<ChunkId>,
    pub metadata: Vec<u8>,
    pub body: Box<dyn ReadBody>,
}

pub type PinnedFile = (Attributes, Option<Box<dyn ReadBody>>);
pub type NativeObjectHead = (Attributes, Option<ChunkId>, Vec<u8>);

struct Body<B> {
    transaction: kv::ReadTransaction,
    blob: Arc<B>,
    copy: CopyRange<B>,
    frames: Option<FrameRange<B>>,
    dataset: DatasetId,
    inode: u64,
    size: u64,
    base: Option<PreparedReceipt>,
    base_visible: u64,
    whole_base: bool,
    pending: Option<ApprovedView>,
    _memory: Option<Box<dyn Send>>,
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn projected_node_at(
        &self,
        transaction: &kv::ReadTransaction,
        inode: u64,
        pending: Option<ApprovedView>,
    ) -> Result<(Node, Option<ApprovedView>)> {
        let mut node = self.node_at(transaction, inode)?;
        let matched = project_pending_node(&mut node, pending.as_ref())?;
        Ok((node, pending.filter(|_| matched)))
    }

    pub(crate) fn projected_node_ref_at(
        &self,
        transaction: &kv::ReadTransaction,
        inode: u64,
        pending: Option<&ApprovedView>,
    ) -> Result<Node> {
        let mut node = self.node_at(transaction, inode)?;
        project_pending_node(&mut node, pending)?;
        Ok(node)
    }

    /// Read the file state supplied by the shared approval owner.
    pub fn read_approved_at(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<usize> {
        let transaction = self.database.begin_read_at(snapshot).map_err(backend)?;
        let (node, pending) = self.projected_node_at(&transaction, inode, pending)?;
        check(&node.attrs)?;
        self.read_projected(transaction, node, pending, offset, output)
    }

    pub(crate) fn read_projected(
        &self,
        transaction: kv::ReadTransaction,
        node: Node,
        pending: Option<ApprovedView>,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize> {
        let Some(pending) = pending else {
            return self.read_from_snapshot(transaction, node, offset, output);
        };
        if output.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        if node.attrs.kind != Kind::File {
            return Err(if node.attrs.kind == Kind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        let length = node
            .attrs
            .size
            .saturating_sub(offset)
            .min(output.len() as u64);
        if length == 0 {
            return Ok(0);
        }
        let native = self
            .native_reads
            .as_ref()
            .ok_or_else(|| corrupt("approved overwrite has no native reader"))?;
        let whole_base = whole_base(&transaction, &node, self.dataset)?.is_some();
        let body = Body {
            transaction,
            blob: self.blob.clone(),
            copy: native.copy,
            frames: None,
            dataset: self.dataset,
            inode: node.attrs.inode,
            size: node.attrs.size,
            base: node.base,
            base_visible: node.base_visible,
            whole_base,
            pending: Some(pending),
            _memory: None,
        };
        body.copy_range(
            offset,
            length,
            &mut Cursor::new(&mut output[..length as usize]),
        )?;
        Ok(length as usize)
    }

    /// Pool assembly supplies same-root Blob reads only for its local raw owner.
    pub fn with_native_reads(
        mut self,
        copy: CopyRange<B>,
        whole: WholeBody<B>,
        frames: FrameRange<B>,
    ) -> Self {
        self.native_reads = Some(NativeReads {
            copy,
            whole,
            frames,
        });
        self
    }
}

impl<M: NamespacePort, B: BlobPort + Send + Sync + 'static> FileSystem<M, B> {
    pub fn pin_file(&self, inode: u64) -> Result<PinnedFile> {
        let (transaction, pending) = self.read_transaction_for_inode(inode)?;
        let (node, pending) = self.projected_node_at(&transaction, inode, pending)?;
        let body = match &self.native_reads {
            Some(native) if node.attrs.kind == Kind::File => {
                Some(self.pin_body(transaction, &node, native, false, pending)?)
            }
            _ => None,
        };
        Ok((node.attrs, body))
    }

    pub fn pin_object(&self, validated_key: &str) -> Result<Option<PinnedObject>> {
        self.require_approval_healthy()?;
        let Some(native) = &self.native_reads else {
            return Ok(None);
        };
        let (transaction, pending) = self.read_transaction_for_dataset()?;
        let (node, pending) = self.object_node_at(&transaction, validated_key, pending)?;
        let (hash, metadata) = metadata_at(&transaction, &node)?;
        let body = self.pin_body(transaction, &node, native, true, pending)?;
        Ok(Some(PinnedObject {
            attributes: node.attrs,
            hash,
            metadata,
            body,
        }))
    }

    /// Select the same native version as a pinned object read, without preparing its body.
    pub fn head_native_object(&self, validated_key: &str) -> Result<Option<NativeObjectHead>> {
        self.require_approval_healthy()?;
        if self.native_reads.is_none() {
            return Ok(None);
        }
        let (transaction, pending) = self.read_transaction_for_dataset()?;
        if transaction.native_snapshot().is_none() {
            return Err(Error::Invalid);
        }
        let (node, _) = self.object_node_at(&transaction, validated_key, pending)?;
        let (hash, metadata) = metadata_at(&transaction, &node)?;
        Ok(Some((node.attrs, hash, metadata)))
    }

    fn object_node_at(
        &self,
        transaction: &kv::ReadTransaction,
        validated_key: &str,
        pending: Option<ApprovedView>,
    ) -> Result<(Node, Option<ApprovedView>)> {
        let mut inode = self.root();
        for component in validated_key.split('/') {
            // S3 has already validated the key. Keep the Files API confined to leaf names.
            if matches!(component, "." | "..") {
                return Err(Error::Invalid);
            }
            inode = self.lookup_at(transaction, inode, component)?;
        }
        let (node, pending) = self.projected_node_at(transaction, inode, pending)?;
        if node.attrs.kind != Kind::File {
            return Err(Error::NotFound);
        }
        Ok((node, pending))
    }

    fn pin_body(
        &self,
        transaction: kv::ReadTransaction,
        node: &Node,
        native: &NativeReads<B>,
        object_read: bool,
        pending: Option<ApprovedView>,
    ) -> Result<Box<dyn ReadBody>> {
        if transaction.native_snapshot().is_none() {
            return Err(Error::Invalid);
        }
        let whole_base = whole_base(&transaction, node, self.dataset)?;
        // NFS sends an already bounded RPC reply. Object GET evaluates conditions before admission to Blob.
        if !object_read
            && pending.is_none()
            && let Some(receipt) = whole_base
        {
            return (native.whole)(&self.blob, transaction.into_snapshot()?, receipt)
                .map_err(Error::from);
        }
        let whole_base = whole_base.is_some();
        let frames = (pending.is_none() && whole_base && self.has_verified_frames())
            .then_some(native.frames);
        let memory = self.reserve_read_plan(size_of::<Body<B>>())?;
        Ok(Box::new(Body {
            transaction,
            blob: self.blob.clone(),
            copy: native.copy,
            frames,
            dataset: self.dataset,
            inode: node.attrs.inode,
            size: node.attrs.size,
            base: node.base.clone(),
            base_visible: node.base_visible,
            whole_base,
            pending,
            _memory: memory,
        }))
    }
}

pub(crate) fn project_pending_node(
    node: &mut Node,
    pending: Option<&ApprovedView>,
) -> Result<bool> {
    let Some(view) = pending else {
        return Ok(false);
    };
    let inode = node.attrs.inode;
    let mut matched = false;
    for pending in view.iter().filter(|edit| edit.inode() == inode) {
        pending
            .project(node)
            .map_err(|_| corrupt("approved file edit disagrees with selected root"))?;
        matched = true;
    }
    Ok(matched)
}

impl<B> Body<B> {
    fn end(&self, offset: u64, length: u64) -> ::model::Result<u64> {
        offset
            .checked_add(length)
            .filter(|end| *end <= self.size)
            .ok_or(::model::Error::InvalidArgument(
                "read exceeds selected file version",
            ))
    }

    fn snapshot(&self) -> ::model::Result<&kv::Snapshot> {
        self.transaction
            .native_snapshot()
            .ok_or(::model::Error::InvalidArgument(
                "native file body has no snapshot",
            ))
    }

    fn base_gap(&self, start: u64, end: u64, output: &mut dyn Write) -> ::model::Result<()> {
        let mut position = start;
        let visible = end.min(self.base_visible);
        if let Some(base) = &self.base
            && visible > start
        {
            (self.copy)(
                &self.blob,
                self.snapshot()?,
                base,
                start,
                visible - start,
                output,
            )?;
            position = visible;
        }
        let mut zeroes = end - position;
        const ZERO: &[u8] = &[0; BLOCK_BYTES];
        while zeroes != 0 {
            let count = zeroes.min(ZERO.len() as u64) as usize;
            output.write_all(&ZERO[..count])?;
            zeroes -= count as u64;
        }
        Ok(())
    }

    fn overlay(
        &self,
        receipt: &PreparedReceipt,
        start: usize,
        end: usize,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        let written = overlay_length(receipt, self.dataset).map_err(storage)?;
        let mut buffer = [0; BLOCK_BYTES];
        (self.copy)(
            &self.blob,
            self.snapshot()?,
            receipt,
            0,
            written as u64,
            &mut Cursor::new(&mut buffer[..written]),
        )?;
        output.write_all(&buffer[start..end])?;
        Ok(())
    }

    fn copy_cow(&self, offset: u64, end: u64, output: &mut dyn Write) -> ::model::Result<()> {
        if offset == end {
            return Ok(());
        }
        if self.whole_base {
            return self.base_gap(offset, end, output);
        }
        let first = block_key(self.inode, offset / BLOCK_BYTES as u64);
        let last = block_key(self.inode, (end - 1) / BLOCK_BYTES as u64);
        let table = self.transaction.open_table(BLOCKS)?;
        if first == last {
            let Some(value) = table.get(first.as_slice())? else {
                return self.base_gap(offset, end, output);
            };
            let receipt = decode_receipt(value.value()).map_err(storage)?;
            drop(value);
            let within = (offset % BLOCK_BYTES as u64) as usize;
            return self.overlay(&receipt, within, within + (end - offset) as usize, output);
        }
        let mut position = offset;
        for row in table.range(first.as_slice()..=last.as_slice())? {
            let (block, receipt) = {
                let (key, value) = row?;
                let key = key.value();
                if key.len() != 16 || key < first.as_slice() || key > last.as_slice() {
                    return Err(::model::Error::Corruption("invalid file block key".into()));
                }
                (
                    u64::from_be_bytes(key[8..].try_into().unwrap()),
                    decode_receipt(value.value()).map_err(storage)?,
                )
            };
            let start = block * BLOCK_BYTES as u64;
            let through = end.min(start.saturating_add(BLOCK_BYTES as u64));
            if position < start {
                self.base_gap(position, start, output)?;
            }
            self.overlay(
                &receipt,
                (position.max(start) - start) as usize,
                (through - start) as usize,
                output,
            )?;
            position = through;
        }
        self.base_gap(position, end, output)
    }
    fn copy_range(&self, offset: u64, length: u64, output: &mut dyn Write) -> ::model::Result<()> {
        let end = self.end(offset, length)?;
        let Some(view) = &self.pending else {
            return self.copy_cow(offset, end, output);
        };
        let mut position = offset;
        while position < end {
            let mut through = end;
            let mut selected = None;
            // A newer edit with a later start shadows only the suffix of an older edit.
            for edit in view.iter().rev().filter(|edit| edit.inode() == self.inode) {
                let range = edit.range();
                if range.start > position {
                    through = through.min(range.start);
                } else if range.end > position {
                    through = through.min(range.end);
                    selected = Some((edit, range.start));
                    break;
                }
            }
            if let Some((edit, start)) = selected {
                edit.payload.copy_range(
                    self.snapshot()?,
                    position - start,
                    through - position,
                    output,
                )?;
            } else {
                self.copy_cow(position, through, output)?;
            }
            position = through;
        }
        Ok(())
    }
}

impl<B: Send + Sync> ReadBody for Body<B> {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        self.copy_range(offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.frames.is_some()
    }

    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        self.end(offset, length)?;
        let (Some(frames), Some(base)) = (self.frames, &self.base) else {
            return Err(::model::Error::InvalidArgument(
                "owned file frames unavailable",
            ));
        };
        frames(&self.blob, self.snapshot()?, base, offset, length, sink)
    }
}

fn storage(error: Error) -> ::model::Error {
    match error {
        Error::Storage(error) => error,
        error => ::model::Error::Backend(Box::new(error)),
    }
}
