//! One selected native root moves from namespace decoding into the body; no second admission.
use super::*;
use contracts::shard::ReadBody;
use std::sync::Arc;

struct PinnedBody {
    blob: Arc<NativeBlob>,
    snapshot: Snapshot,
    receipt: PreparedReceipt,
    active: Active,
    memory: MemoryLease,
    manifest_memory: MemoryLease,
    _head_memory: MemoryLease,
    framed: bool,
}
impl NativeBlob {
    pub(crate) fn pinned_body(
        self: &Arc<Self>,
        snapshot: Snapshot,
        receipt: PreparedReceipt,
        head_memory: MemoryLease,
        framed: bool,
    ) -> Result<Box<dyn ReadBody>> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner".into(),
            ));
        }
        let active = self.enter()?;
        let memory = self.store().reserve_memory(if framed {
            READ_BYTES
        } else {
            copy_scratch_bytes(receipt.logical_bytes)
        })?;
        let manifest_memory = self.store().reserve_memory(4096)?;
        Ok(Box::new(PinnedBody {
            blob: self.clone(),
            snapshot,
            receipt,
            active,
            memory,
            manifest_memory,
            _head_memory: head_memory,
            framed,
        }))
    }
}
impl PinnedBody {
    fn end(&self, offset: u64, length: u64) -> Result<u64> {
        offset
            .checked_add(length)
            .filter(|end| *end <= self.receipt.logical_bytes)
            .ok_or(Error::InvalidArgument("invalid native Blob range".into()))
    }
}
impl ReadBody for PinnedBody {
    fn supports_frames(&self) -> bool {
        self.framed && self.blob.store().limits().max_read_views >= 2
    }
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let end = self.end(offset, length)?;
        let cursor = self.blob.manifest_at(
            self.snapshot,
            &self.receipt,
            offset,
            self.active,
            self.manifest_memory,
        )?;
        self.blob
            .copy_cursor(cursor, offset, end, self.memory, output)
    }
    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        if !self.supports_frames() {
            return Err(Error::InvalidArgument(
                "owned frames require two native read views".into(),
            ));
        }
        let end = self.end(offset, length)?;
        if offset == end {
            self.blob.manifest_at(
                self.snapshot,
                &self.receipt,
                offset,
                self.active,
                self.manifest_memory,
            )?;
            return Ok(());
        }
        let scope = owned::Scope::new(
            self.memory,
            self.snapshot,
            self.blob.inner.frame_reads.clone(),
        );
        let cursor = self.blob.manifest_at(
            scope.snapshot(),
            &self.receipt,
            offset,
            self.active,
            self.manifest_memory,
        )?;
        check_frame_capacity(sink)?;
        self.blob.emit_frames(cursor, offset, end, &scope, sink)
    }
}
