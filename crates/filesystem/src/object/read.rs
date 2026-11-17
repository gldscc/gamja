use crate::{FileSystem, model::*};
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize> {
        let _inode = self.locks[inode as usize % 64]
            .lock()
            .map_err(|_| Error::Resource)?;
        let node = self.node(inode)?;
        if node.attrs.generation != generation || node.attrs.change != change {
            return Err(Error::Conflict);
        }
        self.read_locked(inode, offset, output)
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Capability probe only; no inode/table IO on the HTTP runtime thread.
    pub fn has_verified_frames(&self) -> bool {
        self.blob.verified_frames().is_some()
    }

    /// Immutable whole-base reads only. Unsupported overlays/holes return false before output.
    /// Capturing the version under its stripe linearizes this read before later inode writes;
    /// the Blob source pins its own immutable snapshot for the lifetime of emitted bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn read_version_base_frames(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        size: u64,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<bool> {
        let Some(source) = self.blob.verified_frames() else {
            return Ok(false);
        };
        let receipt = {
            let _inode = self.locks[inode as usize % 64]
                .lock()
                .map_err(|_| Error::Resource)?;
            let node = self.node(inode)?;
            if node.attrs.generation != generation || node.attrs.change != change {
                return Err(Error::Conflict);
            }
            if node.attrs.kind != Kind::File
                || node.attrs.size != size
                || offset.checked_add(length).is_none_or(|end| end > size)
            {
                return Err(Error::Invalid);
            }
            let Some(receipt) = node.base else {
                return Ok(false);
            };
            if node.base_visible != size || receipt.logical_bytes != size {
                return Ok(false);
            }
            let tx = self.database.begin_read().map_err(crate::format::backend)?;
            let table = tx
                .open_table(crate::format::BLOCKS)
                .map_err(crate::format::backend)?;
            let from = crate::format::block_key(inode, 0);
            let mut rows = table
                .range::<&[u8]>(from.as_slice()..)
                .map_err(crate::format::backend)?;
            if let Some(row) = rows.next() {
                let (key, _) = row.map_err(crate::format::backend)?;
                if key.value().starts_with(&inode.to_be_bytes()) {
                    return Ok(false);
                }
            }
            receipt
        };
        source.read_range_frames(&receipt, offset, length, sink)?;
        Ok(true)
    }
}
