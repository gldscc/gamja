use crate::{FileSystem, format::*, model::*};
use ::model::PreparedReceipt;
use contracts::{BlobPort, NamespacePort};
use std::io::Cursor;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Account a local read-plan owner against the native Store, without another cache/budget.
    pub fn reserve_read_plan(&self, bytes: usize) -> Result<Option<Box<dyn Send>>> {
        let Some(store) = self.database.raw_store() else {
            return Ok(None);
        };
        let mut lease = store.reserve_memory(bytes)?;
        let retained = bytes
            .checked_add(std::mem::size_of_val(&lease))
            .and_then(|n| n.checked_add(std::mem::size_of::<Box<dyn Send>>()))
            .ok_or(Error::Resource)?;
        lease.resize(retained)?;
        Ok(Some(Box::new(lease)))
    }
    pub(crate) fn block(&self, inode: u64, block: u64) -> Result<Option<PreparedReceipt>> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(BLOCKS).map_err(backend)?;
        table
            .get(block_key(inode, block).as_slice())
            .map_err(backend)?
            .map(|v| decode_receipt(v.value()))
            .transpose()
    }

    pub(crate) fn load_block(
        &self,
        inode: u64,
        block: u64,
        output: &mut [u8; BLOCK_BYTES],
    ) -> Result<()> {
        output.fill(0);
        if let Some(receipt) = self.block(inode, block)? {
            if receipt.dataset_id != self.dataset || receipt.logical_bytes > BLOCK_BYTES as u64 {
                return Err(corrupt("invalid filesystem block"));
            }
            self.blob.read_range(
                &receipt,
                0,
                receipt.logical_bytes,
                &mut Cursor::new(&mut output[..]),
            )?;
        } else {
            let node = self.raw_node(inode)?;
            let offset = block
                .checked_mul(BLOCK_BYTES as u64)
                .ok_or(Error::Invalid)?;
            if let Some(base) = node.base {
                let length = node
                    .base_visible
                    .saturating_sub(offset)
                    .min(BLOCK_BYTES as u64);
                if length > 0 {
                    self.blob.read_range(
                        &base,
                        offset,
                        length,
                        &mut Cursor::new(&mut output[..]),
                    )?;
                }
            }
        }
        Ok(())
    }

    pub fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        if output.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let _inode = self.locks[inode as usize % 64]
            .lock()
            .map_err(|_| Error::Resource)?;
        self.read_locked(inode, offset, output)
    }
    pub(crate) fn read_locked(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        if output.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let node = self.node(inode)?;
        if node.attrs.kind != Kind::File {
            return Err(if node.attrs.kind == Kind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        let length = (node.attrs.size.saturating_sub(offset)).min(output.len() as u64) as usize;
        if length == 0 {
            return Ok(0);
        }
        let mut buffer = [0; BLOCK_BYTES];
        let mut consumed = 0;
        while consumed < length {
            let position = offset.checked_add(consumed as u64).ok_or(Error::Invalid)?;
            let block = position / BLOCK_BYTES as u64;
            let within = (position % BLOCK_BYTES as u64) as usize;
            let count = (BLOCK_BYTES - within).min(length - consumed);
            self.load_block(inode, block, &mut buffer)?;
            output[consumed..consumed + count].copy_from_slice(&buffer[within..within + count]);
            consumed += count;
        }
        Ok(length)
    }
}
