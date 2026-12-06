//! Resolve an overlay block through the writer that staged its receipt and bytes.
use super::*;
use filesystem::BLOCK_BYTES;
use volume::Transaction;

impl NativeBlob {
    pub(crate) fn read_files_block_in(
        &self,
        tx: &mut Transaction<'_>,
        receipt: &PreparedReceipt,
        output: &mut [u8; BLOCK_BYTES],
    ) -> Result<()> {
        if !tx.belongs_to(self.store())
            || receipt.logical_bytes == 0
            || receipt.logical_bytes > BLOCK_BYTES as u64
        {
            return Err(Error::InvalidArgument(
                "invalid native Files checkpoint block".into(),
            ));
        }
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        let stage = stage_from(|key| tx.get(key), dataset, operation)?;
        if stage.receipt(dataset, operation)? != *receipt {
            return Err(Error::corruption("receipt differs from native stage"));
        }
        let manifest = manifest_id_from(|key| tx.get(key), dataset, operation, &stage)?;
        let (body, tail) = output.split_at_mut(receipt.logical_bytes as usize);
        let mut digest = WholeDigest::new(stage.chunks);
        let mut count = 0;
        let mut position = 0;
        while position < body.len() {
            let key = keys::manifest_key(dataset, manifest, position as u64);
            let block =
                Block::decode(&tx.get(&key)?.ok_or_else(|| {
                    Error::corruption("Files checkpoint Manifest block is missing")
                })?)?;
            if block.ptrs.is_empty() {
                return Err(Error::corruption(
                    "Files checkpoint Manifest lacks ExtentPtrs",
                ));
            }
            let fetched = self.inner.slab.get_extents_parallel(&block.ptrs)?;
            for (ptr, bytes) in block.ptrs.iter().zip(fetched) {
                let end = position + ptr.raw_len as usize;
                let target = body.get_mut(position..end).ok_or_else(|| {
                    Error::corruption("Files checkpoint Manifest exceeds receipt length")
                })?;
                if bytes.len() != ptr.raw_len as usize {
                    return Err(Error::corruption(
                        "Files checkpoint slab extent length differs",
                    ));
                }
                target.copy_from_slice(&bytes);
                digest.observe(target, ChunkId(ptr.content_id.0));
                count += 1;
                position = end;
            }
        }
        if count != stage.chunks || !digest.matches(receipt.content_hash) {
            return Err(Error::corruption("Files checkpoint receipt digest differs"));
        }
        tail.fill(0);
        Ok(())
    }
}
