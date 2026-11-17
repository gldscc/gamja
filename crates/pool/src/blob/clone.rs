//! Copy bounded manifest metadata, never payload, into a fresh native operation.
use super::{
    MAX_SMALL_BYTES, NativeBlob,
    atomic::EncodedBlob,
    encoded::Chunk,
    format::{self, Block, Locator},
    gc, keys,
    stage::transaction_stage,
};
use model::{Error, PreparedReceipt, Result};
use volume::Transaction;

impl NativeBlob {
    pub fn clone_receipt_in(
        &self,
        tx: &mut Transaction<'_>,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        if tx.id() != self.store().id() || source.logical_bytes > MAX_SMALL_BYTES as u64 {
            return Err(Error::InvalidArgument(
                "native clone domain or size differs",
            ));
        }
        let stage = transaction_stage(tx, source.dataset_id, source.operation_id)?
            .ok_or(Error::NotFound)?;
        if stage.receipt(source.dataset_id, source.operation_id)? != *source
            || tx
                .get(&gc::retired_key(source.dataset_id, source.operation_id))?
                .is_some()
        {
            return Err(Error::Conflict(
                "native clone source is not readable".into(),
            ));
        }
        // The existing atomic participant admits at most128 chunks. Retain only descriptors.
        if stage.chunks > 128 {
            return Err(format::corrupt(
                "native clone manifest exceeds atomic chunk bound",
            ));
        }
        let memory = self
            .store()
            .reserve_memory(stage.chunks as usize * std::mem::size_of::<Chunk>() + 4096)?;
        let mut chunks = Vec::with_capacity(stage.chunks as usize);
        let prefix = keys::manifest_prefix(source.dataset_id, source.operation_id);
        let mut after = prefix.clone();
        let mut position = 0u64;
        loop {
            let page = tx.scan(Some(&after), 1)?;
            let Some((key, value)) = page
                .entries
                .first()
                .filter(|row| row.0.starts_with(&prefix))
            else {
                break;
            };
            if keys::offset(key, &prefix)? != position {
                return Err(format::corrupt("native clone manifest gap"));
            }
            let block = Block::decode(value)?;
            for item in &block.entries[..block.count] {
                if chunks.len() >= stage.chunks as usize {
                    return Err(format::corrupt("native clone manifest has extra chunks"));
                }
                let locator = tx
                    .get(&keys::locator(source.dataset_id, item.handle))?
                    .ok_or_else(|| format::corrupt("native clone locator missing"))?;
                let locator = Locator::decode(source.dataset_id, item.handle, &locator)?;
                if locator.logical_bytes != item.length {
                    return Err(format::corrupt("native clone locator length differs"));
                }
                position = position
                    .checked_add(u64::from(item.length))
                    .filter(|position| *position <= source.logical_bytes)
                    .ok_or_else(|| format::corrupt("native clone manifest exceeds receipt"))?;
                chunks.push(Chunk {
                    hash: locator.hash,
                    logical: item.length,
                    payload: None,
                    verified: Some(locator),
                });
            }
            after.clone_from(key);
        }
        if position != source.logical_bytes || chunks.len() != stage.chunks as usize {
            return Err(format::corrupt("native clone manifest is truncated"));
        }
        let encoded = EncodedBlob {
            store_id: self.store().id(),
            dataset: source.dataset_id,
            hash: source.content_hash,
            logical: source.logical_bytes,
            chunks,
            _memory: memory,
        };
        self.prepare_encoded_in(tx, &encoded)
    }
}
