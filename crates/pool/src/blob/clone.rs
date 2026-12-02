//! Validate source manifests completely, then share large immutable bodies in the caller's root.
use super::{
    MAX_SMALL_BYTES, NativeBlob,
    atomic::EncodedBlob,
    encoded::Chunk,
    format::{self, Block, Locator, SharedManifest, Stage, StageKind},
    gc, identity, keys,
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
        if stage.chunks > 128 {
            return Err(format::corrupt(
                "native clone manifest exceeds atomic chunk bound",
            ));
        }
        let share = stage.shared.is_some() || stage.chunks >= 5;
        let _active = if share { Some(self.enter()?) } else { None };
        let memory = self.store().reserve_memory(if share {
            4096
        } else {
            stage.chunks as usize * std::mem::size_of::<Chunk>() + 4096
        })?;
        let canonical = stage.manifest_id(source.operation_id);
        let header_key = keys::shared_manifest(source.dataset_id, canonical);
        let existing = tx.get(&header_key)?;
        if let Some(bytes) = &existing {
            SharedManifest::decode(bytes)?.check_stage(&stage)?;
        } else if stage.shared.is_some() {
            return Err(format::corrupt("shared Manifest header missing"));
        }
        let has_header = existing.is_some();
        drop(existing);
        let mut chunks = if share {
            None
        } else {
            Some(Vec::with_capacity(stage.chunks as usize))
        };
        const _: () = assert!(std::mem::size_of::<Option<[Option<Locator>; 16]>>() + 2048 <= 4096);
        let mut verified = if share {
            Some([None::<Locator>; 16])
        } else {
            None
        };
        let prefix = keys::manifest_prefix(source.dataset_id, canonical);
        let mut after_buf = [0u8; keys::MANIFEST_KEY_BYTES];
        let mut after_len = prefix.len();
        after_buf[..after_len].copy_from_slice(&prefix);
        let (mut position, mut count) = (0u64, 0u64);
        loop {
            let page = tx.scan(Some(&after_buf[..after_len]), 1)?;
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
                if count >= stage.chunks {
                    return Err(format::corrupt("native clone manifest has extra chunks"));
                }
                let slot = (item.handle & 15) as usize;
                let cached = verified
                    .as_ref()
                    .and_then(|cache| cache[slot])
                    .filter(|location| location.handle == item.handle);
                let location = if let Some(location) = cached {
                    location
                } else {
                    let bytes = tx
                        .get(&keys::locator(source.dataset_id, item.handle))?
                        .ok_or_else(|| format::corrupt("native clone locator missing"))?;
                    Locator::decode(source.dataset_id, item.handle, &bytes)?
                };
                if location.logical_bytes != item.length {
                    return Err(format::corrupt("native clone locator length differs"));
                }
                position = position
                    .checked_add(u64::from(item.length))
                    .filter(|end| *end <= source.logical_bytes)
                    .ok_or_else(|| format::corrupt("native clone manifest exceeds receipt"))?;
                count += 1;
                if let Some(chunks) = &mut chunks {
                    chunks.push(Chunk {
                        hash: location.hash,
                        logical: item.length,
                        payload: None,
                        journal: None,
                        verified: Some(location),
                    });
                } else if cached.is_none() {
                    let indexed = tx
                        .get(&keys::index(source.dataset_id, location.hash))?
                        .ok_or_else(|| {
                            Error::Conflict("verified native chunk was retired".into())
                        })?;
                    if format::handle(&indexed)? != item.handle {
                        return Err(Error::Conflict(
                            "verified native chunk index changed".into(),
                        ));
                    }
                    // The writer is held; this loop never mutates locator/index keys or calls out.
                    if let Some(verified) = verified.as_mut() {
                        verified[slot] = Some(location);
                    }
                }
            }
            after_buf.copy_from_slice(key);
            after_len = key.len();
        }
        if position != source.logical_bytes || count != stage.chunks {
            return Err(format::corrupt("native clone manifest is truncated"));
        }
        if let Some(chunks) = chunks {
            return self.prepare_encoded_in(
                tx,
                &EncodedBlob {
                    store_id: self.store().id(),
                    dataset: source.dataset_id,
                    hash: source.content_hash,
                    logical: source.logical_bytes,
                    chunks,
                    body_backing: None,
                    _verified_view: None,
                    _journal_reuse: None,
                    _memory: memory,
                },
            );
        }
        if !has_header {
            tx.put(&header_key, &SharedManifest::from_stage(&stage).encode())?;
        }
        let mut next = identity::counter(tx)?;
        let operation = identity::choose(tx, source.dataset_id, &mut next)?;
        let cloned = Stage {
            kind: StageKind::Committed,
            epoch: 1,
            logical: stage.logical,
            chunks: stage.chunks,
            hash: stage.hash,
            shared: Some(canonical),
        };
        tx.put(&keys::stage(source.dataset_id, operation), &cloned.encode())?;
        tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        cloned.receipt(source.dataset_id, operation)
    }
}

#[cfg(test)]
mod cache_tests;
