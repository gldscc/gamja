//! Validate source manifests completely, then share large immutable bodies in the caller's root.
use super::{
    MAX_SMALL_BYTES, NativeBlob,
    atomic::EncodedBlob,
    encoded::Chunk,
    format::{self, Block, Locator, ManifestId, SharedManifest, Stage, StageKind},
    gc, identity, keys,
    stage::transaction_stage,
};
use model::{Error, PreparedReceipt, Result};
use volume::{Transaction, budget::MemoryLease};

enum ClonePlan {
    Inline(Vec<Chunk>),
    Shared {
        canonical: ManifestId,
        has_header: bool,
    },
}

impl NativeBlob {
    pub fn clone_receipt_in(
        &self,
        tx: &mut Transaction<'_>,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        let stage = self.validate_clone_source(tx, source)?;
        let share = stage.shared.is_some() || stage.chunks >= 5;
        let _active = if share { Some(self.enter()?) } else { None };
        let memory = self.reserve_clone_memory(&stage, share)?;
        let plan = collect_clone_plan(tx, source, &stage, share)?;
        match plan {
            ClonePlan::Inline(chunks) => self.prepare_encoded_in(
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
            ),
            ClonePlan::Shared {
                canonical,
                has_header,
            } => commit_shared_clone(tx, source, &stage, canonical, has_header),
        }
    }

    fn validate_clone_source(
        &self,
        tx: &mut Transaction<'_>,
        source: &PreparedReceipt,
    ) -> Result<Stage> {
        if tx.id() != self.store().id() || source.logical_bytes > MAX_SMALL_BYTES as u64 {
            return Err(Error::InvalidArgument(
                "native clone domain or size differs".into(),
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
            return Err(Error::corruption(
                "native clone manifest exceeds atomic chunk bound",
            ));
        }
        Ok(stage)
    }

    fn reserve_clone_memory(&self, stage: &Stage, share: bool) -> Result<MemoryLease> {
        self.store().reserve_memory(if share {
            4096
        } else {
            stage.chunks as usize * std::mem::size_of::<Chunk>() + 4096
        })
    }
}

fn collect_clone_plan(
    tx: &mut Transaction<'_>,
    source: &PreparedReceipt,
    stage: &Stage,
    share: bool,
) -> Result<ClonePlan> {
    let canonical = stage.manifest_id(source.operation_id);
    let header_key = keys::shared_manifest(source.dataset_id, canonical);
    let existing = tx.get(&header_key)?;
    if let Some(bytes) = &existing {
        SharedManifest::decode(bytes)?.check_stage(stage)?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption("shared Manifest header missing"));
    }
    let has_header = existing.is_some();
    drop(existing);

    const _: () = assert!(std::mem::size_of::<Option<[Option<Locator>; 16]>>() + 2048 <= 4096);
    let mut chunks = (!share).then(|| Vec::with_capacity(stage.chunks as usize));
    let mut verified = share.then_some([None::<Locator>; 16]);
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
            return Err(Error::corruption("native clone manifest gap"));
        }
        let block = Block::decode(value)?;
        for item in &block.entries[..block.count] {
            if count >= stage.chunks {
                return Err(Error::corruption("native clone manifest has extra chunks"));
            }
            let location = resolve_verified_locator(tx, source, item.handle, verified.as_mut())?;
            if location.logical_bytes != item.length {
                return Err(Error::corruption("native clone locator length differs"));
            }
            position = position
                .checked_add(u64::from(item.length))
                .filter(|end| *end <= source.logical_bytes)
                .ok_or_else(|| Error::corruption("native clone manifest exceeds receipt"))?;
            count += 1;
            if let Some(chunks) = &mut chunks {
                chunks.push(Chunk {
                    hash: location.hash,
                    logical: item.length,
                    payload: None,
                    journal: None,
                    verified: Some(location),
                });
            }
        }
        after_buf.copy_from_slice(key);
        after_len = key.len();
    }
    if position != source.logical_bytes || count != stage.chunks {
        return Err(Error::corruption("native clone manifest is truncated"));
    }
    Ok(match chunks {
        Some(chunks) => ClonePlan::Inline(chunks),
        None => ClonePlan::Shared {
            canonical,
            has_header,
        },
    })
}

fn resolve_verified_locator(
    tx: &mut Transaction<'_>,
    source: &PreparedReceipt,
    handle: u64,
    verified: Option<&mut [Option<Locator>; 16]>,
) -> Result<Locator> {
    let slot = (handle & 15) as usize;
    if let Some(location) = verified
        .as_ref()
        .and_then(|cache| cache[slot])
        .filter(|location| location.handle == handle)
    {
        return Ok(location);
    }
    let bytes = tx
        .get(&keys::locator(source.dataset_id, handle))?
        .ok_or_else(|| Error::corruption("native clone locator missing"))?;
    let location = Locator::decode(source.dataset_id, handle, &bytes)?;
    if let Some(cache) = verified {
        let indexed = tx
            .get(&keys::index(source.dataset_id, location.hash))?
            .ok_or_else(|| Error::from(super::gc::ChunkRetired::Source))?;
        if format::handle(&indexed)? != handle {
            return Err(Error::Conflict(
                "verified native chunk index changed".into(),
            ));
        }
        cache[slot] = Some(location);
    }
    Ok(location)
}

fn commit_shared_clone(
    tx: &mut Transaction<'_>,
    source: &PreparedReceipt,
    stage: &Stage,
    canonical: ManifestId,
    has_header: bool,
) -> Result<PreparedReceipt> {
    if !has_header {
        let header_key = keys::shared_manifest(source.dataset_id, canonical);
        tx.put(&header_key, &SharedManifest::from_stage(stage).encode())?;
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

#[cfg(test)]
mod cache_tests;
