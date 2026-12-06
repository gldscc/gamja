use super::{
    NativeBlob,
    encoded::Chunk,
    format::{Block, MAX_BLOCK_CHUNKS},
    keys,
};
use contracts::slab::{ContentId, ExtentPtr, SlabPort};
use model::{
    DatasetId, Error, OperationId, Result,
    cdc::{GearTable, Sketch},
};

pub(crate) fn write_manifest(
    tx: &mut dyn kv::RawKv,
    dataset: DatasetId,
    operation: OperationId,
    mut offset: u64,
    ptrs: &[ExtentPtr],
) -> Result<()> {
    let store_generation = tx.store_generation().max(1);
    for ptr_group in ptrs.chunks(MAX_BLOCK_CHUNKS) {
        tx.put(
            &keys::manifest_key(dataset, operation, offset),
            &Block::encode_extents(store_generation, ptr_group)?,
        )?;
        for ptr in ptr_group {
            offset = offset
                .checked_add(u64::from(ptr.raw_len))
                .ok_or(Error::InvalidArgument(
                    "native Manifest offset overflow".into(),
                ))?;
        }
    }
    Ok(())
}

struct PendingPut<'a> {
    slot_idx: usize,
    raw: &'a [u8],
    sketch: Sketch,
}

pub(crate) fn materialize_and_store_extents(
    blob: &NativeBlob,
    sources: &[&[Chunk]],
) -> Result<Vec<Vec<ExtentPtr>>> {
    let slab = blob.inner.slab.as_ref();
    let total_chunks: usize = sources.iter().map(|s| s.len()).sum();
    let mut slots: Vec<Option<ExtentPtr>> = vec![None; total_chunks];
    let mut acquired: Vec<ExtentPtr> = Vec::with_capacity(total_chunks);
    let mut pending_puts: Vec<PendingPut<'_>> = Vec::new();

    let result = (|| -> Result<()> {
        let mut flat_idx = 0usize;
        for chunks in sources {
            for chunk in *chunks {
                if let Some(staged_ptr) = chunk.staged {
                    // Ownership stays with caller's MaterializedGuard until transaction commit.
                    slots[flat_idx] = Some(staged_ptr);
                } else if let Some(verified_ptr) = chunk.verified {
                    let pinned = slab.pin(&verified_ptr).map_err(|err| match err {
                        Error::NotFound => Error::from(super::gc::ChunkRetired::PrepareAgain),
                        other => other,
                    })?;
                    acquired.push(pinned);
                    slots[flat_idx] = Some(pinned);
                } else if let Some(payload) = &chunk.payload {
                    let raw = payload.as_slice();
                    let sketch = if chunk.sketch == Sketch::ZERO && !raw.is_empty() {
                        GearTable::DEFAULT.sketch(raw)
                    } else {
                        chunk.sketch
                    };
                    pending_puts.push(PendingPut {
                        slot_idx: flat_idx,
                        raw,
                        sketch,
                    });
                } else if let Some(ptr) = blob
                    .fabric()
                    .and_then(|f| f.cas_index().lookup_live_ptr(ContentId(chunk.hash.0)))
                {
                    if ptr.raw_len != chunk.logical {
                        return Err(Error::corruption("slab deduplicated chunk length differs"));
                    }
                    let pinned = slab.pin(&ptr).map_err(|err| match err {
                        Error::NotFound => Error::from(super::gc::ChunkRetired::PrepareAgain),
                        other => other,
                    })?;
                    acquired.push(pinned);
                    slots[flat_idx] = Some(pinned);
                } else {
                    return Err(Error::corruption("encoded chunk has no content source"));
                }
                flat_idx += 1;
            }
        }

        if !pending_puts.is_empty() {
            let refs: Vec<(&[u8], Sketch)> =
                pending_puts.iter().map(|p| (p.raw, p.sketch)).collect();
            let put_ptrs = slab.put_batch(&refs)?;
            acquired.extend_from_slice(&put_ptrs);
            for (pending, ptr) in pending_puts.iter().zip(put_ptrs) {
                slots[pending.slot_idx] = Some(ptr);
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        release_extents(slab, &acquired);
        return Err(err);
    }

    let mut stored_all: Vec<Vec<ExtentPtr>> = Vec::with_capacity(sources.len());
    let mut flat_iter = slots.into_iter();
    for chunks in sources {
        let mut group = Vec::with_capacity(chunks.len());
        for _ in *chunks {
            let ptr = flat_iter
                .next()
                .flatten()
                .ok_or_else(|| Error::backend_message("missing ExtentPtr after slab batch"))?;
            group.push(ptr);
        }
        stored_all.push(group);
    }
    Ok(stored_all)
}

pub(crate) fn release_extents(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) {
    if !ptrs.is_empty() {
        let _ = slab.release_batch(ptrs);
    }
}
