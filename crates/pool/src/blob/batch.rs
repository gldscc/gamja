use super::{
    NativeBlob,
    encoded::Chunk,
    format::{Block, MAX_BLOCK_CHUNKS},
    keys,
};
use contracts::slab::{ContentId, ExtentPtr, SlabPort};
use model::{
    ChunkId, DatasetId, Error, OperationId, Result,
    cdc::{GearTable, SuperFeatureSketch},
};
use volume::{Store, Transaction, budget::MemoryLease};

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

enum PendingPut<'a> {
    Borrowed {
        slot_idx: usize,
        raw: &'a [u8],
        sketch: SuperFeatureSketch,
    },
    Owned {
        slot_idx: usize,
        raw: Vec<u8>,
        sketch: SuperFeatureSketch,
    },
}

pub(crate) fn materialize_and_store_extents(
    journal_tx: Option<&Transaction<'_>>,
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
                    let pinned = slab.pin_extent(&verified_ptr).map_err(|err| match err {
                        Error::NotFound => Error::from(super::gc::ChunkRetired::PrepareAgain),
                        other => other,
                    })?;
                    acquired.push(pinned);
                    slots[flat_idx] = Some(pinned);
                } else if let Some(payload) = &chunk.payload {
                    let raw = payload.as_slice();
                    let sketch = if chunk.sketch == SuperFeatureSketch::ZERO && !raw.is_empty() {
                        GearTable::DEFAULT.sketch(raw)
                    } else {
                        chunk.sketch
                    };
                    pending_puts.push(PendingPut::Borrowed {
                        slot_idx: flat_idx,
                        raw,
                        sketch,
                    });
                } else if let Some(frame) = chunk.journal {
                    let tx = journal_tx.ok_or_else(|| {
                        Error::InvalidArgument(
                            "approved journal frame materialization requires CoW transaction"
                                .into(),
                        )
                    })?;
                    let raw = read_journal_frame_raw(tx, blob.store(), chunk, &frame)?;
                    let sketch = GearTable::DEFAULT.sketch(&raw);
                    pending_puts.push(PendingPut::Owned {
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
                    let pinned = slab.pin_extent(&ptr).map_err(|err| match err {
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
            let refs: Vec<(&[u8], SuperFeatureSketch)> = pending_puts
                .iter()
                .map(|p| match p {
                    PendingPut::Borrowed { raw, sketch, .. } => (*raw, *sketch),
                    PendingPut::Owned { raw, sketch, .. } => (raw.as_slice(), *sketch),
                })
                .collect();
            let put_ptrs = slab.put_chunks(&refs)?;
            acquired.extend_from_slice(&put_ptrs);
            for (pending, ptr) in pending_puts.iter().zip(put_ptrs) {
                let slot_idx = match pending {
                    PendingPut::Borrowed { slot_idx, .. } | PendingPut::Owned { slot_idx, .. } => {
                        *slot_idx
                    }
                };
                slots[slot_idx] = Some(ptr);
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
    for ptr in ptrs {
        let _ = slab.release_extent(ptr);
    }
}

fn read_journal_frame_raw(
    tx: &Transaction<'_>,
    store: &Store,
    chunk: &Chunk,
    frame: &super::encoded::JournalFrame,
) -> Result<Vec<u8>> {
    let mut scratch: Option<MemoryLease> = None;
    let mut raw = Vec::new();
    tx.with_committed_payload_reader(|committed| {
        let need = frame.stored as usize + 512;
        match &mut scratch {
            Some(lease) if lease.bytes() < need => lease.resize(need)?,
            Some(_) => {}
            None => scratch = Some(store.reserve_memory(need)?),
        }
        let mut stored = vec![0u8; frame.stored as usize];
        committed(frame.address, &mut stored)?;
        if ChunkId::from_bytes(&stored) != frame.checksum {
            return Err(Error::corruption("approved journal frame digest differs"));
        }
        raw = Chunk::decode_raw_owned(frame.codec, &stored, chunk.logical as usize)?;
        if ChunkId::from_bytes(&raw) != chunk.hash {
            return Err(Error::corruption("decoded journal chunk digest differs"));
        }
        Ok(())
    })?;
    Ok(raw)
}
