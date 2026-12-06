use super::{
    compression,
    encoded::Chunk,
    format::{Block, MAX_BLOCK_CHUNKS},
    keys,
};
use contracts::slab::{ContentId, ExtentPtr, SlabPort};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use std::borrow::Cow;
use volume::{Store, Transaction, budget::MemoryLease};

pub(crate) fn write_manifest(
    tx: &mut Transaction<'_>,
    dataset: DatasetId,
    operation: OperationId,
    mut offset: u64,
    ptrs: &[ExtentPtr],
) -> Result<()> {
    let store_generation = tx.generation().saturating_add(1);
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

pub(crate) fn materialize_and_store_extents(
    tx: &Transaction<'_>,
    store: &Store,
    slab: &dyn SlabPort,
    sources: &[&[Chunk]],
) -> Result<Vec<Vec<ExtentPtr>>> {
    let mut stored_all: Vec<Vec<ExtentPtr>> = Vec::with_capacity(sources.len());
    let mut flat_stored: Vec<ExtentPtr> = Vec::new();
    let result = (|| -> Result<()> {
        for chunks in sources {
            let mut group = Vec::with_capacity(chunks.len());
            for chunk in *chunks {
                let raw = resolve_raw_chunk(tx, store, slab, chunk)?;
                let ptr = slab.put_chunk(&raw)?;
                flat_stored.push(ptr);
                group.push(ptr);
            }
            stored_all.push(group);
        }
        Ok(())
    })();
    if let Err(err) = result {
        release_extents(slab, &flat_stored);
        return Err(err);
    }
    Ok(stored_all)
}

pub(crate) fn release_extents(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) {
    for ptr in ptrs {
        let _ = slab.release_extent(ptr);
    }
}

fn resolve_raw_chunk<'a>(
    tx: &Transaction<'_>,
    store: &Store,
    slab: &dyn SlabPort,
    chunk: &'a Chunk,
) -> Result<Cow<'a, [u8]>> {
    if let Some(payload) = &chunk.payload {
        return compression::decode_borrowed(
            payload.codec(),
            payload.as_slice(),
            chunk.logical as usize,
        );
    }
    if let Some(frame) = chunk.journal {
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
        return Ok(Cow::Owned(raw));
    }
    if let Some(ptr) = chunk.verified {
        let bytes = slab.get_extent(&ptr)?;
        if bytes.len() != chunk.logical as usize {
            return Err(Error::corruption("slab deduplicated chunk length differs"));
        }
        return Ok(Cow::Owned(bytes.to_vec()));
    }
    if let Some(fabric) = super::lookup_fabric_for_store(store.id())
        && let Some(ptr) = fabric.cas_index().lookup_live_ptr(ContentId(chunk.hash.0))
    {
        let bytes = slab.get_extent(&ptr)?;
        if bytes.len() != chunk.logical as usize {
            return Err(Error::corruption("slab deduplicated chunk length differs"));
        }
        return Ok(Cow::Owned(bytes.to_vec()));
    }
    Err(Error::corruption("encoded chunk has no content source"))
}
