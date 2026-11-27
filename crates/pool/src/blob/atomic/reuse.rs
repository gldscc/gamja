use super::refresh_chunk;
use crate::blob::{
    encoded::{Chunk, Payload},
    format::{Locator, corrupt},
};
use ::blob::{chunking, compression};
use model::{ChunkId, Error, Result};
use volume::{Snapshot, Store};

pub(super) fn refresh_located(
    store: &Store,
    snapshot: &Snapshot,
    mut chunks: &mut [Chunk],
    mut locations: &[Option<Locator>],
) -> Result<()> {
    let max_read = store.limits().max_transfer_bytes.min(chunking::MAX_BYTES);
    while !chunks.is_empty() {
        let Some(run) = verify_raw_run(store, snapshot, chunks, locations, max_read)? else {
            return chunks
                .iter_mut()
                .zip(locations)
                .try_for_each(|(chunk, &location)| refresh_chunk(snapshot, chunk, location));
        };
        let consumed = match run {
            0 => {
                refresh_chunk(snapshot, &mut chunks[0], locations[0])?;
                1
            }
            count => count,
        };
        chunks = &mut chunks[consumed..];
        locations = &locations[consumed..];
    }
    Ok(())
}

// None leaves the remaining chunks to the per-chunk path if scratch cannot be admitted.
fn verify_raw_run(
    store: &Store,
    snapshot: &Snapshot,
    chunks: &mut [Chunk],
    locations: &[Option<Locator>],
    max_read: usize,
) -> Result<Option<usize>> {
    let Some(first) = locations[0] else {
        return Ok(Some(0));
    };
    let mut next = first.address;
    let mut bytes = 0;
    let mut count = 0;
    for (chunk, &location) in chunks.iter().zip(locations) {
        let Some(location) = location else { break };
        let size = location.stored_bytes as usize;
        if size == 0
            || location.stored_bytes != location.logical_bytes
            || location.address != next
            || location.codec != compression::RAW
            || location.logical_bytes != chunk.logical
            || location.hash != chunk.hash
            || bytes + size > max_read
            || !chunk.payload.as_ref().is_some_and(|payload| {
                payload.codec() == compression::RAW && payload.as_slice().len() == size
            })
        {
            break;
        }
        bytes += size;
        count += 1;
        next.offset += location.stored_bytes;
    }
    if count < 2 {
        return Ok(Some(0));
    }
    let _memory = match store.reserve_memory(bytes + 512) {
        Ok(memory) => memory,
        Err(Error::ResourceExhausted(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut raw = Vec::new();
    if raw.try_reserve_exact(bytes).is_err() {
        return Ok(None);
    }
    raw.resize(bytes, 0);
    match snapshot.read_bytes(first.address, &mut raw) {
        Ok(()) => {}
        Err(Error::ResourceExhausted(_)) => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut offset = 0;
    for (chunk, location) in chunks[..count].iter_mut().zip(locations) {
        let Some(location) = *location else {
            return Ok(None);
        };
        let end = offset + location.stored_bytes as usize;
        let stored = &raw[offset..end];
        let Some(payload) = chunk.payload.as_ref() else {
            return Ok(None);
        };
        let equal = stored == payload.as_slice();
        // SharedRaw is the immutable ingress slice hashed into chunk.hash before publication.
        // Exact byte equality with that slice also verifies the stored digest.
        if !(equal && matches!(payload, Payload::SharedRaw(_)))
            && ChunkId::from_bytes(stored) != location.hash
        {
            return Err(corrupt("native chunk digest mismatch"));
        }
        if !equal {
            return Err(corrupt("hash collision on concurrent native insertion"));
        }
        chunk.mark_verified(location);
        offset = end;
    }
    Ok(Some(count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{NativeBlob, read};
    use bytes::Bytes;
    use model::DatasetId;
    use std::os::unix::fs::FileExt;
    use std::sync::Arc;
    use volume::{Limits, device::Group};

    #[test]
    fn adjacent_raw_chunks_share_reads_and_still_require_byte_equality() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(directory.path().join("pool"), 64 << 20)?,
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let dataset = DatasetId(7);
        let mut body = vec![0; 1 << 20];
        blake3::Hasher::new()
            .update(b"bounded raw reuse run")
            .finalize_xof()
            .fill(&mut body);
        let frozen = Bytes::from(body);
        let seed = blob.encode_frozen_small(dataset, &frozen)?;
        let mut separate = blob.encode_frozen_small(dataset, &frozen)?;
        let mut grouped = blob.encode_frozen_small(dataset, &frozen)?;
        let mut mismatch = blob.encode_frozen_small(dataset, &frozen)?;
        let mut incoming = blob.encode_frozen_small(dataset, &frozen)?;
        store.transaction(|transaction| {
            blob.prepare_encoded_in(transaction, &seed)?;
            Ok(())
        })?;
        let snapshot = store.snapshot()?;
        let locations = read::lookup_batch(&snapshot, dataset, &grouped.chunks)?;
        let before = store.telemetry().reads;
        for (chunk, &location) in separate.chunks.iter_mut().zip(&locations) {
            refresh_chunk(&snapshot, chunk, location)?;
        }
        let per_chunk = store.telemetry().reads - before;
        let before = store.telemetry().reads;
        refresh_located(&store, &snapshot, &mut grouped.chunks, &locations)?;
        let grouped_reads = store.telemetry().reads - before;
        assert_eq!(per_chunk, locations.len() as u64);
        assert!(grouped_reads < per_chunk, "{grouped_reads} >= {per_chunk}");
        eprintln!("raw reuse verification reads: {per_chunk} -> {grouped_reads}");
        assert!(
            grouped
                .chunks
                .iter()
                .zip(&locations)
                .all(|(chunk, &location)| {
                    location.is_some() && chunk.verified == location && chunk.payload.is_none()
                })
        );

        let start = locations
            .windows(2)
            .position(|pair| {
                let [Some(first), Some(second)] = pair else {
                    return false;
                };
                let mut next = first.address;
                next.offset += first.stored_bytes;
                next == second.address
                    && first.codec == compression::RAW
                    && second.codec == compression::RAW
                    && (first.stored_bytes + second.stored_bytes) as usize <= chunking::MAX_BYTES
            })
            .expect("canonical fixture has adjacent RAW chunks");
        let pair = &locations[start..start + 2];
        {
            let bytes = pair
                .iter()
                .map(|l| l.unwrap().stored_bytes as usize)
                .sum::<usize>();
            let free = store.limits().memory_bytes - store.budget_stats().used_bytes;
            let _pressure = store.reserve_memory(free - bytes - 512)?;
            assert_eq!(
                store.limits().memory_bytes - store.budget_stats().used_bytes,
                bytes + 512,
            );
            assert_eq!(
                verify_raw_run(
                    &store,
                    &snapshot,
                    &mut mismatch.chunks[start..start + 2],
                    pair,
                    chunking::MAX_BYTES
                )?,
                None
            );
            assert!(
                mismatch.chunks[start..start + 2]
                    .iter()
                    .all(|chunk| chunk.verified.is_none())
            );
        }
        let second = &mut mismatch.chunks[start + 1];
        let mut changed = second.payload.as_ref().unwrap().as_slice().to_vec();
        changed[0] ^= 1;
        second.payload = Some(Payload::Owned {
            codec: compression::RAW,
            bytes: changed,
        });
        assert!(matches!(
            verify_raw_run(&store, &snapshot, &mut mismatch.chunks[start..start + 2],
                           pair, chunking::MAX_BYTES),
            Err(Error::Corruption(reason)) if reason == "hash collision on concurrent native insertion"
        ));

        let byte = incoming.chunks[start + 1]
            .payload
            .as_ref()
            .unwrap()
            .as_slice()[0];
        let device = std::fs::OpenOptions::new()
            .write(true)
            .open(directory.path().join("pool"))?;
        device.write_all_at(
            &[byte ^ 1],
            volume::format::physical(pair[1].unwrap().address)?,
        )?;
        assert!(matches!(
            verify_raw_run(&store, &snapshot, &mut incoming.chunks[start..start + 2],
                           pair, chunking::MAX_BYTES),
            Err(Error::Corruption(reason)) if reason == "native chunk digest mismatch"
        ));
        Ok(())
    }
}
