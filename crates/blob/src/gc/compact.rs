use crate::{compression, format::corrupt, index::DiskIndex, pack, recovery::Generation};
use model::{DatasetId, Result};
use std::fs;

pub(super) struct CompactStats {
    pub reused_pack_bytes: u64,
    pub rewritten_chunk_bytes: u64,
}
pub(super) fn materialize(
    old: &Generation,
    new: &Generation,
    marks: &DiskIndex,
    live_bytes: &[u64; 256],
) -> Result<CompactStats> {
    let mut keep = [false; 256];
    let mut reused_pack_bytes = 0u64;
    let mut rewritten_chunk_bytes = 0u64;
    let mut compressor = compression::Compressor::new()?;
    // A fixed 256-entry summary avoids a RAM mark set and avoids copying dense payload.
    for (shard, bytes) in live_bytes.iter().enumerate() {
        if *bytes == 0 {
            continue;
        }
        let operation = model::OperationId(shard as u128);
        let source = pack::path(&old.packs, DatasetId(0), operation);
        let total = fs::metadata(&source)?.len();
        if *bytes > total {
            return Err(corrupt("live Pack bytes exceed file size"));
        }
        if *bytes >= total - total / 10 {
            fs::hard_link(&source, pack::path(&new.packs, DatasetId(0), operation))?;
            keep[shard] = true;
            reused_pack_bytes += total;
        }
    }
    marks.for_each(|dataset, hash, location| {
        let raw = pack::read(&old.packs, dataset, hash, location)?;
        new.index.get_or_insert(dataset, hash, || {
            if keep[location.pack.0 as usize] {
                return Ok(location);
            }
            let (codec, encoded) = compressor.encode(&raw)?;
            let new_location = pack::Writer::open(
                &new.packs,
                dataset,
                model::OperationId(u128::from(hash.0[0])),
            )?
            .append(hash, raw.len() as u32, codec, encoded)?;
            rewritten_chunk_bytes += u64::from(new_location.stored);
            Ok(new_location)
        })?;
        Ok(())
    })?;
    Ok(CompactStats {
        reused_pack_bytes,
        rewritten_chunk_bytes,
    })
}
