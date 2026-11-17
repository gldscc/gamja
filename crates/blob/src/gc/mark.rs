use crate::{
    format::corrupt, index::DiskIndex, manifest, pack, recovery::Generation, service::BlobStore,
};
use model::{DatasetId, PreparedReceipt, Result};
use std::fs;

pub(super) fn collect(
    store: &BlobStore,
    old: &Generation,
    marks: &DiskIndex,
    live: &mut dyn Iterator<Item = Result<PreparedReceipt>>,
    live_bytes: &mut [u64; 256],
) -> Result<()> {
    for receipt in live {
        let receipt = receipt?;
        let mut reader = store.manifest(&receipt)?;
        reader.validate(|record| {
            mark_chunk(old, marks, receipt.dataset_id, record.hash, live_bytes)
        })?;
    }
    for item in fs::read_dir(store.root.join("manifests"))? {
        let item = item?;
        if !item.file_name().to_string_lossy().ends_with(".manifest") {
            continue;
        }
        let mut reader = manifest::Reader::open(&item.path())?;
        let receipt = reader.receipt.clone();
        if store
            .marker(receipt.dataset_id, receipt.operation_id, true)?
            .is_some()
            || store
                .marker(receipt.dataset_id, receipt.operation_id, false)?
                .is_some()
        {
            continue;
        }
        reader.validate(|record| {
            mark_chunk(old, marks, receipt.dataset_id, record.hash, live_bytes)
        })?;
    }
    Ok(())
}
fn mark_chunk(
    old: &Generation,
    marks: &DiskIndex,
    dataset: DatasetId,
    hash: model::ChunkId,
    live_bytes: &mut [u64; 256],
) -> Result<()> {
    if marks.get(dataset, hash)?.is_some() {
        return Ok(());
    }
    let location = old
        .index
        .get(dataset, hash)?
        .ok_or_else(|| corrupt("live Manifest references missing indexed chunk"))?;
    marks.get_or_insert(dataset, hash, || {
        let shard = usize::try_from(location.pack.0).map_err(|_| corrupt("invalid Pack shard"))?;
        if shard >= live_bytes.len() {
            return Err(corrupt("invalid Pack shard"));
        }
        live_bytes[shard] = live_bytes[shard]
            .checked_add(u64::from(location.stored) + pack::HEADER_BYTES as u64)
            .ok_or_else(|| corrupt("live Pack byte count overflow"))?;
        Ok(location)
    })?;
    Ok(())
}
