use super::{
    CHECK_ROWS, NativeBlob,
    chunks::{RUN_BYTES, RUN_ENTRIES},
    format::{Block, MAX_BLOCK_CHUNKS},
    keys, scratch,
};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId};
use model::{DatasetId, Error, OperationId, Result};
use std::{sync::Arc, time::Duration};
use volume::{KvOp, Limits, Store, device::Group};

const DATASET: DatasetId = DatasetId(7);
const OPERATION: OperationId = OperationId(21);
const UNIQUE: usize = 2 * RUN_ENTRIES;
const MANIFEST_ROWS: usize = 2 * UNIQUE / MAX_BLOCK_CHUNKS;
const INITIAL_CHECKS: usize = (MANIFEST_ROWS + 1).div_ceil(CHECK_ROWS as usize);

fn fixture() -> Result<(tempfile::TempDir, Arc<Store>, NativeBlob, u64)> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("stats.img"), 32 << 20)?,
        Limits::for_memory_budget(8 << 20)?,
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let mut metadata_bytes = (keys::schema().len() + super::format::SCHEMA.len()) as u64;
    // The second sweep repeats every ID with different sizes. This also
    // exercises first-reference semantics across temporary runs.
    const BATCH_ROWS: usize = 64;
    for start in (0..MANIFEST_ROWS).step_by(BATCH_ROWS) {
        let mut batch = Vec::new();
        for row in start..(start + BATCH_ROWS).min(MANIFEST_ROWS) {
            let ptrs: [ExtentPtr; MAX_BLOCK_CHUNKS] = std::array::from_fn(|index| {
                let position = row * MAX_BLOCK_CHUNKS + index;
                let id = (UNIQUE - position % UNIQUE) as u64;
                let mut content = [0; 32];
                // Concentrate all IDs in one prefix and visit in descending order.
                content[24..].copy_from_slice(&id.to_be_bytes());
                let first = position < UNIQUE;
                ExtentPtr {
                    content_id: ContentId(content),
                    slab_id: SlabId(1),
                    byte_offset: 0,
                    stored_len: if first { 17 } else { 33 },
                    raw_len: if first { 101 } else { 211 },
                    codec: Codec::Zstd,
                    delta_base: None,
                }
            });
            let key = keys::manifest_key(DATASET, OPERATION, row as u64);
            let value = Block::encode_extents(1, &ptrs)?;
            metadata_bytes += (key.len() + value.len()) as u64;
            batch.push((key, value));
        }
        let ops: Vec<_> = batch.iter().map(|(k, v)| KvOp::Put(k, v)).collect();
        store.commit_kv_ops(&ops, Duration::from_secs(5))?;
    }
    store.flush_delta_overlay()?;
    Ok((dir, store, blob, metadata_bytes))
}

fn leased_bytes(store: &Store) -> usize {
    let stats = store.budget_stats();
    stats.used_bytes - stats.cache_bytes
}

#[test]
fn stats_scan_manifest_metadata_once_and_merge_exact_totals() -> Result<()> {
    let (_dir, store, blob, metadata_bytes) = fixture()?;
    let generation = store.generation()?;
    let mut checks = 0;
    let mut scan_checks = 0;
    let stats = blob.stats_with_check(|| {
        checks += 1;
        if store.activity().read_views > 0 {
            scan_checks += 1;
        }
        if checks == INITIAL_CHECKS + 1 {
            // Merge must use the captured metadata and release the view before
            // processing the temporary files.
            assert_eq!(store.activity().read_views, 0);
            let key = keys::manifest_key(DATASET, OPERATION, 0);
            store.commit_kv_ops(&[KvOp::Delete(&key)], Duration::from_secs(5))?;
        }
        Ok(())
    })?;
    assert_eq!(scan_checks, INITIAL_CHECKS);
    assert!(checks > INITIAL_CHECKS + 1);
    assert_eq!(stats.generation, generation);
    assert_eq!(stats.metadata_record_bytes, metadata_bytes);
    assert_eq!(stats.manifest_blocks, MANIFEST_ROWS as u64);
    assert_eq!(stats.manifest_references, 2 * UNIQUE as u64);
    assert_eq!(stats.unique_chunks, UNIQUE as u64);
    assert_eq!(stats.logical_chunk_bytes, 101 * UNIQUE as u64);
    assert_eq!(stats.stored_chunk_bytes, 17 * UNIQUE as u64);
    assert_eq!(stats.referenced_logical_bytes, (101 + 211) * UNIQUE as u64);
    Ok(())
}

#[test]
fn stats_bound_scratch_memory_and_release_budget_after_merge_cancellation() -> Result<()> {
    let (_dir, store, blob, _) = fixture()?;
    let baseline = leased_bytes(&store);
    let mut checks = 0;
    let result = blob.stats_with_check(|| {
        checks += 1;
        if checks == INITIAL_CHECKS + 1 {
            // The export and its read lease are gone once merging starts.
            let leased = leased_bytes(&store) - baseline;
            let buffers = RUN_BYTES + scratch::MEMORY_BYTES;
            assert!(
                (buffers..buffers + (64 << 10)).contains(&leased),
                "unexpected stats working memory: {leased}"
            );
        }
        if checks == INITIAL_CHECKS + 3 {
            return Err(Error::conflict("stats cancelled during merge"));
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::Conflict(msg)) if msg == "stats cancelled during merge"));
    assert_eq!(checks, INITIAL_CHECKS + 3);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(leased_bytes(&store), baseline);
    Ok(())
}
