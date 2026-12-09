use super::{
    CHECK_ROWS, NativeBlob,
    chunks::{WINDOW_BYTES, WINDOW_ENTRIES},
    format::{Block, MAX_BLOCK_CHUNKS},
    keys,
};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId};
use model::{DatasetId, Error, OperationId, Result};
use std::{sync::Arc, time::Duration};
use volume::{KvOp, Limits, Store, device::Group};

const DATASET: DatasetId = DatasetId(7);
const OPERATION: OperationId = OperationId(21);
const UNIQUE: usize = 2 * WINDOW_ENTRIES;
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
    // exercises first-reference semantics for IDs deferred to later passes.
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
fn stats_keep_exact_totals_on_one_view_across_manifest_rescans() -> Result<()> {
    let (_dir, store, blob, metadata_bytes) = fixture()?;
    let generation = store.generation()?;
    let mut checks = 0;
    let stats = blob.stats_with_check(|| {
        checks += 1;
        if checks == INITIAL_CHECKS + 1 {
            // Delete an ID that was deferred to a later pass. That pass must
            // still use the original view and see its first stored length.
            let key = keys::manifest_key(DATASET, OPERATION, 0);
            store.commit_kv_ops(&[KvOp::Delete(&key)], Duration::from_secs(5))?;
        }
        Ok(())
    })?;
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
fn stats_bound_the_window_and_release_budget_after_rescan_cancellation() -> Result<()> {
    let (_dir, store, blob, _) = fixture()?;
    let baseline = leased_bytes(&store);
    let mut checks = 0;
    let result = blob.stats_with_check(|| {
        checks += 1;
        if checks == INITIAL_CHECKS + 1 {
            // Between passes the export cursor is gone. The window, view
            // lease and scratch must still fit within this fixed bound.
            let leased = leased_bytes(&store) - baseline;
            assert!(
                (WINDOW_BYTES..WINDOW_BYTES + (64 << 10)).contains(&leased),
                "unexpected stats working memory: {leased}"
            );
        }
        if checks == INITIAL_CHECKS + 2 {
            return Err(Error::conflict("stats cancelled during rescan"));
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::Conflict(msg)) if msg == "stats cancelled during rescan"));
    assert_eq!(checks, INITIAL_CHECKS + 2);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(leased_bytes(&store), baseline);
    Ok(())
}
