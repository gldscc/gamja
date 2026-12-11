use super::{
    IndexTarget, SpfreshMaintainer,
    persist::{PersistPlan, PersistState, persist_mutation_batches, stage_tx_batch},
};
use crate::{
    engine::{
        KvDurabilityPort, TableEngine, WriteContext, WriteOpKind,
        codec::{VecIndexManifest, stored_raw_or_slab_bytes},
        store_io::{self, scan_snapshot_prefix},
    },
    keys,
    test_support::{del, full_schema, make_item, open_store, tkey, unit_vec},
};
use contracts::table::{
    BatchWriteOp, BatchWriteReq, BatchWriteTableOps, QuantizationKind, TableId, TablePort,
};
use model::Result;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{CentroidDirectory, DirEntry, LireOutcome, PostingList, SpfreshConfig},
};
use volume::{Limits, Snapshot, Store, device::Group};

#[derive(Default)]
struct CommitCounterBridge {
    commits: AtomicUsize,
}

impl CommitCounterBridge {
    fn count(&self) -> usize {
        self.commits.load(Ordering::Relaxed)
    }
}

impl KvDurabilityPort for CommitCounterBridge {
    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetainedLogicalBytes {
    posting_and_raw_bytes: u64,
    directory_bytes: u64,
    list_keys: usize,
    raw_keys: usize,
}

impl RetainedLogicalBytes {
    fn total_bytes(self) -> u64 {
        self.posting_and_raw_bytes
            .saturating_add(self.directory_bytes)
    }
}

fn measure_retained_logical_bytes(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
) -> Result<RetainedLogicalBytes> {
    let mut posting_and_raw_bytes = 0u64;
    let mut list_keys = 0usize;
    let mut raw_keys = 0usize;

    let list_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &list_prefix, None, true, |_, v| {
        list_keys += 1;
        posting_and_raw_bytes =
            posting_and_raw_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let raw_prefix = keys::vec_raw_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &raw_prefix, None, true, |_, v| {
        raw_keys += 1;
        posting_and_raw_bytes =
            posting_and_raw_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let dir_key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let directory_bytes = match snap.get(&dir_key)? {
        Some(raw) => stored_raw_or_slab_bytes(&raw)? as u64,
        None => 0,
    };

    Ok(RetainedLogicalBytes {
        posting_and_raw_bytes,
        directory_bytes,
        list_keys,
        raw_keys,
    })
}

fn read_manifest(snap: &Snapshot, table_id: TableId, vidx_id: u32) -> Result<VecIndexManifest> {
    let key = VecIndexManifest::meta_key(table_id, vidx_id)?;
    let raw = snap
        .get(&key)?
        .expect("VecIndexManifest should be persisted");
    VecIndexManifest::decode(&raw)
}

fn build_posting_list(
    cfg: &SpfreshConfig,
    list_id: u32,
    version: u64,
    record_start: u64,
    count: usize,
) -> Result<PostingList> {
    let centroid = unit_vec(u64::from(list_id) + 100, cfg.dim);
    let mut list = PostingList::new(cfg, list_id, version, centroid);
    for i in 0..count {
        let rec_id = record_start + i as u64;
        list.append_vector(rec_id, version, rec_id, &unit_vec(rec_id + 1_000, cfg.dim))?;
    }
    Ok(list)
}

fn seed_initial_index(
    engine: &TableEngine,
    target: &IndexTarget,
    ctx: &WriteContext,
    cfg: &SpfreshConfig,
    list_specs: &[(u32, usize)],
) -> Result<(VecIndexManifest, u64)> {
    let mut dir = CentroidDirectory::new(cfg.clone())?;
    dir.global_version = 1;
    let mut next_rec = 1u64;
    let mut total_bytes = 0u64;

    for &(list_id, count) in list_specs {
        let list = build_posting_list(cfg, list_id, 1, next_rec, count)?;
        next_rec += count as u64;
        dir.next_list_id = dir.next_list_id.max(list_id + 1);
        dir.entries.push(DirEntry {
            list_id,
            version: 1,
            count: count as u32,
            centroid: list.centroid.clone(),
        });
        let (_, new_b) = engine.execute_write_tx(target.table_id, ctx, |tx| {
            store_io::write_posting_list(tx, target.table_id, target.vidx_id, &list)
        })?;
        total_bytes = total_bytes.saturating_add(new_b);
    }

    let (_, dir_bytes) = engine.execute_write_tx(target.table_id, ctx, |tx| {
        store_io::write_centroid_directory_tx(tx, target.table_id, target.vidx_id, &dir)
    })?;
    total_bytes = total_bytes.saturating_add(dir_bytes);

    let manifest = VecIndexManifest {
        vector_count: next_rec - 1,
        list_count: list_specs.len() as u32,
        total_bytes,
        next_record_id: next_rec,
        next_record_version: 2,
    };
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    engine.execute_write_tx(target.table_id, ctx, |tx| {
        tx.put(&manifest_key, &manifest.encode())
    })?;

    Ok((manifest, dir_bytes))
}

#[test]
fn persist_multi_batch_deleted_lists_updates_manifest_and_survives_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-multi-batch-del.img");
    let store = open_store(&img_path);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(701);
    let dim = 64usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-multi-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    // Seed 10 lists including slab-spilled payloads (> 4 KiB) and inline payloads.
    let list_specs = [
        (0, 4),
        (1, 3),
        (2, 24), // slab-spilled posting + raw extents
        (3, 5),
        (4, 20), // slab-spilled
        (5, 6),
        (6, 7),
        (7, 18), // slab-spilled
        (8, 4),
        (9, 5),
    ];
    let (old_manifest, old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let snap_before = store.snapshot()?;
    let retained_before = measure_retained_logical_bytes(&snap_before, tid, vidx_id)?;
    assert_eq!(old_manifest.total_bytes, retained_before.total_bytes());
    assert_eq!(retained_before.list_keys, 10);
    assert_eq!(retained_before.raw_keys, 10);
    drop(snap_before);

    // Keep list 0 (updated) and list 1 (untouched); delete lists 2..=9 across multiple batches.
    let updated_list0 = build_posting_list(&cfg, 0, 2, 1, 6)?;
    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 10;
    new_dir.global_version = 2;
    new_dir.entries = vec![
        DirEntry {
            list_id: 0,
            version: 2,
            count: 6,
            centroid: updated_list0.centroid.clone(),
        },
        DirEntry {
            list_id: 1,
            version: 1,
            count: 3,
            centroid: unit_vec(101, dim),
        },
    ];
    let expected_new_dir_bytes = new_dir.encode()?.len() as u64;

    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: vec![updated_list0],
        deleted_list_ids: vec![2, 3, 4, 5, 6, 7, 8, 9],
        moved_records: Vec::new(),
        splits: 0,
        merges: 8,
        reassigned_vectors: 0,
    };

    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let commits_before = commits.count();
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        old_manifest: &old_manifest,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 9,
        list_count: 2,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 10, // Forces multi-batch deletion across directory tx + follow-up batches.
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), old_manifest.total_bytes);
    persist_mutation_batches(&engine, &target, &ctx, &plan, &mut state)?;
    let tx_commits = commits.count() - commits_before;

    // Verify multiple transactions were required to drain all deleted lists.
    assert!(
        tx_commits >= 3,
        "expected >= 3 transactions for multi-batch deleted-list cleanup, got {tx_commits}"
    );
    assert_eq!(state.del_list_idx, outcome.deleted_list_ids.len());
    assert_eq!(
        state.bytes_removed,
        state.extent_bytes_removed.saturating_add(old_dir_bytes),
        "all deleted lists must contribute identically to bytes_removed and extent_bytes_removed"
    );
    assert_eq!(
        state.bytes_added,
        state
            .extent_bytes_added
            .saturating_add(expected_new_dir_bytes)
    );

    let snap_after = store.snapshot()?;
    let retained_after = measure_retained_logical_bytes(&snap_after, tid, vidx_id)?;
    let manifest_after = read_manifest(&snap_after, tid, vidx_id)?;
    assert_eq!(retained_after.list_keys, 2);
    assert_eq!(retained_after.raw_keys, 2);
    assert_eq!(state.final_total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.vector_count, 9);
    assert_eq!(manifest_after.list_count, 2);
    drop(snap_after);

    // Reopen Store from disk and confirm manifest & retained logical extent bytes still match.
    drop(engine);
    drop(store);
    let reopened = open_store(&img_path);
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(&snap_reopened, tid, vidx_id)?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained_after);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn stage_tx_batch_keeps_manifest_exact_at_every_commit_boundary_including_absent_lists()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-step-boundary.img");
    let store = open_store(&img_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(702);
    let dim = 16usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-step",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    let list_specs = [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8), (5, 9), (6, 10)];
    let (old_manifest, old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 7;
    new_dir.global_version = 2;
    new_dir.entries = vec![DirEntry {
        list_id: 0,
        version: 1,
        count: 4,
        centroid: unit_vec(100, dim),
    }];

    // Interleave already-absent (e.g. cold-only) list IDs 99 and 100 with hot deleted lists.
    // With max_ops = 5, the directory-publication tx writes CentroidDirectory + manifest with
    // zero pre-manifest deletions, and every remaining list deletes in subsequent batches.
    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: Vec::new(),
        deleted_list_ids: vec![1, 99, 2, 3, 100, 4, 5, 6],
        moved_records: Vec::new(),
        splits: 0,
        merges: 6,
        reassigned_vectors: 0,
    };
    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        old_manifest: &old_manifest,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 4,
        list_count: 1,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 5,
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), old_manifest.total_bytes);

    let mut tx_count = 0usize;
    let mut observed_dir_tx_with_pending_deletes = false;
    while !state.is_complete(&plan) {
        let invalidated_now = engine.execute_write_tx(tid, &ctx, |tx| {
            stage_tx_batch(tx, &target, &plan, &mut state)
        })?;
        tx_count += 1;
        if invalidated_now {
            engine.invalidate_spfresh_index(tid, vidx_id);
            if state.del_list_idx < outcome.deleted_list_ids.len() {
                observed_dir_tx_with_pending_deletes = true;
            }
        }
        assert!(state.dir_written);
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, tid, vidx_id)?;
        let persisted = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(
            persisted.total_bytes,
            retained.total_bytes(),
            "manifest total_bytes must match retained bytes at intermediate tx #{tx_count}"
        );
        assert_eq!(state.final_total_bytes, persisted.total_bytes);
    }

    assert!(
        observed_dir_tx_with_pending_deletes,
        "test must exercise post-directory deleted-list batches"
    );
    assert!(tx_count >= 5, "expected >= 5 txs, got {tx_count}");
    assert_eq!(
        state.bytes_removed,
        state.extent_bytes_removed.saturating_add(old_dir_bytes)
    );
    let snap_final = store.snapshot()?;
    let retained_final = measure_retained_logical_bytes(&snap_final, tid, vidx_id)?;
    assert_eq!(retained_final.list_keys, 1);
    assert_eq!(retained_final.raw_keys, 1);
    assert_eq!(state.final_total_bytes, retained_final.total_bytes());
    Ok(())
}

#[test]
fn maintain_once_multi_batch_deletions_matches_retained_inventory_and_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-maintain-once.img");
    // max_write_operations = 32 -> tx_batch_limits gives max_ops = 16, forcing multi-batch
    // deletion whenever maintenance merges away more than ~6 posting lists.
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(703);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-e2e-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    // Insert enough vectors to split into > 8 posting lists.
    let total_vecs = 1_100i64;
    let ops: Vec<BatchWriteOp> = (0..total_vecs)
        .map(|i| {
            let v = unit_vec(i as u64 + 1, dim);
            BatchWriteOp::Put(make_item("pk-a", i, i, "c", "t", None, Some(v)))
        })
        .collect();
    for chunk in ops.chunks(8) {
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: chunk.to_vec(),
            }],
        })?;
    }

    let r1 = maint.maintain_once(tid, "vec-idx")?;
    let snap1 = store.snapshot()?;
    let retained1 = measure_retained_logical_bytes(&snap1, tid, vidx_id)?;
    let manifest1 = read_manifest(&snap1, tid, vidx_id)?;
    assert_eq!(r1.compacted_vectors, total_vecs as u64);
    assert!(
        manifest1.list_count >= 9,
        "expected >= 9 posting lists so bulk deletion forces multi-batch cleanup, got {}",
        manifest1.list_count
    );
    assert_eq!(r1.segment_bytes, retained1.total_bytes());
    assert_eq!(manifest1.total_bytes, retained1.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained1.posting_and_raw_bytes
    );
    drop(snap1);

    // Delete almost all vectors so LIRE merges away >= 8 posting lists in one maintenance pass.
    let keep = 12i64;
    for i in keep..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let commits_before_del = commits.count();
    let r2 = maint.maintain_once(tid, "vec-idx")?;
    let del_tx_commits = commits.count() - commits_before_del;
    assert!(
        del_tx_commits >= 3,
        "expected multi-batch maintenance commits during bulk delete, got {del_tx_commits}"
    );
    let snap2 = store.snapshot()?;
    let retained2 = measure_retained_logical_bytes(&snap2, tid, vidx_id)?;
    let manifest2 = read_manifest(&snap2, tid, vidx_id)?;
    assert_eq!(r2.compacted_vectors, keep as u64);
    assert!(
        manifest1.list_count - manifest2.list_count >= 8,
        "expected >= 8 deleted lists to exercise multi-batch cleanup (before={}, after={})",
        manifest1.list_count,
        manifest2.list_count
    );
    assert_eq!(r2.segment_bytes, retained2.total_bytes());
    assert_eq!(manifest2.total_bytes, retained2.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained2.posting_and_raw_bytes
    );
    drop(snap2);

    // Delete the remaining vectors too to verify zero drift down to the final empty list.
    for i in 0..keep {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r3 = maint.maintain_once(tid, "vec-idx")?;
    let snap3 = store.snapshot()?;
    let retained3 = measure_retained_logical_bytes(&snap3, tid, vidx_id)?;
    let manifest3 = read_manifest(&snap3, tid, vidx_id)?;
    assert_eq!(r3.compacted_vectors, 0);
    assert_eq!(manifest3.list_count, 1);
    assert_eq!(retained3.list_keys, 1);
    assert_eq!(retained3.raw_keys, 0);
    assert_eq!(r3.segment_bytes, retained3.total_bytes());
    assert_eq!(manifest3.total_bytes, retained3.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained3.posting_and_raw_bytes
    );
    drop(snap3);

    // Reopen Store from disk and re-verify persisted manifest matches retained bytes.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(&snap_reopened, tid, vidx_id)?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained3);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}
