use super::*;
use crate::{
    Pool,
    gc::{OnlineGcConfig, OnlineGcEngine},
};
use contracts::{
    BlobPort,
    agent::OnlineGcRequest,
    block::{Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{
        AsOfPoint, BranchDiffKind, BranchId, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, ObjectCondition, ObjectReference, OperationId};
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use volume::{Limits, Store, device::Group};

fn fast_sync_enabled() -> bool {
    std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1")
}

fn open_test_store(path: &std::path::Path, capacity: u64) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(path, capacity).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn branch_creation_is_o1_zero_copy_and_main_fast_path_bypasses() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("o1.img"), 128 << 20);
    let branches = BranchStore::new(Arc::clone(&store));

    // Populate a substantial base dataset (~400 KiB across 200 keys).
    let payload = vec![b'x'; 2048];
    for batch in 0..4 {
        store.transaction(|tx| {
            for i in 0..50 {
                let idx = batch * 50 + i;
                let key = format!("data/item-{idx:04}");
                tx.put(key.as_bytes(), &payload)?;
            }
            Ok(())
        })?;
    }

    let before_tel = store.telemetry();
    let started = Instant::now();
    let created = branches.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("exp/fast-o1")?,
        parent_branch: None,
        scope: BranchScope::Bucket("analytics".into()),
        as_of: None,
    })?;
    let elapsed = started.elapsed();
    let after_tel = store.telemetry();

    let logical_delta = after_tel.write_bytes.saturating_sub(before_tel.write_bytes);
    assert!(
        logical_delta < 4096,
        "branch creation must be metadata-only (< 4 KiB), wrote {logical_delta} bytes"
    );
    if fast_sync_enabled() {
        assert!(
            elapsed.as_micros() < 1000,
            "branch creation under fast-sync exceeded 1ms: {elapsed:?}"
        );
    }
    assert_eq!(created.overlay_key_count, 0);
    assert_eq!(created.status, BranchStatus::Active);

    // Zero-overhead main fast path bypasses directly to Snapshot.
    let snap = store.snapshot()?;
    let fast_none = BranchView::open(&store, &snap, None, None)?;
    assert!(matches!(fast_none, BranchView::MainFast(_)));
    let fast_main = BranchView::open(
        &store,
        &snap,
        Some(&BranchId::main()),
        Some(AsOfPoint::Latest),
    )?;
    assert!(matches!(fast_main, BranchView::MainFast(_)));
    assert_eq!(
        fast_main.get(b"data/item-0042")?.as_deref(),
        Some(payload.as_slice())
    );
    let scanned = fast_main.scan_prefix(b"data/", None, 10)?;
    assert_eq!(scanned.len(), 10);
    assert!(
        scanned
            .iter()
            .all(|(k, _)| !keys::is_internal_branch_key(k))
    );
    Ok(())
}

#[test]
fn branch_isolation_nested_parent_time_travel_and_reopen_durability() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("isolation.img");
    let clock_val = Arc::new(AtomicU64::new(1_000));
    let clock_clone = Arc::clone(&clock_val);

    let b_a = BranchId::parse("branch-a")?;
    let b_b = BranchId::parse("branch-b")?;
    let b_child = BranchId::parse("branch-a/child")?;
    let gen_t1;
    let gen_t2;
    {
        let store = open_test_store(&img, 128 << 20);
        let branches = BranchStore::with_clock(
            Arc::clone(&store),
            Arc::new(move || clock_clone.load(Ordering::Relaxed)),
        );

        gen_t1 = branches.put_main(b"app/k1", b"main-v1")?;
        branches.put_main(b"app/k2", b"main-v1-k2")?;
        branches.put_main(b"app/k3", b"main-v1-k3")?;
        branches.record_timestamp(1_000)?;

        branches.create_branch(&CreateBranchReq {
            branch_id: b_a.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("ns1".into()),
            as_of: None,
        })?;
        branches.create_branch(&CreateBranchReq {
            branch_id: b_b.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("ns1".into()),
            as_of: None,
        })?;

        // Write & delete in branch A; create nested child branch from A.
        let view_a = branches.open_view(&b_a, None)?;
        view_a.put(b"app/k1", b"a-v1")?;
        view_a.delete(b"app/k2")?;
        view_a.put(b"app/only-a", b"secret-a")?;

        branches.create_branch(&CreateBranchReq {
            branch_id: b_child.clone(),
            parent_branch: Some(b_a.clone()),
            scope: BranchScope::Namespace("ns1".into()),
            as_of: None,
        })?;
        let view_child = branches.open_view(&b_child, None)?;
        view_child.put(b"app/k3", b"child-k3")?;

        // Advance main after branching (simulating concurrent trunk mutations).
        clock_val.store(2_000, Ordering::Relaxed);
        gen_t2 = branches.put_main(b"app/k1", b"main-v2")?;
        branches.delete_main(b"app/k3")?;
        branches.put_main(b"app/k4", b"main-v2-k4")?;

        // Main must never see branch A/child writes.
        assert!(store.get(b"app/only-a")?.is_none());
        assert_eq!(store.get(b"app/k1")?.unwrap().as_ref(), b"main-v2");
        assert_eq!(store.get(b"app/k2")?.unwrap().as_ref(), b"main-v1-k2");

        // Branch B must never see branch A writes and sees its base k1.
        let view_b = branches.open_view(&b_b, None)?;
        assert_eq!(view_b.get(b"app/only-a")?, None);
        assert_eq!(
            view_b.get(b"app/k1")?.as_deref(),
            Some(b"main-v1".as_slice())
        );

        // Branch A sees its overlay and shadows deleted k2.
        assert_eq!(view_a.get(b"app/k1")?.as_deref(), Some(b"a-v1".as_slice()));
        assert_eq!(view_a.get(b"app/k2")?, None);
        assert_eq!(
            view_a.get(b"app/only-a")?.as_deref(),
            Some(b"secret-a".as_slice())
        );
    }

    // Reopen across simulated crash/restart and verify branch overlays + as_of time travel!
    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let branches = BranchStore::new(Arc::clone(&reopened));

    let view_a = branches.open_view(&b_a, None)?;
    assert_eq!(view_a.get(b"app/k1")?.as_deref(), Some(b"a-v1".as_slice()));
    assert_eq!(view_a.get(b"app/k2")?, None);
    assert_eq!(
        view_a.get(b"app/k3")?.as_deref(),
        Some(b"main-v1-k3".as_slice())
    );
    assert_eq!(view_a.get(b"app/k4")?, None);

    // Child branch inherits A's k1 & tombstone on k2, plus overrides k3.
    let view_child = branches.open_view(&b_child, None)?;
    assert_eq!(
        view_child.get(b"app/k1")?.as_deref(),
        Some(b"a-v1".as_slice())
    );
    assert_eq!(view_child.get(b"app/k2")?, None);
    assert_eq!(
        view_child.get(b"app/k3")?.as_deref(),
        Some(b"child-k3".as_slice())
    );
    assert_eq!(
        view_child.get(b"app/only-a")?.as_deref(),
        Some(b"secret-a".as_slice())
    );

    let merged_scan = view_child.scan_merged(b"app/", None, 64)?;
    let keys_only: Vec<&[u8]> = merged_scan.iter().map(|(k, _)| k.as_slice()).collect();
    assert_eq!(
        keys_only,
        vec![b"app/k1".as_slice(), b"app/k3", b"app/only-a"]
    );

    // Time-travel on main by Generation and TimestampMs across reopen.
    let view_t1 = branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(gen_t1)))?;
    assert_eq!(
        view_t1.get(b"app/k1")?.as_deref(),
        Some(b"main-v1".as_slice())
    );
    assert_eq!(view_t1.get(b"app/k3")?, None);

    let view_ts = branches.open_view(&BranchId::main(), Some(AsOfPoint::TimestampMs(1_500)))?;
    assert_eq!(
        view_ts.get(b"app/k1")?.as_deref(),
        Some(b"main-v1".as_slice())
    );
    assert_eq!(
        view_ts.get(b"app/k3")?.as_deref(),
        Some(b"main-v1-k3".as_slice())
    );
    assert_eq!(view_ts.get(b"app/k4")?, None);

    let view_t2 = branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(gen_t2)))?;
    assert_eq!(
        view_t2.get(b"app/k1")?.as_deref(),
        Some(b"main-v2".as_slice())
    );
    Ok(())
}

#[test]
fn active_branch_pins_protect_receipts_and_segments_from_online_gc_until_deleted()
-> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("gc-pin.img");
    let base_payload = pattern_bytes(160_000, 701);
    let branch_payload = pattern_bytes(160_000, 702);
    let branch_id = BranchId::parse("gc-pin-branch")?;
    let base_receipt;
    let branch_receipt;

    {
        let pool = Pool::create_image(&img, 384 << 20, Limits::default())?;
        let objects = pool.user_objects();

        // 1. Put base object on main & seal segment so it's closed and GC-eligible.
        let base_info = objects.put_object(
            DatasetId(1),
            "base-obj",
            &mut Cursor::new(&base_payload),
            ObjectCondition::Missing,
            &[],
        )?;
        let ObjectReference::Blob(rcpt) = base_info.reference else {
            panic!("expected Blob reference");
        };
        base_receipt = rcpt;
        pool.raw_store().seal_active_data_segments()?;

        // 2. Create branch pinning current generation.
        let branches = BranchStore::new(pool.raw_store());
        branches.create_branch(&CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b1".into()),
            as_of: None,
        })?;

        // 3. Delete base object on main!
        objects.delete_object(DatasetId(1), "base-obj", ObjectCondition::Any)?;

        // 4. Prepare a blob exclusively referenced in the branch overlay, then seal its segment.
        branch_receipt = pool.blob().prepare(
            DatasetId(1),
            OperationId(44_444),
            &mut Cursor::new(&branch_payload),
        )?;
        pool.raw_store().transaction(|tx| {
            let key =
                crate::blob::keys::stage(branch_receipt.dataset_id, branch_receipt.operation_id);
            let mut stage = crate::blob::format::Stage::decode(&tx.get(&key)?.unwrap())?;
            stage.kind = crate::blob::format::StageKind::Committed;
            tx.put(&key, &stage.encode())
        })?;
        branches.open_view(&branch_id, None)?.put_receipt(
            b"branch-only-obj",
            &branch_receipt,
            b"meta",
        )?;
        pool.raw_store().seal_active_data_segments()?;

        // 5. Run Online GC while branch is active: MUST NOT reclaim either segment!
        let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
        let report_pinned = engine.run_once(OnlineGcRequest::default())?;
        assert!(report_pinned.ran);
        assert_eq!(report_pinned.reclaimed_bytes, 0);

        let mut got = Vec::new();
        pool.blob()
            .read_range(&base_receipt, 0, base_receipt.logical_bytes, &mut got)?;
        assert_eq!(got, base_payload);
        got.clear();
        pool.blob()
            .read_range(&branch_receipt, 0, branch_receipt.logical_bytes, &mut got)?;
        assert_eq!(got, branch_payload);
    }

    // 6. Reopen Pool: branch pin and both receipts survive restart, then delete branch & GC reclaims!
    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let branches = BranchStore::new(pool.raw_store());
    let mut got = Vec::new();
    pool.blob()
        .read_range(&branch_receipt, 0, branch_receipt.logical_bytes, &mut got)?;
    assert_eq!(got, branch_payload);

    branches.delete_branch(&DeleteBranchReq {
        branch_id: branch_id.clone(),
    })?;
    assert!(matches!(
        branches.get_branch(&branch_id),
        Err(model::Error::NotFound)
    ));

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report_reclaimed = engine.run_once(OnlineGcRequest::default())?;
    assert!(report_reclaimed.ran);
    assert!(
        report_reclaimed.reclaimed_bytes >= 2 * volume::SEGMENT_BYTES,
        "expected Online GC to reclaim both branch-protected segments after delete_branch, got {report_reclaimed:?}"
    );
    Ok(())
}

#[test]
fn diff_is_o_delta_and_merge_supports_all_three_strategies() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("merge.img");
    let store = open_test_store(&img, 128 << 20);
    let branches = BranchStore::new(Arc::clone(&store));

    // Seed 100 base keys on main.
    for i in 0..100 {
        branches.put_main(format!("k/{i:03}").as_bytes(), b"base-val")?;
    }

    let b_ff = BranchId::parse("feat-ff")?;
    let b_conflict = BranchId::parse("feat-conflict")?;
    let b_win = BranchId::parse("feat-win")?;
    let b_target = BranchId::parse("feat-target")?;

    branches.create_branch(&CreateBranchReq {
        branch_id: b_ff.clone(),
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
    })?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_conflict.clone(),
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
    })?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_win.clone(),
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
    })?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_target.clone(),
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
    })?;

    // Mutate only 3 keys in b_ff -> O(|delta|) diff yields 3 entries.
    let view_ff = branches.open_view(&b_ff, None)?;
    view_ff.put(b"k/new", b"added-1")?;
    view_ff.put(b"k/005", b"modified-5")?;
    view_ff.delete(b"k/009")?;

    let diff = branches.diff_branches(&DiffBranchReq {
        source_branch: b_ff.clone(),
        target_branch: BranchId::main(),
        prefix_hex: None,
        limit: None,
    })?;
    assert_eq!(diff.len(), 3);
    assert_eq!(diff[0].kind, BranchDiffKind::Modified);
    assert_eq!(diff[1].kind, BranchDiffKind::Deleted);
    assert_eq!(diff[2].kind, BranchDiffKind::Added);

    // 1. FastForward into main succeeds while main is unchanged since branch point.
    let ff_report = branches.merge_branch(&MergeBranchReq {
        source_branch: b_ff.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FastForward,
    })?;
    assert_eq!(ff_report.merged_keys, 2);
    assert_eq!(ff_report.deleted_keys, 1);
    assert!(ff_report.committed_generation.is_some());
    assert_eq!(store.get(b"k/new")?.unwrap().as_ref(), b"added-1");
    assert_eq!(store.get(b"k/005")?.unwrap().as_ref(), b"modified-5");
    assert!(store.get(b"k/009")?.is_none());
    assert_eq!(branches.get_branch(&b_ff)?.status, BranchStatus::Merged);

    // 2. FastForward on b_conflict -> main MUST fail because main changed via ff merge!
    let view_conflict = branches.open_view(&b_conflict, None)?;
    view_conflict.put(b"k/005", b"conflict-5")?;
    view_conflict.put(b"k/other", b"clean-other")?;
    assert!(matches!(
        branches.merge_branch(&MergeBranchReq {
            source_branch: b_conflict.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        }),
        Err(model::Error::Conflict(_))
    ));

    // 3. FailOnConflict detects overlapping key k/005, returns structured conflict, and aborts atomically (k/other NOT written!).
    let fail_report = branches.merge_branch(&MergeBranchReq {
        source_branch: b_conflict.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
    })?;
    assert_eq!(fail_report.conflicts.len(), 1);
    assert_eq!(fail_report.committed_generation, None);
    assert_eq!(fail_report.merged_keys, 0);
    assert!(store.get(b"k/other")?.is_none());
    assert_eq!(store.get(b"k/005")?.unwrap().as_ref(), b"modified-5");

    // 4. SourceWins between two branch overlays overwrites target atomically.
    branches
        .open_view(&b_target, None)?
        .put(b"k/010", b"target-10")?;
    branches
        .open_view(&b_win, None)?
        .put(b"k/010", b"source-wins-10")?;
    let win_report = branches.merge_branch(&MergeBranchReq {
        source_branch: b_win.clone(),
        target_branch: b_target.clone(),
        strategy: MergeStrategy::SourceWins,
    })?;
    assert_eq!(win_report.overwritten_keys, 1);
    assert_eq!(win_report.merged_keys, 1);
    assert!(win_report.committed_generation.is_some());
    assert_eq!(
        branches
            .open_view(&b_target, None)?
            .get(b"k/010")?
            .as_deref(),
        Some(b"source-wins-10".as_slice())
    );
    Ok(())
}

#[test]
fn block_volume_cow_branch_clone_isolation_diff_and_restore() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("block-cow.img");
    let store = open_test_store(&img, 128 << 20);
    let shard = crate::block::NativeBlockShard::new(Arc::clone(&store), ShardId(1));

    let vol = VolumeId([0xAB; 16]);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [0x11; 16],
    };
    shard.create_volume(vol, epoch, (SECTOR_BYTES * 64) as u64)?;
    shard.attach(vol, epoch, attachment)?;

    let access = contracts::block::Access {
        volume: vol,
        shard: ShardId(1),
        owner_epoch: epoch,
        attachment,
    };
    let s0 = vec![0xAAu8; SECTOR_BYTES];
    let s1 = vec![0xBBu8; SECTOR_BYTES];
    let s2 = vec![0xCCu8; SECTOR_BYTES];
    let mut initial = Vec::with_capacity(SECTOR_BYTES * 3);
    initial.extend_from_slice(&s0);
    initial.extend_from_slice(&s1);
    initial.extend_from_slice(&s2);
    shard.write(access, 0, &initial)?;

    // O(1) COW block clone branch (< 4 KiB metadata).
    let before = store.telemetry().write_bytes;
    let clone_id = BranchId::parse("vol-snap-1")?;
    let branch_vol = shard.clone_volume_cow_branch(vol, clone_id.clone(), None)?;
    assert!(store.telemetry().write_bytes.saturating_sub(before) < 4096);

    // Mutate sector 1 and discard sector 0 exclusively in branch.
    let s1_branch = vec![0xDDu8; SECTOR_BYTES];
    branch_vol.write(SECTOR_BYTES as u64, &s1_branch)?;
    branch_vol.discard(0, SECTOR_BYTES)?;

    // Verify main volume is completely unaffected.
    let mut main_buf = vec![0u8; SECTOR_BYTES * 3];
    shard.read(access, 0, &mut main_buf)?;
    assert_eq!(main_buf, initial);

    // Verify branch sees discarded sector 0, mutated sector 1, inherited sector 2.
    let mut br_buf = vec![0u8; SECTOR_BYTES * 3];
    branch_vol.read(0, &mut br_buf)?;
    assert_eq!(&br_buf[..SECTOR_BYTES], vec![0u8; SECTOR_BYTES].as_slice());
    assert_eq!(
        &br_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
        s1_branch.as_slice()
    );
    assert_eq!(&br_buf[2 * SECTOR_BYTES..], s2.as_slice());

    // Diff shows 2 modified sectors (sector 0 deleted, sector 1 modified).
    let diff = branch_vol.diff(None)?;
    assert_eq!(diff.len(), 2);

    // Reopen Store & reopen block COW branch, then restore to main.
    drop(branch_vol);
    drop(shard);
    drop(store);

    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let shard = crate::block::NativeBlockShard::new(Arc::clone(&reopened), ShardId(1));
    let branch_vol = shard.open_volume_cow_branch(vol, clone_id, None)?;
    let report = branch_vol.restore_to_main(MergeStrategy::FastForward)?;
    assert_eq!(report.merged_keys, 1);
    assert_eq!(report.deleted_keys, 1);

    let mut restored_buf = vec![0u8; SECTOR_BYTES * 3];
    shard.read(access, 0, &mut restored_buf)?;
    assert_eq!(restored_buf, br_buf);

    branch_vol.delete()?;
    Ok(())
}
