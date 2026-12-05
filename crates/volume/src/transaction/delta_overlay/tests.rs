use super::*;
use crate::test_support::{create_store, open_store};
use std::time::Instant;

fn expected_charge(model: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> usize {
    model
        .iter()
        .map(|(k, v)| entry_charge(k.len(), v.as_deref()))
        .sum()
}

fn ptr_of(v: &Option<Arc<[u8]>>) -> Result<*const u8> {
    v.as_ref()
        .map(|b| Arc::as_ptr(b) as *const u8)
        .ok_or_else(|| Error::Corruption("missing value".into()))
}

#[test]
fn bounded_multi_tier_compaction_arc_sharing_and_exact_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(dir.path(), "delta-overlay-unit.img", 32 << 20, limits);
    let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let insert_range =
        |model: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>, r: std::ops::Range<u32>| -> Result<()> {
            for i in r {
                let (k, v) = (
                    format!("k/{i:04}").into_bytes(),
                    format!("v/{i:04}").into_bytes(),
                );
                store.put_kv(&k, &v)?;
                model.insert(k, Some(v));
            }
            Ok(())
        };

    insert_range(&mut model, 0..63)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (
                s.runs.len(),
                s.hot.len(),
                s.active_unique_entries,
                s.charged(),
                s.lease.bytes()
            ),
            (0, 63, 63, expected_charge(&model), expected_charge(&model))
        );
    }
    insert_range(&mut model, 63..64)?;
    let snap_64 = store.snapshot()?;
    let (k0_ptr, v0_ptr) = {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.runs.len(), s.runs[0].len(), s.hot.len(), s.pending_ops()),
            (1, 64, 0, 64)
        );
        let (k0, v0) = s.runs[0].get_key_value(b"k/0000".as_slice()).unwrap();
        (Arc::as_ptr(k0), ptr_of(v0)?)
    };

    insert_range(&mut model, 64..127)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!((s.runs.len(), s.hot.len(), s.pending_ops()), (1, 63, 127));
    }
    insert_range(&mut model, 127..128)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.runs.len(), s.runs[0].len(), s.hot.len(), s.pending_ops()),
            (1, 128, 0, 128)
        );
        let (k0, v0) = s.runs[0].get_key_value(b"k/0000".as_slice()).unwrap();
        assert!(std::ptr::eq(Arc::as_ptr(k0), k0_ptr) && std::ptr::eq(ptr_of(v0)?, v0_ptr));
    }
    assert!(
        snap_64.get(b"k/0064")?.is_none()
            && snap_64.get(b"k/0063")?.unwrap().as_slice() == b"v/0063"
    );

    insert_range(&mut model, 128..320)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.runs.len() <= MAX_RUNS && s.hot.len() < HOT_CLONE_CAP);
        assert_eq!(
            (s.pending_ops(), s.charged(), s.lease.bytes()),
            (320, expected_charge(&model), expected_charge(&model))
        );
    }

    store.commit_kv_ops(
        &[
            KvOp::Put(b"k/0001", b"base-overwrite-long-value"),
            KvOp::Put(b"k/0001", b"base-overwrite-short"),
            KvOp::Delete(b"k/0002"),
            KvOp::Put(b"k/0319", b"hot-overwrite"),
            KvOp::Delete(b"k/0318"),
        ],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    model.insert(b"k/0001".to_vec(), Some(b"base-overwrite-short".to_vec()));
    model.insert(b"k/0002".to_vec(), None);
    model.insert(b"k/0319".to_vec(), Some(b"hot-overwrite".to_vec()));
    model.insert(b"k/0318".to_vec(), None);
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.hot.len() < HOT_CLONE_CAP && s.runs.len() <= MAX_RUNS);
        assert_eq!(
            (
                s.pending_ops(),
                s.charged(),
                s.lease.bytes(),
                store.overlay_pending_ops(),
                store.overlay_pending_bytes()
            ),
            (
                model.len(),
                expected_charge(&model),
                expected_charge(&model),
                model.len(),
                expected_charge(&model)
            )
        );
    }

    let stats = store.flush_delta_overlay()?;
    assert_eq!(
        (stats.flushed_ops, stats.flushed_bytes),
        (320, expected_charge(&model))
    );
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.is_empty() && s.pending_ops() == 0 && s.charged() == 0 && s.lease.bytes() == 0);
    }
    assert!(store.get(b"k/0002")?.is_none() && store.get(b"k/0318")?.is_none());
    assert_eq!(
        (
            store.get(b"k/0001")?.unwrap().as_slice(),
            store.get(b"k/0319")?.unwrap().as_slice()
        ),
        (
            b"base-overwrite-short".as_slice(),
            b"hot-overwrite".as_slice()
        )
    );
    Ok(())
}

#[test]
fn apply_owned_batch_moves_arc_ownership_without_copy_and_preserves_exact_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(
        dir.path(),
        "delta-overlay-owned-zero-copy.img",
        32 << 20,
        limits.clone(),
    );
    let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let owned_k1 =
        group_commit::OwnedKvOp::from_op(KvOp::Put(b"zc/alpha", b"payload-alpha-zero-copy"));
    let owned_k2 =
        group_commit::OwnedKvOp::from_op(KvOp::Put(b"zc/beta", b"payload-beta-zero-copy"));
    let (k1_ptr, v1_ptr, k2_ptr, v2_ptr) = (
        Arc::as_ptr(&owned_k1.key),
        ptr_of(&owned_k1.value)?,
        Arc::as_ptr(&owned_k2.key),
        ptr_of(&owned_k2.value)?,
    );
    model.insert(
        b"zc/alpha".to_vec(),
        Some(b"payload-alpha-zero-copy".to_vec()),
    );
    model.insert(
        b"zc/beta".to_vec(),
        Some(b"payload-beta-zero-copy".to_vec()),
    );
    let added = entry_charge(b"zc/alpha".len(), Some(b"payload-alpha-zero-copy"))
        + entry_charge(b"zc/beta".len(), Some(b"payload-beta-zero-copy"));
    store.commit_owned_overlay_epoch(vec![owned_k1, owned_k2], added)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        let (sk1, sv1) = s.hot.get_key_value(b"zc/alpha".as_slice()).unwrap();
        let (sk2, sv2) = s.hot.get_key_value(b"zc/beta".as_slice()).unwrap();
        assert!(
            std::ptr::eq(Arc::as_ptr(sk1), k1_ptr)
                && std::ptr::eq(ptr_of(sv1)?, v1_ptr)
                && std::ptr::eq(Arc::as_ptr(sk2), k2_ptr)
                && std::ptr::eq(ptr_of(sv2)?, v2_ptr)
        );
        assert_eq!(
            (s.charged(), s.lease.bytes(), store.overlay_pending_bytes()),
            (
                expected_charge(&model),
                expected_charge(&model),
                expected_charge(&model)
            )
        );
    }

    let owned_update = group_commit::OwnedKvOp::from_op(KvOp::Put(b"zc/alpha", b"updated-alpha"));
    let v1_new_ptr = ptr_of(&owned_update.value)?;
    let owned_delete = group_commit::OwnedKvOp::from_op(KvOp::Delete(b"zc/beta"));
    model.insert(b"zc/alpha".to_vec(), Some(b"updated-alpha".to_vec()));
    model.insert(b"zc/beta".to_vec(), None);
    store.commit_owned_overlay_epoch(
        vec![owned_update, owned_delete],
        entry_charge(b"zc/alpha".len(), Some(b"updated-alpha"))
            + entry_charge(b"zc/beta".len(), None),
    )?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        let (sk1, sv1) = s.hot.get_key_value(b"zc/alpha".as_slice()).unwrap();
        assert!(std::ptr::eq(Arc::as_ptr(sk1), k1_ptr) && std::ptr::eq(ptr_of(sv1)?, v1_new_ptr));
        assert_eq!(
            (s.pending_ops(), s.charged(), s.lease.bytes()),
            (2, expected_charge(&model), expected_charge(&model))
        );
    }
    assert!(
        store.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
            && store.get(b"zc/beta")?.is_none()
    );
    drop(store);

    let reopened = open_store(dir.path(), "delta-overlay-owned-zero-copy.img", limits);
    assert!(
        reopened.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
            && reopened.get(b"zc/beta")?.is_none()
    );
    Ok(())
}

#[test]
fn overlay_range_iter_double_ended_and_tombstone_shadowing_across_tiers() -> Result<()> {
    let make_map = |items: &[(&[u8], Option<&[u8]>)]| -> Arc<OverlayMap> {
        Arc::new(
            items
                .iter()
                .map(|(k, v)| (Arc::from(*k), v.map(Arc::from)))
                .collect(),
        )
    };
    let run0 = make_map(&[
        (b"a", Some(b"a0")),
        (b"b", Some(b"b0")),
        (b"c", Some(b"c0")),
        (b"d", Some(b"d0")),
        (b"p/1", Some(b"p1-old")),
    ]);
    let run1 = make_map(&[
        (b"b", None),
        (b"c", Some(b"c1")),
        (b"e", Some(b"e1")),
        (b"p/1", None),
    ]);
    let hot: OverlayMap = [
        (
            Arc::from(b"b".as_slice()),
            Some(Arc::from(b"b2".as_slice())),
        ),
        (Arc::from(b"d".as_slice()), None),
        (
            Arc::from(b"f".as_slice()),
            Some(Arc::from(b"f2".as_slice())),
        ),
    ]
    .into_iter()
    .collect();

    let snap = OverlaySnapshot::from_parts(vec![run0, run1], hot);
    assert_eq!(snap.get(b"a"), Some(Some(b"a0".as_slice())));
    assert_eq!(snap.get(b"b"), Some(Some(b"b2".as_slice())));
    assert_eq!(snap.get(b"c"), Some(Some(b"c1".as_slice())));
    assert_eq!(snap.get(b"d"), Some(None));
    assert_eq!(snap.get(b"e"), Some(Some(b"e1".as_slice())));
    assert_eq!(snap.get(b"f"), Some(Some(b"f2".as_slice())));
    assert!(!snap.has_live_prefix(b"p/"));
    assert!(snap.has_live_prefix(b"b"));
    assert!(snap.contains_key(b"d"));

    let expected: Vec<(&[u8], &[u8])> = vec![
        (b"a", b"a0"),
        (b"b", b"b2"),
        (b"c", b"c1"),
        (b"e", b"e1"),
        (b"f", b"f2"),
    ];
    let forward: Vec<_> = snap.range_scan(None, false).collect();
    assert_eq!(forward, expected);

    let mut expected_rev = expected.clone();
    expected_rev.reverse();
    let reverse: Vec<_> = snap.range_scan(None, true).collect();
    assert_eq!(reverse, expected_rev);

    // Alternating front and back on DoubleEndedIterator never duplicates, drops, or un-shadows.
    let mut de_iter = snap.range_scan(None, false);
    assert_eq!(de_iter.next(), Some((b"a".as_slice(), b"a0".as_slice())));
    assert_eq!(
        de_iter.next_back(),
        Some((b"f".as_slice(), b"f2".as_slice()))
    );
    assert_eq!(de_iter.next(), Some((b"b".as_slice(), b"b2".as_slice())));
    assert_eq!(
        de_iter.next_back(),
        Some((b"e".as_slice(), b"e1".as_slice()))
    );
    assert_eq!(
        de_iter.next_back(),
        Some((b"c".as_slice(), b"c1".as_slice()))
    );
    assert_eq!(de_iter.next(), None);
    assert_eq!(de_iter.next_back(), None);
    Ok(())
}

#[test]
fn soft_watermark_triggers_nonblocking_bg_flush_and_clean_shutdown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "delta-overlay-soft-watermark.img",
        32 << 20,
        Limits::for_memory_budget(4 << 20)?,
    );
    store.set_overlay_flush_threshold_bytes(32 * 1024)?;
    assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

    let (gen0, payload) = (store.generation()?, vec![0xA5u8; 2048]);
    let mut expected = BTreeMap::new();
    for i in 0u32..11 {
        let key = format!("sw/{i:05}").into_bytes();
        store.put_kv(&key, &payload)?;
        expected.insert(key, payload.clone());
    }
    assert!(
        store.generation()? == gen0
            && store.overlay_pending_ops() == 11
            && store.overlay_pending_bytes() < store.overlay_soft_watermark_bytes()
    );

    // Crossing the 75% soft watermark notifies background flush and returns without blocking.
    store.put_kv(b"sw/00011", &payload)?;
    expected.insert(b"sw/00011".to_vec(), payload);

    let wal_path = store.overlay_wal_path()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.overlay_pending_ops() > 0 {
        assert!(
            Instant::now() < deadline,
            "background flusher did not drain soft-watermark overlay in time"
        );
        std::thread::yield_now();
    }
    assert!(store.generation()? > gen0);
    assert_eq!(store.overlay_pending_bytes(), 0);
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(
            s.is_empty()
                && s.lease.bytes() == 0
                && std::fs::metadata(&wal_path)?.len() == crate::PAGE_BYTES as u64
        );
    }
    for (k, v) in &expected {
        assert_eq!(store.get(k)?.unwrap().as_slice(), v.as_slice());
    }
    store.drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn refused_post_publication_flush_keeps_the_durable_epoch_successful() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "delta-overlay-refused-flush.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.set_overlay_flush_threshold_bytes(1)?;
        super::flush::inject::REFUSE_NEXT_FLUSH.set(true);
        // The WAL frame is synced and published before the flush is refused, so
        // the write is reported as applied and the Store keeps serving.
        store.put_kv(b"refused/k", b"v1")?;
        assert!(!super::flush::inject::REFUSE_NEXT_FLUSH.get());
        assert!(!store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 1);
        assert_eq!(store.get(b"refused/k")?.unwrap().as_slice(), b"v1");
    }
    let store = open_store(dir.path(), name, limits);
    assert_eq!(store.get(b"refused/k")?.unwrap().as_slice(), b"v1");
    Ok(())
}

#[test]
fn divergent_post_flush_settlement_fences_but_keeps_the_epoch_durable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "delta-overlay-settle-fault.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.set_overlay_flush_threshold_bytes(1)?;
        super::flush::inject::FAIL_NEXT_SETTLE.set(true);
        store.put_kv(b"settle/k", b"v1")?;
        assert!(!super::flush::inject::FAIL_NEXT_SETTLE.get());
        assert!(
            store.is_fenced(),
            "a settlement failure after the tree commit must fence"
        );
        assert!(store.put_kv(b"settle/other", b"v2").is_err());
    }
    let store = open_store(dir.path(), name, limits);
    assert!(!store.is_fenced());
    assert_eq!(store.get(b"settle/k")?.unwrap().as_slice(), b"v1");
    assert!(store.get(b"settle/other")?.is_none());
    Ok(())
}

#[test]
fn commit_kv_ops_rpo0_wal_recovery_and_oversized_frame_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let small_limits = Limits::default();
    let rpo_name = "commit-kv-ops-rpo0.img";
    {
        let store = create_store(dir.path(), rpo_name, 32 << 20, small_limits.clone());
        store.commit_kv_ops(&[], DEFAULT_KV_COMMIT_TIMEOUT)?;
        store.put_kv(b"kv/a", b"alpha")?;
        store.put_kv(b"kv/b", b"beta")?;
        store.commit_kv_ops(
            &[
                KvOp::Put(b"kv/c", b"gamma"),
                KvOp::Delete(b"kv/b"),
                KvOp::Put(b"kv/a", b"alpha-v2"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.delete_kv(b"kv/missing")?;
        assert!(store.overlay_pending_ops() > 0);
    }
    let reopened = open_store(dir.path(), rpo_name, small_limits);
    assert_eq!(reopened.get(b"kv/a")?.unwrap().as_slice(), b"alpha-v2");
    assert!(reopened.get(b"kv/b")?.is_none());
    assert_eq!(reopened.get(b"kv/c")?.unwrap().as_slice(), b"gamma");
    drop(reopened);

    // Oversized (> MAX_WAL_FRAME_BODY = 64 MiB) batch transparently falls back to transaction_wait.
    let big_limits = Limits {
        memory_bytes: 256 << 20,
        cache_bytes: 32 << 20,
        max_read_views: 16,
        max_write_waiters: 16,
        max_write_operations: 4096,
        max_write_bytes: 128 << 20,
        max_result_bytes: 16 << 20,
        max_transfer_bytes: 16 << 20,
    };
    let big_name = "commit-kv-ops-oversized.img";
    let big_val = vec![0x5Cu8; crate::tree::MAX_VALUE_BYTES];
    let big_keys: Vec<Vec<u8>> = (0..1030u32)
        .map(|i| format!("big/{i:08}").into_bytes())
        .collect();
    {
        let store = create_store(dir.path(), big_name, 192 << 20, big_limits.clone());
        store.put_kv(b"pre/wal", b"linearized")?;
        let gen_before = store.generation()?;
        let wal_syncs_before = crate::transaction::overlay_wal::wal_sync_count();

        let ops: Vec<KvOp<'_>> = big_keys
            .iter()
            .map(|k| KvOp::Put(k.as_slice(), &big_val))
            .collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;

        assert_eq!(
            crate::transaction::overlay_wal::wal_sync_count(),
            wal_syncs_before,
            "oversized batch must bypass OverlayWal and fall back to transaction_wait"
        );
        assert_eq!(store.overlay_pending_ops(), 0);
        assert!(store.generation()? > gen_before);
        assert_eq!(store.get(b"pre/wal")?.unwrap().as_slice(), b"linearized");
        assert_eq!(
            store.get(&big_keys[0])?.unwrap().as_slice(),
            big_val.as_slice()
        );
        assert_eq!(
            store.get(&big_keys[1029])?.unwrap().as_slice(),
            big_val.as_slice()
        );
    }
    let reopened_big = open_store(dir.path(), big_name, big_limits);
    assert_eq!(
        reopened_big.get(b"pre/wal")?.unwrap().as_slice(),
        b"linearized"
    );
    for idx in [0usize, 512, 1029] {
        let got = reopened_big
            .snapshot()?
            .get_with(&big_keys[idx], |v| Ok(v.to_vec()))?
            .expect("oversized fallback key");
        assert_eq!(got.as_slice(), big_val.as_slice());
    }
    Ok(())
}
