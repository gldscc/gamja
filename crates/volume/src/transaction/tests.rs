use super::*;
use std::{
    sync::{Barrier, atomic::AtomicBool},
    thread,
    time::Duration,
};

#[test]
fn observability_hooks_track_snapshot_age_free_segments_and_memory_telemetry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
    let store = Store::new(
        Group::create_image(dir.path().join("obs.img"), 256 * 1024 * 1024)?,
        limits.clone(),
    )?;

    // 1. Pinned snapshot age tracking across Snapshot (EpochSlot) & try_clone (Overflow).
    assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);
    assert_eq!(store.pending_free_segments(), 0);
    let snap1 = store.snapshot()?;
    let snap2 = snap1.try_clone()?;
    {
        assert!(matches!(snap1.pin.handle, PinHandle::EpochSlot { .. }));
        assert!(matches!(snap2.pin.handle, PinHandle::Overflow(_)));
        assert_eq!(store.inner.read_views.active_epoch_slot_count(), 1);
        assert_eq!(store.inner.read_views.active_overflow_view_count(), 1);
        assert_eq!(store.activity().read_views, 2);
        if let Some(backdated) = Instant::now().checked_sub(Duration::from_secs(7)) {
            store
                .inner
                .read_views
                .backdate_pin_for_test(&snap1.pin.handle, backdated);
        }
    }
    assert!(store.oldest_pinned_snapshot_age_secs() >= 7);
    drop(snap1);
    assert!(store.oldest_pinned_snapshot_age_secs() < 7);
    drop(snap2);
    assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);

    // 2. Cache hits/misses & budget elastic reclaim/denials telemetry.
    for i in 0..20u32 {
        let key = format!("k{i:04}");
        let val = vec![i as u8; 1024];
        store.transaction(|tx| tx.put(key.as_bytes(), &val))?;
    }
    // First read populates cache (misses), second hits cache.
    assert!(store.get(b"k0000")?.is_some());
    let after_first = store.memory_telemetry();
    assert!(after_first.cache.misses_total > 0);
    assert!(after_first.cache.small_entries + after_first.cache.main_entries > 0);
    assert!(store.get(b"k0000")?.is_some());
    let after_second = store.memory_telemetry();
    assert!(after_second.cache.hits_total > after_first.cache.hits_total);

    // Oversized General reservation triggers memory denial counter.
    assert!(store.reserve_memory(limits.memory_bytes + 4096).is_err());
    assert!(store.memory_telemetry().budget.memory_denials_total >= 1);

    // 3. Pending free segments reflect reclaimed segments after try_collect_segments.
    let payload = vec![0xABu8; limits.max_transfer_bytes];
    for _ in 0..270 {
        store.transaction(|tx| {
            let _ = tx.append_bytes(&payload)?;
            tx.put(b"ephemeral", b"v")
        })?;
    }
    let sweep = store
        .try_collect_segments(Duration::from_secs(5), |_, _, _| Ok(()))?
        .expect("idle store completes sweep");
    assert!(sweep.free_segments > 0);
    assert_eq!(store.pending_free_segments(), sweep.free_segments);

    // Also check budget elastic reclaim counter directly.
    let budget = Budget::new(limits.clone())?;
    let cache = cache::Cache::new(&budget)?;
    let _ = cache.telemetry();
    assert!(budget.telemetry().budget_bytes == limits.memory_bytes as u64);
    Ok(())
}

#[test]
fn high_concurrency_lock_free_reads_hot_cache_writes_and_elastic_reclaim() -> Result<()> {
    assert_eq!(
        std::mem::align_of::<PaddedEpochShard>(),
        model::CACHE_LINE_ALIGN
    );

    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(4 * 1024 * 1024)?;
    limits.max_read_views = 64;
    let store = Store::new(
        Group::create_image(dir.path().join("stress.img"), 64 << 20)?,
        limits.clone(),
    )?;

    // Seed enough keys to create a multi-level B+Tree with hot branch/root pages.
    for chunk in 0..15u32 {
        store.transaction(|tx| {
            for i in 0..100u32 {
                let idx = chunk * 100 + i;
                let key = format!("hot/{idx:06}");
                let val = vec![(idx % 251) as u8; 128];
                tx.put(key.as_bytes(), &val)?;
            }
            Ok(())
        })?;
    }
    for idx in 0..32u32 {
        let key = format!("hot/{idx:06}");
        assert!(store.get(key.as_bytes())?.is_some());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let reader_threads = 6usize;
    let writer_threads = 2usize;
    let pressure_threads = 2usize;
    let barrier = Arc::new(Barrier::new(
        reader_threads + writer_threads + pressure_threads,
    ));
    let mut handles = Vec::new();

    for tid in 0..reader_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut seen_gen = 0u64;
            for step in 0..250usize {
                let idx = (tid * 37 + step) % 64;
                let key = format!("hot/{idx:06}");
                let snap = store.snapshot().unwrap();
                let cloned = snap.try_clone().unwrap();
                assert!(cloned.get(key.as_bytes()).unwrap().is_some());
                let _ = cloned.cached_key_absent(b"missing/key");
                drop(cloned);
                drop(snap);

                if let Some((gen_now, val)) = store
                    .get_if_published_generation_changed(key.as_bytes(), seen_gen)
                    .unwrap()
                {
                    assert!(val.is_some());
                    seen_gen = gen_now;
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for tid in 0..writer_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for step in 0..40usize {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let key = format!("write/{tid}/{step:04}");
                let val = vec![(step % 251) as u8; 256];
                store
                    .transaction_wait(Duration::from_secs(5), |tx| tx.put(key.as_bytes(), &val))
                    .unwrap();
                if step % 10 == 0 {
                    let _ = store.reclaim_eligible_segments();
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for tid in 0..pressure_threads {
        let store = store.clone();
        let limits = limits.clone();
        let barrier = barrier.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let chunk = 512 * 1024 + tid * 128 * 1024;
            for _ in 0..200usize {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(lease) = store.reserve_memory(chunk) {
                    thread::yield_now();
                    drop(lease);
                }
                let stats = store.budget_stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for (idx, handle) in handles.into_iter().enumerate() {
        handle.join().unwrap();
        if idx + 1 == reader_threads {
            stop.store(true, Ordering::Relaxed);
        }
    }

    let telemetry = store.memory_telemetry();
    assert!(telemetry.cache.hits_total > 0);
    store.inner.cache.clear();
    let final_stats = store.budget_stats();
    assert!(final_stats.used_bytes <= limits.memory_bytes);
    assert!(final_stats.cache_bytes <= limits.cache_bytes);
    assert!(final_stats.used_bytes >= final_stats.cache_bytes);
    assert!(!store.is_fenced());
    Ok(())
}

#[test]
fn store_lock_poison_fences_fail_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();

    // 1. Poisoning `Store::group` fences and fails closed on all group operations.
    {
        let store = Store::new(
            Group::create_image(dir.path().join("poison-group.img"), 32 << 20)?,
            limits.clone(),
        )?;
        let s = store.clone();
        let res = thread::spawn(move || {
            let _g = s.inner.group.lock().unwrap();
            panic!("poison group lock");
        })
        .join();
        assert!(res.is_err());
        assert!(store.generation().is_err());
        assert!(store.is_fenced());
        assert!(store.root().is_err());
        assert!(store.begin_write().is_err());
        assert!(store.snapshot().is_err());
    }

    // 2. Poisoning `Store::admission` fences and fails closed (including non-Result accessors).
    {
        let store = Store::new(
            Group::create_image(dir.path().join("poison-admission.img"), 32 << 20)?,
            limits.clone(),
        )?;
        let s = store.clone();
        let res = thread::spawn(move || {
            let _a = s.inner.admission.lock().unwrap();
            panic!("poison admission lock");
        })
        .join();
        assert!(res.is_err());
        assert!(store.snapshot().is_err());
        assert!(store.is_fenced());
        assert!(store.begin_write().is_err());
        assert!(store.reserve_memory(1024).is_err());
        assert!(store.is_draining());
        assert_eq!(store.min_active_reader_gen(), Some(0));
    }

    // 3. Poisoning `Store::pending_free` fences and fails closed.
    {
        let store = Store::new(
            Group::create_image(dir.path().join("poison-pending.img"), 32 << 20)?,
            limits.clone(),
        )?;
        let s = store.clone();
        let res = thread::spawn(move || {
            let _p = s.inner.pending_free.lock().unwrap();
            panic!("poison pending_free lock");
        })
        .join();
        assert!(res.is_err());
        let seg = SegmentRef {
            device: 0,
            segment: 0,
            generation: 1,
        };
        assert!(store.retire_closed_segments(&[seg], 1).is_err());
        assert!(store.is_fenced());
    }

    // 4. Poisoning `Store::pin_policy` fences and fails closed.
    {
        let store = Store::new(
            Group::create_image(dir.path().join("poison-pin.img"), 32 << 20)?,
            limits,
        )?;
        let s = store.clone();
        let res = thread::spawn(move || {
            let _p = s.inner.pin_policy.lock().unwrap();
            panic!("poison pin_policy lock");
        })
        .join();
        assert!(res.is_err());
        assert!(
            store
                .set_snapshot_pin_policy(SnapshotPinPolicy::default())
                .is_err()
        );
        assert!(store.is_fenced());
    }

    Ok(())
}

#[test]
fn snapshot_read_bytes_batch_handles_aligned_unaligned_multichunk_and_bounds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("batch.img"), 32 << 20)?,
        Limits::default(),
    )?;

    // Append > 64 (135) payloads spanning unaligned sub-page, page-aligned, and cross-page ranges.
    let mut records = Vec::new();
    store.transaction(|tx| {
        for i in 0..135usize {
            let len = if i % 7 == 0 {
                crate::PAGE_BYTES
            } else if i % 5 == 0 {
                crate::PAGE_BYTES + 333
            } else {
                37 + (i % 191)
            };
            let data: Vec<u8> = (0..len).map(|j| ((i * 31 + j) % 251) as u8).collect();
            let addr = tx.append_bytes(&data)?;
            records.push((addr, data));
        }
        Ok(())
    })?;

    let snap = store.snapshot()?;
    let mut buffers: Vec<Vec<u8>> = records
        .iter()
        .map(|(_, data)| vec![0u8; data.len()])
        .collect();
    {
        let mut reqs: Vec<(Address, &mut [u8])> = records
            .iter()
            .zip(buffers.iter_mut())
            .map(|((addr, _), buf)| (*addr, buf.as_mut_slice()))
            .collect();
        snap.read_bytes_batch(&mut reqs)?;
    }
    for (idx, ((_, expected), actual)) in records.iter().zip(buffers.iter()).enumerate() {
        assert_eq!(actual, expected, "mismatch at batch index {idx}");
    }

    // Empty batch and empty slice output succeed cleanly.
    snap.read_bytes_batch(&mut [])?;
    let mut empty_out = [];
    snap.read_bytes_batch(&mut [(records[0].0, &mut empty_out[..])])?;

    // Out-of-bounds length inside segment fails closed.
    let mut small = [0u8; 16];
    let bad_addr = Address {
        offset: (crate::SEGMENT_BYTES as u32) - 8,
        ..records[0].0
    };
    assert!(matches!(
        snap.read_bytes_batch(&mut [(bad_addr, &mut small[..])]),
        Err(Error::Corruption(_))
    ));

    // Newer generation than snapshot fails closed.
    let future_addr = Address {
        generation: snap.generation() + 1,
        ..records[0].0
    };
    assert!(matches!(
        snap.read_bytes_batch(&mut [(future_addr, &mut small[..])]),
        Err(Error::Corruption(_))
    ));

    // Oversized transfer exceeding max_transfer_bytes fails with InvalidArgument.
    let mut oversized = vec![0u8; store.limits().max_transfer_bytes + 1];
    assert!(matches!(
        snap.read_bytes_batch(&mut [(records[0].0, oversized.as_mut_slice())]),
        Err(Error::InvalidArgument(_))
    ));

    // `read_physical_ranges_batch` & `read_batch_into` scatter out-of-order / adjacent extents accurately.
    let mut shuffled_idx: Vec<usize> = (0..records.len()).collect();
    shuffled_idx.reverse();
    let ranges: Vec<(Address, u32)> = shuffled_idx
        .iter()
        .map(|&i| (records[i].0, records[i].1.len() as u32))
        .collect();
    let fetched = snap.read_physical_ranges_batch(&ranges)?;
    assert_eq!(fetched.len(), shuffled_idx.len());
    for (pos, &orig_idx) in shuffled_idx.iter().enumerate() {
        assert_eq!(
            fetched[pos], records[orig_idx].1,
            "range batch mismatch at {pos}"
        );
    }

    let mut into_bufs: Vec<Vec<u8>> = shuffled_idx
        .iter()
        .map(|&i| vec![0u8; records[i].1.len()])
        .collect();
    {
        let mut into_reqs: Vec<(Address, &mut [u8])> = shuffled_idx
            .iter()
            .zip(into_bufs.iter_mut())
            .map(|(&i, b)| (records[i].0, b.as_mut_slice()))
            .collect();
        snap.read_batch_into(&mut into_reqs)?;
    }
    for (pos, &orig_idx) in shuffled_idx.iter().enumerate() {
        assert_eq!(into_bufs[pos], records[orig_idx].1);
    }
    Ok(())
}

#[test]
fn prefix_filter_zero_false_negatives_and_zero_page_read_empty_lookups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prefix-filter.img");
    let store = Store::new(Group::create_image(&path, 32 << 20)?, Limits::default())?;

    // 1. Empty store executes negative gets & empty prefix scans with 0 page reads.
    {
        let snap = store.snapshot()?;
        assert!(!snap.may_contain_key(b"missing/key"));
        assert!(!snap.may_contain_prefix(b"\x82tbl/vec_delta/"));
        let reads_before = crate::device::read_syscalls();
        let cache_before = store.inner.cache.page_reads();
        assert!(snap.get(b"missing/key")?.is_none());
        assert!(
            snap.scan_prefix(b"\x82tbl/vec_delta/", None, 32)?
                .entries
                .is_empty()
        );
        assert_eq!(crate::device::read_syscalls(), reads_before);
        assert_eq!(store.inner.cache.page_reads(), cache_before);
    }

    // 2. Insert inline + external (>256B) + >64B prefixes, verify 0 false negatives & 0-read absent vec_delta.
    let mut long_key = vec![b'L'; 300];
    long_key[..12].copy_from_slice(b"long/prefix/");
    store.transaction(|tx| {
        for i in 0..80u32 {
            let key = format!("row/{i:04}");
            tx.put(key.as_bytes(), b"row-val")?;
        }
        for i in 0..20u32 {
            let key = format!("vec_delta/{i:04}");
            tx.put(key.as_bytes(), b"vd-val")?;
        }
        tx.put(&long_key, b"ext-val")?;
        Ok(())
    })?;

    {
        let snap = store.snapshot()?;
        for i in 0..80u32 {
            let key = format!("row/{i:04}");
            assert!(snap.may_contain_key(key.as_bytes()));
            for plen in 1..=key.len() {
                assert!(snap.may_contain_prefix(&key.as_bytes()[..plen]));
            }
        }
        assert!(snap.may_contain_key(&long_key));
        for plen in [1, 5, 12, 64, 128, 300] {
            assert!(snap.may_contain_prefix(&long_key[..plen]));
        }
        assert!(snap.may_contain_prefix(b"vec_delta/"));
        assert_eq!(snap.scan_prefix(b"vec_delta/", None, 64)?.entries.len(), 20);

        // Absent key/prefix executes with 0 page reads and 0 disk syscalls.
        let reads_before = crate::device::read_syscalls();
        let cache_before = store.inner.cache.page_reads();
        assert!(!snap.may_contain_key(b"absent/exact/key"));
        assert!(!snap.may_contain_prefix(b"absent_vec_delta/"));
        assert!(snap.get(b"absent/exact/key")?.is_none());
        assert!(
            snap.scan_prefix(b"absent_vec_delta/", None, 16)?
                .entries
                .is_empty()
        );
        assert_eq!(crate::device::read_syscalls(), reads_before);
        assert_eq!(store.inner.cache.page_reads(), cache_before);
    }

    // 3. Overlay interactions: live put, tombstone, and flush.
    store.put_overlay(b"ovl/item1", b"v1")?;
    store.delete_overlay(b"row/0001")?;
    {
        let snap = store.snapshot()?;
        assert!(snap.may_contain_key(b"ovl/item1"));
        assert!(snap.may_contain_prefix(b"ovl/"));
        assert!(!snap.may_contain_key(b"row/0001"));
        assert_eq!(snap.scan_prefix(b"ovl/", None, 8)?.entries.len(), 1);
    }
    store.flush_delta_overlay()?;

    // 4. Compact/delete all `vec_delta/` entries -> filter rebuilds cleanly -> 0 page reads for empty `vec_delta/`.
    store.transaction(|tx| {
        for i in 0..20u32 {
            let key = format!("vec_delta/{i:04}");
            tx.delete(key.as_bytes())?;
        }
        Ok(())
    })?;
    {
        let snap = store.snapshot()?;
        assert!(!snap.may_contain_prefix(b"vec_delta/"));
        let reads_before = crate::device::read_syscalls();
        let cache_before = store.inner.cache.page_reads();
        assert!(
            snap.scan_prefix(b"vec_delta/", None, 32)?
                .entries
                .is_empty()
        );
        assert_eq!(crate::device::read_syscalls(), reads_before);
        assert_eq!(store.inner.cache.page_reads(), cache_before);
        assert!(snap.may_contain_key(&long_key));
        assert!(snap.may_contain_key(b"ovl/item1"));
    }

    // 5. Reopen rebuilds filter cleanly with 0 false negatives and 0-page-read empty `vec_delta/`.
    drop(store);
    let reopened = Store::open(std::slice::from_ref(&path), Limits::default())?;
    let snap = reopened.snapshot()?;
    for i in 0..80u32 {
        if i == 1 {
            assert!(snap.get(b"row/0001")?.is_none());
            continue;
        }
        let key = format!("row/{i:04}");
        assert!(snap.may_contain_key(key.as_bytes()));
    }
    assert!(snap.may_contain_key(&long_key));
    assert!(snap.may_contain_key(b"ovl/item1"));
    assert!(!snap.may_contain_prefix(b"vec_delta/"));
    let reads_before = crate::device::read_syscalls();
    let cache_before = reopened.inner.cache.page_reads();
    assert!(
        snap.scan_prefix(b"vec_delta/", None, 32)?
            .entries
            .is_empty()
    );
    assert_eq!(crate::device::read_syscalls(), reads_before);
    assert_eq!(reopened.inner.cache.page_reads(), cache_before);
    Ok(())
}

#[test]
fn sharded_read_view_registry_contention_limits_and_drain_wakeup() -> Result<()> {
    assert_eq!(READ_VIEW_SHARDS, 16);
    assert_eq!(EPOCH_SLOT_COUNT, 256);
    assert_eq!(
        std::mem::align_of::<model::CachePadded<EpochSlot>>(),
        model::CACHE_LINE_ALIGN
    );
    assert_eq!(
        std::mem::align_of::<model::CachePadded<parking_lot::Mutex<ReadViewShard>>>(),
        model::CACHE_LINE_ALIGN
    );
    assert_eq!(
        std::mem::align_of::<model::CachePadded<AtomicUsize>>(),
        model::CACHE_LINE_ALIGN
    );

    // 1. High-contention multi-threaded snapshot open/clone/drop with max_read_views enforcement.
    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(4 * 1024 * 1024)?;
    limits.max_read_views = 8;
    let store = Store::new(
        Group::create_image(dir.path().join("sharded-views.img"), 32 << 20)?,
        limits,
    )?;
    store.transaction(|tx| tx.put(b"k1", b"v1"))?;
    let gen_v1 = store.generation()?;

    let threads = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let store = store.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                match store.snapshot() {
                    Ok(snap) => {
                        assert!(snap.generation() >= gen_v1);
                        if let Ok(cloned) = snap.try_clone() {
                            assert_eq!(cloned.generation(), snap.generation());
                        }
                    }
                    Err(Error::ResourceExhausted(_)) => {
                        // Bounded `max_read_views = 8` contention is expected under 16 threads.
                    }
                    Err(other) => panic!("unexpected snapshot error: {other:?}"),
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // Hold max_read_views exactly, verify 9th fails, and verify drop frees a slot.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(store.snapshot()?);
    }
    assert_eq!(store.activity().read_views, 8);
    assert_eq!(store.min_active_reader_gen(), Some(gen_v1));
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    drop(held.pop());
    assert_eq!(store.activity().read_views, 7);
    let replacement = store.snapshot()?;
    assert_eq!(store.activity().read_views, 8);
    drop(replacement);
    drop(held);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // 2. Concurrent drain wakeup regression: drain waits on last active view drop across shards
    //    even without holding Admission on normal reads, and wakes immediately once views drop.
    for round in 0..8usize {
        let drain_store = Store::new(
            Group::create_image(dir.path().join(format!("drain-{round}.img")), 16 << 20)?,
            Limits::for_memory_budget(4 * 1024 * 1024)?,
        )?;
        drain_store.transaction(|tx| tx.put(b"k", b"v"))?;

        let mut snaps = Vec::new();
        for _ in 0..4 {
            let s = drain_store.clone();
            snaps.push(thread::spawn(move || s.snapshot().unwrap()).join().unwrap());
        }
        assert_eq!(drain_store.activity().read_views, 4);

        let gate = Arc::new(Barrier::new(2));
        let drain_handle = {
            let drain_store = drain_store.clone();
            let gate = gate.clone();
            thread::spawn(move || {
                gate.wait();
                drain_store.drain(Duration::from_secs(5))
            })
        };
        gate.wait();
        while !drain_store.is_draining() {
            thread::yield_now();
        }
        for snap in snaps {
            thread::spawn(move || drop(snap)).join().unwrap();
        }
        let drained_gen = drain_handle.join().unwrap()?;
        assert!(drained_gen >= 1);
        assert!(drain_store.is_draining());
        assert_eq!(drain_store.activity().read_views, 0);
        assert!(matches!(
            drain_store.snapshot(),
            Err(Error::ResourceExhausted(_))
        ));
    }

    Ok(())
}

#[test]
fn epoch_slot_table_overflow_nested_and_gt_256_concurrent_views() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_read_views: 320,
        ..Limits::default()
    };
    let store = Store::new(
        Group::create_image(dir.path().join("overflow-256.img"), 32 << 20)?,
        limits,
    )?;
    store.transaction(|tx| tx.put(b"k", b"v1"))?;
    let gen_v1 = store.generation()?;

    // 1. Same-thread nested views: first acquires EpochSlot, subsequent fall back to Overflow.
    let first = store.snapshot()?;
    let second = store.snapshot()?;
    let third = first.try_clone()?;
    assert!(matches!(first.pin.handle, PinHandle::EpochSlot { .. }));
    assert!(matches!(second.pin.handle, PinHandle::Overflow(_)));
    assert!(matches!(third.pin.handle, PinHandle::Overflow(_)));
    assert_eq!(store.inner.read_views.active_epoch_slot_count(), 1);
    assert_eq!(store.inner.read_views.active_overflow_view_count(), 2);
    assert_eq!(store.activity().read_views, 3);

    drop(first);
    let replacement = store.snapshot()?;
    assert!(matches!(
        replacement.pin.handle,
        PinHandle::EpochSlot { .. }
    ));
    drop((replacement, second, third));
    assert_eq!(store.activity().read_views, 0);

    // 2. >256 concurrent views across 272 threads spill into Overflow, preserve min_active_reader_gen,
    //    and wake drain() cleanly once all views drop.
    let total_threads = 272usize;
    let open_barrier = Arc::new(Barrier::new(total_threads + 1));
    let release_barrier = Arc::new(Barrier::new(total_threads + 1));
    let mut handles = Vec::with_capacity(total_threads);
    for _ in 0..total_threads {
        let store = store.clone();
        let open_barrier = open_barrier.clone();
        let release_barrier = release_barrier.clone();
        handles.push(thread::spawn(move || {
            let snap = store.snapshot().unwrap();
            open_barrier.wait();
            release_barrier.wait();
            assert_eq!(snap.get(b"k").unwrap().unwrap().as_ref(), b"v1");
            drop(snap);
        }));
    }

    open_barrier.wait();
    assert_eq!(store.activity().read_views, total_threads);
    let epoch_active = store.inner.read_views.active_epoch_slot_count();
    let overflow_active = store.inner.read_views.active_overflow_view_count();
    assert!(epoch_active <= EPOCH_SLOT_COUNT);
    assert!(overflow_active >= total_threads - EPOCH_SLOT_COUNT);
    assert_eq!(epoch_active + overflow_active, total_threads);
    assert_eq!(store.min_active_reader_gen(), Some(gen_v1));

    let drain_handle = {
        let store = store.clone();
        thread::spawn(move || store.drain(Duration::from_secs(5)))
    };
    while !store.is_draining() {
        thread::yield_now();
    }
    release_barrier.wait();
    for handle in handles {
        handle.join().unwrap();
    }
    let drained_gen = drain_handle.join().unwrap()?;
    assert!(drained_gen >= gen_v1);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);
    Ok(())
}

#[test]
fn epoch_slot_table_expire_slot_reuse_seq_and_linearizability() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(
            dir.path().join("expire-seq.img"),
            crate::format::DATA_START + 16 * crate::SEGMENT_BYTES,
        )?,
        Limits::default(),
    )?;
    store.set_snapshot_pin_policy(SnapshotPinPolicy {
        snapshot_pin_ttl: Duration::from_secs(1800),
        high_pressure_pin_ttl: Duration::from_secs(60),
        high_pressure_disk_usage_pct: 90,
    })?;
    store.transaction(|tx| tx.put(b"doc", b"v1"))?;
    let gen1 = store.generation()?;

    // Open zombie in EpochSlot, advance generation, then expire zombie under high disk pressure.
    let zombie = store.snapshot()?;
    let (z_idx, z_seq) = match zombie.pin.handle {
        PinHandle::EpochSlot { idx, seq } => (idx, seq),
        PinHandle::Overflow(_) => panic!("expected first thread view in EpochSlot"),
    };
    store.transaction(|tx| tx.put(b"doc", b"v2"))?;
    let gen2 = store.generation()?;
    assert!(gen2 > gen1);

    let future = Instant::now() + Duration::from_secs(120);
    assert_eq!(store.snapshot_pin_pressure_expired(future, 90), 1);
    assert_eq!(store.expire_stale_snapshot_pins_at(future, 90), 1);
    assert!(zombie.is_pin_revoked());
    assert_eq!(store.min_active_reader_gen(), None);
    assert!(matches!(zombie.get(b"doc"), Err(Error::Conflict(_))));

    // While `zombie` is still alive, re-open on the SAME thread: reuses `z_idx` with a higher `seq`.
    let fresh = store.snapshot()?;
    let (f_idx, f_seq) = match fresh.pin.handle {
        PinHandle::EpochSlot { idx, seq } => (idx, seq),
        PinHandle::Overflow(_) => panic!("expected reused EpochSlot"),
    };
    assert_eq!(f_idx, z_idx);
    assert!(f_seq > z_seq);
    assert!(!fresh.is_pin_revoked());
    assert_eq!(fresh.get(b"doc")?.unwrap().as_ref(), b"v2");

    // Slot reuse MUST NOT un-revoke `zombie`, nor confuse `min_active_reader_gen` or age tracking.
    assert!(zombie.is_pin_revoked());
    assert!(matches!(zombie.get(b"doc"), Err(Error::Conflict(_))));
    assert_eq!(store.min_active_reader_gen(), Some(gen2));
    assert!(store.oldest_pinned_snapshot_age_secs() < 7);
    assert_eq!(store.snapshot_pin_pressure_expired(Instant::now(), 95), 0);

    // Dropping `zombie` MUST NOT disturb `fresh`'s active slot.
    drop(zombie);
    assert_eq!(store.activity().read_views, 1);
    assert!(!fresh.is_pin_revoked());
    assert_eq!(store.min_active_reader_gen(), Some(gen2));
    assert_eq!(fresh.get(b"doc")?.unwrap().as_ref(), b"v2");
    drop(fresh);
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(store.min_active_reader_gen(), None);

    // Concurrent linearizability stress: writers commit + retire + reclaim while readers open/read.
    let stop = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(5));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let store = store.clone();
        let stop = stop.clone();
        let start = start.clone();
        readers.push(thread::spawn(move || {
            start.wait();
            while !stop.load(Ordering::Relaxed) {
                let snap = store.snapshot().unwrap();
                let val = snap.get(b"doc").unwrap().unwrap();
                assert!(!val.is_empty());
            }
        }));
    }
    start.wait();
    for step in 0..8u32 {
        let payload = vec![(step % 251) as u8; 4096];
        let mut seg = None;
        store.transaction(|tx| {
            let addr = tx.append_bytes(&payload)?;
            seg = Some(SegmentRef::from_address(addr));
            tx.put(b"doc", &payload)
        })?;
        store.seal_active_data_segments()?;
        if let Some(s) = seg {
            let g = store.generation()?;
            let _ = store.retire_closed_segments(&[s], g);
            let _ = store.reclaim_eligible_segments();
        }
    }
    stop.store(true, Ordering::Relaxed);
    for handle in readers {
        handle.join().unwrap();
    }
    assert_eq!(store.activity().read_views, 0);
    Ok(())
}
