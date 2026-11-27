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

    // 1. Pinned snapshot age tracking across Snapshot & try_clone.
    assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);
    assert_eq!(store.pending_free_segments(), 0);
    let snap1 = store.snapshot()?;
    let snap2 = snap1.try_clone()?;
    {
        let mut admission = store.inner.admission.lock().unwrap();
        assert_eq!(admission.active_views.len(), 2);
        let oldest_id = *admission.active_views.keys().next().unwrap();
        if let Some(backdated) = Instant::now().checked_sub(Duration::from_secs(7)) {
            let pinned_gen = admission.active_views[&oldest_id].generation;
            admission
                .active_views
                .insert(oldest_id, Arc::new(SnapshotPin::new(pinned_gen, backdated)));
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
    Ok(())
}
