use super::*;

#[test]
fn elastic_reclaimer_frees_cache_for_general_and_prunes_dead_refs() {
    // 1. Lease accounting for pins, merge, resize, cache cap, and memory-budget scaling.
    {
        let budget = Budget::new(Limits::default()).unwrap();
        let page = Arc::new(budget.reserve(4096, Class::Cache).unwrap());
        let pinned = page.clone();
        drop(page);
        assert_eq!(budget.stats().used_bytes, 4096);
        drop(pinned);
        let mut first = budget.reserve(100, Class::General).unwrap();
        first.merge(budget.reserve(200, Class::General).unwrap());
        first.resize(120).unwrap();
        assert_eq!(budget.stats().used_bytes, 120);
        drop(first);
        assert!(
            budget
                .reserve(budget.limits().cache_bytes + 1, Class::Cache)
                .is_err()
        );
        assert_eq!(budget.stats().used_bytes, 0);

        assert!(Limits::for_memory_budget(Limits::min_memory_bytes() - 1).is_err());
        for mem in [
            Limits::min_memory_bytes(),
            MIN_AUTO_MEMORY_BYTES,
            32 * 1024 * 1024,
            1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        ] {
            let limits = Limits::for_memory_budget(mem).unwrap();
            limits.validate().unwrap();
            assert_eq!(limits.memory_bytes, mem);
            assert_eq!(limits.cache_bytes % PAGE_BYTES, 0);
        }
        let floor = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
        assert_eq!(
            (floor.memory_bytes, floor.cache_bytes),
            (20 << 20, 12 << 20)
        );
        assert_eq!(
            Limits::default(),
            Limits::for_memory_budget(32 * 1024 * 1024).unwrap()
        );
    }

    // 2. Elastic reclaimer frees cache for General pressure and lazily prunes dead Weak refs.
    struct MockReclaimer {
        leases: Mutex<Vec<Lease>>,
    }
    impl Reclaimer for MockReclaimer {
        fn reclaim(&self, deficit_bytes: usize) -> usize {
            let mut evicted = Vec::new();
            let mut freed = 0usize;
            {
                let mut guard = self.leases.lock().unwrap();
                while freed < deficit_bytes {
                    let Some(lease) = guard.pop() else {
                        break;
                    };
                    freed += lease.bytes();
                    evicted.push(lease);
                }
            }
            drop(evicted);
            freed
        }
    }

    let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
    let budget = Budget::new(limits.clone()).unwrap();
    let reclaimer = Arc::new(MockReclaimer {
        leases: Mutex::new(Vec::new()),
    });
    budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);

    for _ in 0..64 {
        reclaimer
            .leases
            .lock()
            .unwrap()
            .push(budget.reserve(64 * 1024, Class::Cache).unwrap());
    }
    assert_eq!(budget.stats().cache_bytes, 4 * 1024 * 1024);

    let general = budget.reserve(6 * 1024 * 1024, Class::General).unwrap();
    assert_eq!(budget.stats().used_bytes, 8 * 1024 * 1024);
    assert_eq!(budget.stats().cache_bytes, 2 * 1024 * 1024);
    assert!(budget.stats().peak_bytes <= limits.memory_bytes);
    let telem = budget.telemetry();
    assert!(telem.elastic_reclaims_total >= 1);
    assert!(telem.elastic_reclaimed_bytes_total >= 2 * 1024 * 1024);
    drop(general);

    drop(reclaimer);
    let fill = budget.reserve(limits.memory_bytes, Class::General).unwrap();
    assert!(budget.reserve(1, Class::General).is_err());
    assert!(budget.telemetry().memory_denials_total >= 1);
    drop(fill);
    let dead = Arc::new(MockReclaimer {
        leases: Mutex::new(Vec::new()),
    });
    budget.register_reclaimer(Arc::downgrade(&dead) as Weak<dyn Reclaimer>);
    assert_eq!(budget.state.reclaimers.lock().unwrap().len(), 1);
}

#[test]
fn atomic_budget_high_concurrency_stress_and_reclaim_recovery() {
    use std::sync::Barrier;

    struct PoolReclaimer {
        leases: Mutex<Vec<Lease>>,
    }
    impl Reclaimer for PoolReclaimer {
        fn reclaim(&self, deficit_bytes: usize) -> usize {
            let mut evicted = Vec::new();
            let mut freed = 0usize;
            {
                let mut guard = self.leases.lock().unwrap();
                while freed < deficit_bytes {
                    let Some(lease) = guard.pop() else {
                        break;
                    };
                    freed += lease.bytes();
                    evicted.push(lease);
                }
            }
            drop(evicted);
            freed
        }
    }

    // 1. Exact concurrent peak_bytes at synchronized barrier across 16 threads.
    let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
    let budget = Budget::new(limits.clone()).unwrap();
    let threads = 16usize;
    let per_thread = 128 * 1024usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let budget = budget.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let class = if idx % 2 == 0 {
                Class::General
            } else {
                Class::Cache
            };
            let lease = budget.reserve(per_thread, class).unwrap();
            barrier.wait();
            let stats = budget.stats();
            assert!(stats.used_bytes <= limits.memory_bytes);
            assert!(stats.cache_bytes <= limits.cache_bytes);
            assert!(stats.peak_bytes >= stats.used_bytes);
            assert!(stats.peak_bytes <= limits.memory_bytes);
            barrier.wait();
            drop(lease);
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let peak_stats = budget.stats();
    assert_eq!(peak_stats.used_bytes, 0);
    assert_eq!(peak_stats.cache_bytes, 0);
    assert_eq!(peak_stats.peak_bytes, threads * per_thread);

    // 2. High-contention reserve/resize/drop storm mixing General, Cache, and oversized rejections.
    let storm_limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
    let storm_budget = Budget::new(storm_limits.clone()).unwrap();
    let storm_threads = 16usize;
    let storm_barrier = Arc::new(Barrier::new(storm_threads));
    let mut storm_handles = Vec::with_capacity(storm_threads);
    for tid in 0..storm_threads {
        let budget = storm_budget.clone();
        let barrier = storm_barrier.clone();
        let limits = storm_limits.clone();
        storm_handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut held = Vec::new();
            for iter in 0..400usize {
                let size = 4096 * (1 + ((tid + iter) % 16));
                let class = if (tid + iter) % 3 == 0 {
                    Class::Cache
                } else {
                    Class::General
                };
                if let Ok(mut lease) = budget.reserve(size, class) {
                    if iter % 5 == 0 {
                        let _ = lease.resize(size / 2);
                    } else if iter % 7 == 0 {
                        let _ = lease.resize(size + 4096);
                    }
                    held.push(lease);
                    if held.len() > 8 {
                        held.remove(0);
                    }
                }
                if iter % 20 == 0 {
                    // Oversized cache request must fail without inflating used_bytes/denials.
                    assert!(
                        budget
                            .reserve(limits.cache_bytes + 1, Class::Cache)
                            .is_err()
                    );
                    let s = budget.stats();
                    assert!(s.used_bytes <= limits.memory_bytes);
                    assert!(s.cache_bytes <= limits.cache_bytes);
                    assert!(s.cache_bytes <= s.used_bytes);
                    assert!(s.peak_bytes <= limits.memory_bytes);
                }
            }
            drop(held);
        }));
    }
    for handle in storm_handles {
        handle.join().unwrap();
    }
    let after_storm = storm_budget.stats();
    assert_eq!(after_storm.used_bytes, 0);
    assert_eq!(after_storm.cache_bytes, 0);
    assert!(after_storm.peak_bytes > 0);
    assert!(after_storm.peak_bytes <= storm_limits.memory_bytes);
    let denials_before = storm_budget.telemetry().memory_denials_total;
    assert!(
        storm_budget
            .reserve(storm_limits.cache_bytes + 1, Class::Cache)
            .is_err()
    );
    assert_eq!(
        storm_budget.telemetry().memory_denials_total,
        denials_before
    );
    let full_check = storm_budget
        .reserve(storm_limits.memory_bytes, Class::General)
        .unwrap();
    drop(full_check);
    assert_eq!(storm_budget.stats().used_bytes, 0);

    // 3. Concurrent Class::General overflow with elastic Reclaimer recovery under contention.
    let reclaim_limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
    let reclaim_budget = Budget::new(reclaim_limits.clone()).unwrap();
    let reclaimer = Arc::new(PoolReclaimer {
        leases: Mutex::new(Vec::new()),
    });
    reclaim_budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);
    {
        let mut guard = reclaimer.leases.lock().unwrap();
        let mut remaining = reclaim_limits.cache_bytes;
        while remaining > 0 {
            let chunk = remaining.min(64 * 1024);
            guard.push(reclaim_budget.reserve(chunk, Class::Cache).unwrap());
            remaining -= chunk;
        }
    }
    assert_eq!(
        reclaim_budget.stats().cache_bytes,
        reclaim_limits.cache_bytes
    );
    assert!(reclaim_budget.reserve(1, Class::Cache).is_err());

    let general_threads = 8usize;
    let general_chunk = 768 * 1024usize; // 8 * 768 KiB = 6 MiB > 4 MiB remaining free
    let general_barrier = Arc::new(Barrier::new(general_threads));
    let mut general_handles = Vec::with_capacity(general_threads);
    for _ in 0..general_threads {
        let budget = reclaim_budget.clone();
        let barrier = general_barrier.clone();
        let limits = reclaim_limits.clone();
        general_handles.push(std::thread::spawn(move || {
            barrier.wait();
            let lease = budget.reserve(general_chunk, Class::General).unwrap();
            let stats = budget.stats();
            assert!(stats.used_bytes <= limits.memory_bytes);
            assert!(stats.cache_bytes <= limits.cache_bytes);
            lease
        }));
    }
    let general_leases: Vec<Lease> = general_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let telem = reclaim_budget.telemetry();
    assert!(telem.elastic_reclaims_total >= 1);
    assert!(telem.elastic_reclaimed_bytes_total >= 2 * 1024 * 1024);
    assert!(telem.used_bytes <= reclaim_limits.memory_bytes as u64);
    assert!(telem.cache_bytes <= reclaim_limits.cache_bytes as u64);
    drop(general_leases);
    drop(reclaimer);
    assert_eq!(reclaim_budget.stats().used_bytes, 0);
    assert_eq!(reclaim_budget.stats().cache_bytes, 0);
}
