use super::*;

struct PoolReclaimer(Mutex<Vec<Lease>>);
impl Reclaimer for PoolReclaimer {
    fn reclaim(&self, deficit_bytes: usize) -> usize {
        let mut evicted = Vec::new();
        let mut freed = 0usize;
        {
            let mut guard = self.0.lock();
            while freed < deficit_bytes {
                let Some(lease) = guard.pop() else { break };
                freed += lease.bytes();
                evicted.push(lease);
            }
        }
        drop(evicted);
        freed
    }
}

#[test]
fn elastic_reclaimer_frees_cache_for_general_and_prunes_dead_refs() {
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
                && budget.stats().used_bytes == 0
        );

        assert!(Limits::for_memory_budget(Limits::min_memory_bytes() - 1).is_err());
        for mem in [
            Limits::min_memory_bytes(),
            MIN_AUTO_MEMORY_BYTES,
            32 << 20,
            1 << 30,
            16 << 30,
        ] {
            let limits = Limits::for_memory_budget(mem).unwrap();
            limits.validate().unwrap();
            assert!(limits.memory_bytes == mem && limits.cache_bytes.is_multiple_of(PAGE_BYTES));
        }
        let floor = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
        assert!(
            (floor.memory_bytes, floor.cache_bytes) == (20 << 20, 12 << 20)
                && Limits::default() == Limits::for_memory_budget(32 << 20).unwrap()
        );
    }

    let limits = Limits::for_memory_budget(8 << 20).unwrap();
    let budget = Budget::new(limits.clone()).unwrap();
    let reclaimer = Arc::new(PoolReclaimer(Mutex::new(Vec::new())));
    budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);
    for _ in 0..64 {
        reclaimer
            .0
            .lock()
            .push(budget.reserve(64 * 1024, Class::Cache).unwrap());
    }
    assert_eq!(budget.stats().cache_bytes, 4 << 20);

    let general = budget.reserve(6 << 20, Class::General).unwrap();
    let telem = budget.telemetry();
    assert!(
        budget.stats().used_bytes == 8 << 20
            && budget.stats().cache_bytes == 2 << 20
            && budget.stats().peak_bytes <= limits.memory_bytes
    );
    assert!(telem.elastic_reclaims_total >= 1 && telem.elastic_reclaimed_bytes_total >= 2 << 20);
    drop((general, reclaimer));

    let fill = budget.reserve(limits.memory_bytes, Class::General).unwrap();
    assert!(
        budget.reserve(1, Class::General).is_err() && budget.telemetry().memory_denials_total >= 1
    );
    drop(fill);
    let dead = Arc::new(PoolReclaimer(Mutex::new(Vec::new())));
    budget.register_reclaimer(Arc::downgrade(&dead) as Weak<dyn Reclaimer>);
    assert_eq!(budget.state.reclaimers.lock().len(), 1);
}

#[test]
fn atomic_budget_high_concurrency_stress_and_reclaim_recovery() {
    use std::sync::Barrier;
    let limits = Limits::for_memory_budget(8 << 20).unwrap();
    let budget = Budget::new(limits.clone()).unwrap();
    let (threads, per_thread) = (16usize, 128 * 1024usize);
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|idx| {
            let (b, bar, lim) = (budget.clone(), barrier.clone(), limits.clone());
            std::thread::spawn(move || {
                let lease = b
                    .reserve(
                        per_thread,
                        if idx % 2 == 0 {
                            Class::General
                        } else {
                            Class::Cache
                        },
                    )
                    .unwrap();
                bar.wait();
                let s = b.stats();
                assert!(
                    s.used_bytes <= lim.memory_bytes
                        && s.cache_bytes <= lim.cache_bytes
                        && s.peak_bytes >= s.used_bytes
                        && s.peak_bytes <= lim.memory_bytes
                );
                bar.wait();
                drop(lease);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        (
            budget.stats().used_bytes,
            budget.stats().cache_bytes,
            budget.stats().peak_bytes
        ),
        (0, 0, threads * per_thread)
    );

    let storm_limits = Limits::for_memory_budget(8 << 20).unwrap();
    let storm_budget = Budget::new(storm_limits.clone()).unwrap();
    let storm_barrier = Arc::new(Barrier::new(16));
    let storm_handles: Vec<_> = (0..16usize)
        .map(|tid| {
            let (b, bar, lim) = (
                storm_budget.clone(),
                storm_barrier.clone(),
                storm_limits.clone(),
            );
            std::thread::spawn(move || {
                bar.wait();
                let mut held = Vec::new();
                for iter in 0..400usize {
                    let size = 4096 * (1 + ((tid + iter) % 16));
                    if let Ok(mut lease) = b.reserve(
                        size,
                        if (tid + iter) % 3 == 0 {
                            Class::Cache
                        } else {
                            Class::General
                        },
                    ) {
                        if iter % 5 == 0 {
                            let _ = lease.resize(size / 2);
                        } else if iter % 7 == 0 {
                            let _ = lease.resize(size + 4096);
                        }
                        held.push(lease);
                        if held.len() > 8 {
                            drop(held.remove(0));
                        }
                    }
                    if iter % 20 == 0 {
                        assert!(b.reserve(lim.cache_bytes + 1, Class::Cache).is_err());
                        let s = b.stats();
                        assert!(
                            s.used_bytes <= lim.memory_bytes
                                && s.cache_bytes <= lim.cache_bytes
                                && s.cache_bytes <= s.used_bytes
                                && s.peak_bytes <= lim.memory_bytes
                        );
                    }
                }
            })
        })
        .collect();
    for h in storm_handles {
        h.join().unwrap();
    }
    let after = storm_budget.stats();
    assert!(
        after.used_bytes == 0
            && after.cache_bytes == 0
            && after.peak_bytes > 0
            && after.peak_bytes <= storm_limits.memory_bytes
    );
    let denials_before = storm_budget.telemetry().memory_denials_total;
    assert!(
        storm_budget
            .reserve(storm_limits.cache_bytes + 1, Class::Cache)
            .is_err()
            && storm_budget.telemetry().memory_denials_total == denials_before
    );
    drop(
        storm_budget
            .reserve(storm_limits.memory_bytes, Class::General)
            .unwrap(),
    );
    assert_eq!(storm_budget.stats().used_bytes, 0);

    let reclaim_limits = Limits::for_memory_budget(8 << 20).unwrap();
    let reclaim_budget = Budget::new(reclaim_limits.clone()).unwrap();
    let reclaimer = Arc::new(PoolReclaimer(Mutex::new(Vec::new())));
    reclaim_budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);
    {
        let mut guard = reclaimer.0.lock();
        let mut remaining = reclaim_limits.cache_bytes;
        while remaining > 0 {
            let chunk = remaining.min(64 * 1024);
            guard.push(reclaim_budget.reserve(chunk, Class::Cache).unwrap());
            remaining -= chunk;
        }
    }
    assert!(
        reclaim_budget.stats().cache_bytes == reclaim_limits.cache_bytes
            && reclaim_budget.reserve(1, Class::Cache).is_err()
    );

    let gen_barrier = Arc::new(Barrier::new(8));
    let gen_leases: Vec<Lease> = (0..8usize)
        .map(|_| {
            let (b, bar, lim) = (
                reclaim_budget.clone(),
                gen_barrier.clone(),
                reclaim_limits.clone(),
            );
            std::thread::spawn(move || {
                bar.wait();
                let lease = b.reserve(768 * 1024, Class::General).unwrap();
                let s = b.stats();
                assert!(s.used_bytes <= lim.memory_bytes && s.cache_bytes <= lim.cache_bytes);
                lease
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let telem = reclaim_budget.telemetry();
    assert!(
        telem.elastic_reclaims_total >= 1
            && telem.elastic_reclaimed_bytes_total >= 2 << 20
            && telem.used_bytes <= reclaim_limits.memory_bytes as u64
            && telem.cache_bytes <= reclaim_limits.cache_bytes as u64
    );
    drop((gen_leases, reclaimer));
    assert_eq!(
        (
            reclaim_budget.stats().used_bytes,
            reclaim_budget.stats().cache_bytes
        ),
        (0, 0)
    );
}

#[test]
fn control_class_reserves_headroom_when_general_budget_is_exhausted() {
    let limits = Limits::default();
    let budget = Budget::new(limits.clone()).unwrap();
    let fill = budget.reserve(limits.memory_bytes, Class::General).unwrap();
    assert!(budget.reserve(1, Class::General).is_err());

    let ctrl = budget.reserve(16 * 1024 * 1024, Class::Control).unwrap();
    assert_eq!(ctrl.bytes(), 16 * 1024 * 1024);
    assert_eq!(budget.stats().used_bytes, limits.memory_bytes);
    drop(ctrl);
    drop(fill);
    assert_eq!(budget.stats().used_bytes, 0);
}

#[test]
fn auto_sizing_policy_covers_cgroup_floor_clamp_and_host_ceiling() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let sys = |cg: Option<u64>, host: Option<u64>| SystemMemory::from_parts(host, host, cg, None);

    let c512 = sys(Some(512 * MIB), Some(32 * GIB));
    assert_eq!(
        Limits::auto_budget_bytes(c512),
        ((512 * MIB * 65 / 100) as usize) & !4095
    );
    Limits::from_system_memory(c512).validate().unwrap();
    assert!(
        Limits::auto_budget_bytes(sys(Some(4 * GIB), Some(64 * GIB))) > MAX_AUTO_HOST_MEMORY_BYTES
    );
    for (cg, host, expected) in [
        (
            Some(64 * GIB),
            Some(GIB),
            ((GIB * 65 / 100) as usize) & !4095,
        ),
        (Some(24 * MIB), Some(16 * GIB), MIN_AUTO_MEMORY_BYTES),
        (Some(2 * MIB), Some(16 * GIB), Limits::min_memory_bytes()),
        (None, Some(32 * GIB), MAX_AUTO_HOST_MEMORY_BYTES),
        (None, Some(4 * GIB), GIB as usize),
        (None, Some(64 * MIB), MIN_AUTO_MEMORY_BYTES),
        (None, None, MIN_AUTO_MEMORY_BYTES),
    ] {
        assert_eq!(Limits::auto_budget_bytes(sys(cg, host)), expected);
    }
    let b16 = Limits::auto_budget_bytes(sys(Some(16 * MIB), Some(16 * GIB)));
    assert!(b16 < MIN_AUTO_MEMORY_BYTES && b16 >= Limits::min_memory_bytes());

    let detected = Limits::detect_system_memory();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(detected.host_available_bytes.is_some());
    let _ = detected;
    let limits = Limits::from_system();
    limits.validate().unwrap();
    assert!(limits.memory_bytes >= Limits::min_memory_bytes());
}

#[test]
fn with_shared_budget_shares_state_enforces_single_ceiling_and_rejects_mismatch() {
    let limits = Limits::for_memory_budget(24 * 1024 * 1024).unwrap();
    let shared = Arc::new(MemoryBudget::new(limits.clone()).unwrap());

    let (b1, b2) = with_shared_budget(&shared, || {
        (
            MemoryBudget::new(limits.clone()).unwrap(),
            MemoryBudget::new(limits.clone()).unwrap(),
        )
    });
    assert!(shared.ptr_eq(&b1));
    assert!(b1.ptr_eq(&b2));

    let lease_a = b1.reserve(16 * 1024 * 1024, Class::General).unwrap();
    assert!(shared.owns(&lease_a));
    assert!(b2.owns(&lease_a));
    assert_eq!(shared.stats().used_bytes, 16 * 1024 * 1024);
    assert!(b2.reserve(12 * 1024 * 1024, Class::General).is_err());

    let other_limits = Limits::for_memory_budget(32 * 1024 * 1024).unwrap();
    let mismatch = with_shared_budget(&shared, || MemoryBudget::new(other_limits));
    assert!(matches!(mismatch, Err(Error::InvalidArgument(_))));

    drop(lease_a);
    assert_eq!(shared.stats().used_bytes, 0);
}

#[test]
fn memory_lease_split_transfers_charge_without_double_counting_or_leak() {
    let limits = Limits::for_memory_budget(16 * 1024 * 1024).unwrap();
    let budget = MemoryBudget::new(limits).unwrap();

    let mut parent = budget.reserve(100_000, Class::General).unwrap();
    assert_eq!(budget.stats().used_bytes, 100_000);

    let child_a = parent.split(40_000);
    assert_eq!((parent.bytes(), child_a.bytes()), (60_000, 40_000));
    assert_eq!(budget.stats().used_bytes, 100_000);

    let child_zero = parent.split(0);
    assert_eq!((parent.bytes(), child_zero.bytes()), (60_000, 0));
    drop(child_zero);
    assert_eq!(budget.stats().used_bytes, 100_000);

    drop(parent);
    assert_eq!(budget.stats().used_bytes, 40_000);

    drop(child_a);
    assert_eq!(budget.stats().used_bytes, 0);
}
