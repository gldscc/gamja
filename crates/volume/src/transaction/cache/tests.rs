#![forbid(unsafe_code)]

use super::*;
use crate::{
    Error, Limits, MIN_AUTO_MEMORY_BYTES,
    budget::{Budget, Class},
    device::Group,
    page::PageRead,
    tree::Tree,
};
use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

fn build_multilevel_tree(
    group: &mut Group,
    key_count: usize,
    value_len: usize,
) -> (Address, Vec<Address>, Vec<Address>) {
    let rows = (0..key_count).map(|i| {
        Ok((
            format!("k/{i:08}").into_bytes(),
            vec![(i % 251) as u8; value_len],
        ))
    });
    let tree = Tree::bulk_load(group, rows).unwrap();
    let root = tree.root().unwrap();
    group.commit(Some(root)).unwrap();
    let reader = group.snapshot_reader().unwrap();
    let (mut branches, mut leaves) = (Vec::new(), Vec::new());
    tree.visit_pages(&reader, |addr| {
        let header = reader.read_verified_page(addr)?.header();
        if header.kind == crate::tree::codec::BRANCH && header.level > 0 {
            branches.push(addr);
        } else if header.kind == crate::tree::codec::LEAF {
            leaves.push(addr);
        }
        Ok(())
    })
    .unwrap();
    (root, branches, leaves)
}

#[test]
fn cache_geometry_bounds_generation_aba_ghost_ring_and_branch_priority() {
    assert!(plan_geometry(0).shards == 0 && plan_geometry(PAGE_BYTES).shards == 0);
    let tiny = plan_geometry(Cache::exact_cache_bytes_for_slots(4));
    assert_eq!((tiny.shards, tiny.slots_per_shard), (1, 4));
    for budget_bytes in [MIN_AUTO_MEMORY_BYTES, 1 << 30] {
        let limits = Limits::for_memory_budget(budget_bytes).unwrap();
        let geo = plan_geometry(limits.cache_bytes);
        assert!(
            geo.shards == 64
                && geo.metadata_bytes + geo.shards * geo.slots_per_shard * ENTRY_BYTES
                    <= limits.cache_bytes
        );
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(dir.path().join("aba"), 32 << 20).unwrap();
        let before_append = group.snapshot_reader().unwrap();
        let old = Tree::empty()
            .insert(&mut group, b"old", b"value")
            .unwrap()
            .root()
            .unwrap();
        group.commit(None).unwrap();
        let current = group.snapshot_reader().unwrap();
        let budget = Budget::new(Limits::default()).unwrap();
        let cache = Cache::new(&budget).unwrap();

        let before_checks = crate::tree::codec::checksum_checks();
        cache.read_verified(&current, &budget, old).unwrap();
        assert!(
            crate::tree::codec::checksum_checks() - before_checks == 1 && cache.page_reads() == 1
        );
        assert!(matches!(
            cache.read(&before_append, &budget, old),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            cache.read(
                &current,
                &budget,
                Address {
                    generation: old.generation + 1,
                    ..old
                }
            ),
            Err(Error::Corruption(_))
        ));

        let (hash, fresh) = (
            address_hash(old),
            group.append_page(&[7; PAGE_BYTES]).unwrap(),
        );
        let shard_idx = (hash as usize) & cache.shard_mask;
        group.commit(None).unwrap();
        let fresh_reader = group.snapshot_reader().unwrap();
        let (fhash, fshard) = (
            address_hash(fresh),
            (address_hash(fresh) as usize) & cache.shard_mask,
        );
        let published = cache
            .read_with(&fresh_reader, &budget, fresh, |_| {
                assert_eq!(cache.read(&fresh_reader, &budget, fresh)?, [7; PAGE_BYTES]);
                Ok(cache.shards[fshard].lock.read().get(fresh, fhash).unwrap())
            })
            .unwrap();
        let stored = cache.shards[fshard].lock.read().get(fresh, fhash).unwrap();
        assert!(
            Arc::ptr_eq(&stored, &published)
                && cache.shards[shard_idx].lock.read().get(old, hash).is_some()
        );

        drop((before_append, current, fresh_reader, published, stored));
        assert!(group.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
        let reused = Tree::empty()
            .insert(&mut group, b"new", b"correct")
            .unwrap()
            .root()
            .unwrap();
        assert!(
            (old.segment, old.offset) == (reused.segment, reused.offset)
                && old.generation != reused.generation
        );
        group.commit(None).unwrap();
        let current = group.snapshot_reader().unwrap();
        assert!(
            cache.read_verified(&current, &budget, old).is_err()
                && crate::tree::codec::checksum_checks() - before_checks == 1
        );
        let page = cache.read_verified(&current, &budget, reused).unwrap();
        assert!(
            page.bytes() == &group.read_page(reused).unwrap()
                && crate::tree::codec::checksum_checks() - before_checks == 2
        );
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(dir.path().join("s3fifo"), 32 << 20).unwrap();
        let addrs: Vec<_> = (0u8..4)
            .map(|i| group.append_page(&[i + 1; PAGE_BYTES]).unwrap())
            .collect();
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();

        let one_slot = Cache::exact_cache_bytes_for_slots(1);
        let budget = Budget::new(Limits {
            cache_bytes: one_slot,
            ..Limits::default()
        })
        .unwrap();
        let cache = Cache::new(&budget).unwrap();
        assert_eq!((cache.shard_count(), cache.capacity_pages()), (1, 1));
        cache.read(&reader, &budget, addrs[0]).unwrap();
        let charged = budget.stats().cache_bytes;
        cache.read(&reader, &budget, addrs[1]).unwrap();
        let pinned = cache.shards[0]
            .lock
            .read()
            .get(addrs[1], address_hash(addrs[1]))
            .unwrap();
        assert!(
            cache.read(&reader, &budget, addrs[2]).unwrap() == [3; PAGE_BYTES]
                && pinned.page.bytes() == &[2; PAGE_BYTES]
                && budget.stats().cache_bytes <= one_slot
        );
        drop(pinned);
        assert_eq!(budget.stats().cache_bytes, charged - ENTRY_BYTES);

        let gbudget = Budget::new(Limits {
            cache_bytes: Cache::exact_cache_bytes_for_slots(10),
            ..Limits::default()
        })
        .unwrap();
        let gcache = Cache::new(&gbudget).unwrap();
        gcache.read(&reader, &gbudget, addrs[0]).unwrap();
        assert_eq!((gcache.counts().small, gcache.counts().main), (1, 0));
        gcache.read(&reader, &gbudget, addrs[1]).unwrap();
        assert_eq!((gcache.counts().small, gcache.counts().ghost), (1, 1));
        gcache.read(&reader, &gbudget, addrs[0]).unwrap();
        assert_eq!((gcache.counts().main, gcache.counts().ghost), (1, 0));
    }

    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("branch-prio"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    assert!(!branches.is_empty() && leaves.len() >= 80);
    let reader = group.snapshot_reader().unwrap();
    let tiny_budget = Budget::new(Limits {
        cache_bytes: Cache::exact_cache_bytes_for_slots((branches.len() + 6).max(10)),
        ..Limits::default()
    })
    .unwrap();
    let tiny_cache = Cache::new(&tiny_budget).unwrap();
    for &b in &branches {
        tiny_cache.read_verified(&reader, &tiny_budget, b).unwrap();
    }
    assert_eq!(
        (tiny_cache.counts().small, tiny_cache.counts().branches),
        (0, branches.len())
    );
    for &l in &leaves {
        tiny_cache.read_verified(&reader, &tiny_budget, l).unwrap();
    }
    let reads_before = tiny_cache.page_reads();
    for &b in &branches {
        tiny_cache.read_verified(&reader, &tiny_budget, b).unwrap();
    }
    assert_eq!(tiny_cache.page_reads(), reads_before);
}

#[test]
fn checksum_failures_never_insert_proofs_and_evict_unverified_cached_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("bad-page"), 32 << 20).unwrap();
    let tree = Tree::empty().insert(&mut group, b"key", b"value").unwrap();
    let mut bad = group.read_page(tree.root().unwrap()).unwrap();
    bad[100] ^= 1;
    let address = group.append_page(&bad).unwrap();
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let before = crate::tree::codec::checksum_checks();
    for _ in 0..2 {
        assert!(cache.read_verified(&reader, &budget, address).is_err());
    }
    assert_eq!(
        (
            crate::tree::codec::checksum_checks() - before,
            cache.page_reads(),
            cache.counts().total
        ),
        (2, 2, 0)
    );
    cache.read(&reader, &budget, address).unwrap();
    assert!(
        cache.counts().total == 1
            && cache.peek_verified(address).is_none()
            && cache.read_verified(&reader, &budget, address).is_err()
    );
    assert!(
        cache.counts().total == 0 && budget.stats().cache_bytes <= Limits::default().cache_bytes
    );
}

#[test]
fn scan_resistance_preserves_branches_and_hot_leaves_across_10x_cold_scan() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("scan-resist"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 8_000, 200);
    assert!(branches.len() >= 3 && leaves.len() >= 400);
    let reader = group.snapshot_reader().unwrap();
    let cache_slots = 32usize;
    let budget = Budget::new(Limits {
        cache_bytes: Cache::exact_cache_bytes_for_slots(cache_slots),
        ..Limits::default()
    })
    .unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.capacity_pages(), cache_slots);

    let (hot_leaves, cold_leaves) = (&leaves[..10], &leaves[10..]);
    assert!(cold_leaves.len() >= cache_slots * 10);
    for &b in &branches {
        cache.read_verified(&reader, &budget, b).unwrap();
    }
    for &l in hot_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    for &c in &cold_leaves[..8] {
        cache.read_verified(&reader, &budget, c).unwrap();
    }
    for &b in &branches {
        cache.read_verified(&reader, &budget, b).unwrap();
    }
    for &l in hot_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    for &c in &cold_leaves[..cache_slots * 10] {
        cache.read_verified(&reader, &budget, c).unwrap();
    }

    let count_hits = |addrs: &[Address]| {
        addrs
            .iter()
            .filter(|&&a| {
                let before = cache.page_reads();
                cache.read_verified(&reader, &budget, a).unwrap();
                cache.page_reads() == before
            })
            .count()
    };
    let (branch_hits, leaf_hits) = (count_hits(&branches), count_hits(hot_leaves));
    let hit_rate_pct =
        ((branch_hits + leaf_hits) as f64 / (branches.len() + hot_leaves.len()) as f64) * 100.0;
    assert!(
        branch_hits == branches.len()
            && hit_rate_pct >= 90.0
            && budget.stats().cache_bytes <= Cache::exact_cache_bytes_for_slots(cache_slots)
    );
}

#[test]
fn elastic_pressure_reclaim_orders_small_then_main_then_branch_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("reclaim-order"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 5_000, 200);
    assert!(branches.len() >= 2 && leaves.len() >= 30);
    let reader = group.snapshot_reader().unwrap();

    let cache_bytes = Cache::exact_cache_bytes_for_slots(30);
    let limits = Limits {
        memory_bytes: Limits::min_memory_bytes() + cache_bytes,
        cache_bytes,
        max_result_bytes: Limits::min_memory_bytes(),
        ..Limits::default()
    };
    let budget = Budget::new(limits.clone()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.shard_count(), 1);
    for &b in &branches[..2] {
        cache.read_verified(&reader, &budget, b).unwrap();
    }
    for &l in &leaves[..4] {
        cache.read_verified(&reader, &budget, l).unwrap();
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    for &l in &leaves[4..7] {
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    let c0 = cache.counts();
    assert_eq!((c0.branches, c0.small, c0.main), (2, 3, 6));

    let _base_general = budget
        .reserve(
            limits.memory_bytes - budget.stats().used_bytes,
            Class::General,
        )
        .unwrap();
    let stage1 = budget.reserve(3 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(
        (
            cache.counts().small,
            cache.counts().main,
            cache.counts().branches
        ),
        (0, 6, 2)
    );
    let stage2 = budget.reserve(4 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(
        (
            cache.counts().small,
            cache.counts().regulars,
            cache.counts().branches
        ),
        (0, 0, 2)
    );
    let stage3 = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!((cache.counts().total, cache.counts().branches), (0, 0));
    assert!(
        budget.stats().used_bytes <= limits.memory_bytes
            && matches!(
                budget.reserve(ENTRY_BYTES, Class::General),
                Err(Error::ResourceExhausted(_))
            )
    );
    drop((stage3, stage2, stage1));
}

#[test]
fn pinned_pages_are_never_evicted_during_reclaim_and_leases_stay_exact() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("reclaim-pin"), 32 << 20).unwrap();
    let [p1, p2, p3] = [1, 2, 3].map(|v| group.append_page(&[v; PAGE_BYTES]).unwrap());
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();

    let cache_bytes = Cache::exact_cache_bytes_for_slots(10);
    let limits = Limits {
        memory_bytes: Limits::min_memory_bytes() + cache_bytes,
        cache_bytes,
        max_result_bytes: Limits::min_memory_bytes(),
        ..Limits::default()
    };
    let budget = Budget::new(limits.clone()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let meta_bytes = budget.stats().cache_bytes;
    for p in [p1, p1, p2, p2, p3] {
        cache.read(&reader, &budget, p).unwrap();
    }
    assert_eq!(budget.stats().cache_bytes, meta_bytes + 3 * ENTRY_BYTES);

    let pinned_p3 = cache.shards[0]
        .lock
        .read()
        .get(p3, address_hash(p3))
        .unwrap();
    let _fill = budget
        .reserve(
            limits.memory_bytes - budget.stats().used_bytes,
            Class::General,
        )
        .unwrap();
    let reclaimed = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(
        (cache.counts().total, budget.stats().cache_bytes),
        (1, meta_bytes + ENTRY_BYTES)
    );
    assert!(
        matches!(
            budget.reserve(ENTRY_BYTES, Class::General),
            Err(Error::ResourceExhausted(_))
        ) && pinned_p3.page.bytes() == &[3; PAGE_BYTES]
    );
    drop(pinned_p3);
    let last = budget.reserve(ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(
        (cache.counts().total, budget.stats().cache_bytes),
        (0, meta_bytes)
    );
    drop((last, reclaimed, _fill));
    assert_eq!(budget.stats().used_bytes, meta_bytes);
}

#[test]
fn multithreaded_reads_and_elastic_reclaim_stress_is_deadlock_free() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("mt-stress"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    let reader = Arc::new(group.snapshot_reader().unwrap());
    let limits = Limits::for_memory_budget(4 << 20).unwrap();
    let budget = Arc::new(Budget::new(limits.clone()).unwrap());
    let cache = Cache::new(&budget).unwrap();
    let baseline_cache = budget.stats().cache_bytes;

    let all_pages: Arc<Vec<Address>> =
        Arc::new(branches.iter().chain(leaves.iter()).copied().collect());
    let stop = Arc::new(AtomicBool::new(false));
    let (reader_threads, pressure_threads) = (6usize, 4usize);
    let barrier = Arc::new(Barrier::new(reader_threads + pressure_threads));
    let mut handles = Vec::new();
    for tid in 0..reader_threads {
        let (reader, budget, cache, pages, barrier, lim) = (
            reader.clone(),
            budget.clone(),
            cache.clone(),
            all_pages.clone(),
            barrier.clone(),
            limits.clone(),
        );
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut state = (tid as u64)
                .wrapping_add(1)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
            for step in 0..1_200usize {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let addr = pages[(state as usize) % pages.len()];
                if step % 5 == 0 {
                    let _ = cache.peek_verified(addr);
                } else {
                    assert_eq!(
                        &cache.read_verified(&reader, &budget, addr).unwrap().bytes()[..8],
                        b"GAMJAT02"
                    );
                }
                let s = budget.stats();
                assert!(s.used_bytes <= lim.memory_bytes && s.cache_bytes <= lim.cache_bytes);
            }
        }));
    }
    for tid in 0..pressure_threads {
        let (budget, barrier, stop, lim) = (
            budget.clone(),
            barrier.clone(),
            stop.clone(),
            limits.clone(),
        );
        handles.push(thread::spawn(move || {
            barrier.wait();
            let chunk = 512 * 1024 + tid * 64 * 1024;
            for _ in 0..400usize {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut lease) = budget.reserve(chunk, Class::General) {
                    let _ = lease.resize(chunk + 128 * 1024);
                    thread::yield_now();
                }
                let s = budget.stats();
                assert!(s.used_bytes <= lim.memory_bytes && s.cache_bytes <= lim.cache_bytes);
            }
        }));
    }
    for (idx, h) in handles.into_iter().enumerate() {
        h.join().unwrap();
        if idx + 1 == reader_threads {
            stop.store(true, Ordering::Relaxed);
        }
    }
    cache.clear();
    assert_eq!(
        (budget.stats().used_bytes, budget.stats().cache_bytes),
        (baseline_cache, baseline_cache)
    );
}

#[test]
fn l1_branch_cache_hits_validate_read_and_bypass_shard_lock() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("l1-hit"), 64 << 20).unwrap();
    let before_tree = group.snapshot_reader().unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    let reader = group.snapshot_reader().unwrap();
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let (branch, leaf) = (branches[0], leaves[0]);

    let v1 = cache.read_verified(&reader, &budget, branch).unwrap();
    assert_eq!(
        (
            cache.page_reads(),
            cache.telemetry().misses_total,
            cache.telemetry().hits_total
        ),
        (1, 1, 0)
    );
    {
        let _wg = cache.shards[(address_hash(branch) as usize) & cache.shard_mask]
            .lock
            .write();
        assert_eq!(
            cache
                .read_verified(&reader, &budget, branch)
                .unwrap()
                .bytes(),
            v1.bytes()
        );
        assert_eq!(cache.read(&reader, &budget, branch).unwrap(), *v1.bytes());
    }
    assert_eq!((cache.page_reads(), cache.telemetry().hits_total), (1, 2));
    assert!(matches!(
        cache.read_verified(&before_tree, &budget, branch),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        cache.read_verified(
            &reader,
            &budget,
            Address {
                generation: branch.generation + 1,
                ..branch
            }
        ),
        Err(Error::Corruption(_))
    ));

    cache.read_verified(&reader, &budget, leaf).unwrap();
    assert!(
        l1_lookup(
            cache.cache_id(),
            cache.clear_epoch(),
            leaf,
            address_hash(leaf)
        )
        .is_none()
    );
    cache.read_verified(&reader, &budget, leaf).unwrap();
    assert_eq!(cache.telemetry().hits_total, 3);
}

#[test]
fn l1_branch_cache_clear_epoch_invalidation_and_cache_id_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut group_a, mut group_b) = (
        Group::create_image(dir.path().join("iso-a"), 64 << 20).unwrap(),
        Group::create_image(dir.path().join("iso-b"), 64 << 20).unwrap(),
    );
    let ((_ra, branches_a, leaves_a), (_rb, branches_b, _)) = (
        build_multilevel_tree(&mut group_a, 2_000, 200),
        build_multilevel_tree(&mut group_b, 2_000, 1_024),
    );
    let (reader_a, reader_b) = (
        group_a.snapshot_reader().unwrap(),
        group_b.snapshot_reader().unwrap(),
    );

    let cache_bytes = Cache::exact_cache_bytes_for_slots((branches_a.len() + 6).max(16));
    let limits_a = Limits {
        memory_bytes: Limits::min_memory_bytes() + cache_bytes,
        cache_bytes,
        max_result_bytes: Limits::min_memory_bytes(),
        ..Limits::default()
    };
    let (budget_a, budget_b) = (
        Budget::new(limits_a.clone()).unwrap(),
        Budget::new(Limits::default()).unwrap(),
    );
    let (cache_a, cache_b) = (
        Cache::new(&budget_a).unwrap(),
        Cache::new(&budget_b).unwrap(),
    );
    assert_ne!(cache_a.cache_id(), cache_b.cache_id());

    let (branch_a, branch_b) = (branches_a[0], branches_b[0]);
    let expected_a = cache_a
        .read_verified(&reader_a, &budget_a, branch_a)
        .unwrap();
    assert!(
        cache_a.page_reads() == 1
            && l1_lookup(
                cache_b.cache_id(),
                cache_b.clear_epoch(),
                branch_a,
                address_hash(branch_a)
            )
            .is_none()
    );
    let expected_b = cache_b
        .read_verified(&reader_b, &budget_b, branch_b)
        .unwrap();
    assert!(cache_b.page_reads() == 1 && expected_a.bytes() != expected_b.bytes());
    assert_eq!(
        cache_a
            .read_verified(&reader_a, &budget_a, branch_a)
            .unwrap()
            .bytes(),
        expected_a.bytes()
    );
    assert_eq!(
        cache_b
            .read_verified(&reader_b, &budget_b, branch_b)
            .unwrap()
            .bytes(),
        expected_b.bytes()
    );

    let epoch0 = cache_a.clear_epoch();
    cache_a.clear();
    assert!(cache_a.clear_epoch() > epoch0);
    cache_a
        .read_verified(&reader_a, &budget_a, branch_a)
        .unwrap();
    assert_eq!(cache_a.page_reads(), 2);

    let epoch1 = cache_a.clear_epoch();
    for &l in leaves_a.iter().take(2) {
        cache_a.read_verified(&reader_a, &budget_a, l).unwrap();
    }
    let reclaimable = cache_a.counts().total * ENTRY_BYTES;
    assert_eq!(cache_a.counts().branches, 1);
    let _hold = budget_a
        .reserve(
            limits_a.memory_bytes - budget_a.stats().used_bytes,
            Class::General,
        )
        .unwrap();
    let _reclaim_all = budget_a.reserve(reclaimable, Class::General).unwrap();
    assert!(cache_a.counts().branches == 0 && cache_a.clear_epoch() > epoch1);
    drop((_reclaim_all, _hold));
    let reads_before = cache_a.page_reads();
    cache_a
        .read_verified(&reader_a, &budget_a, branch_a)
        .unwrap();
    assert_eq!(cache_a.page_reads(), reads_before + 1);
}

#[test]
fn distributed_shard_counters_aggregate_telemetry_accurately() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("dist-tel"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    let reader = Arc::new(group.snapshot_reader().unwrap());
    let budget = Arc::new(
        Budget::new(Limits {
            cache_bytes: Cache::exact_cache_bytes_for_slots(32),
            ..Limits::default()
        })
        .unwrap(),
    );
    let cache = Cache::new(&budget).unwrap();
    let pages: Arc<Vec<Address>> =
        Arc::new(branches.iter().chain(leaves.iter()).copied().collect());
    let handles: Vec<_> = (0..4usize)
        .map(|tid| {
            let (r, b, c, p) = (reader.clone(), budget.clone(), cache.clone(), pages.clone());
            thread::spawn(move || {
                for step in 0..200usize {
                    c.read_verified(&r, &b, p[(tid * 17 + step) % p.len()])
                        .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let tel = cache.telemetry();
    assert_eq!(
        (tel.misses_total, tel.hits_total + tel.misses_total),
        (cache.page_reads() as u64, 800)
    );
}
