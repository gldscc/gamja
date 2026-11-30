#![forbid(unsafe_code)]

use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use super::*;
use crate::{
    Error, Limits, MIN_AUTO_MEMORY_BYTES,
    budget::{Budget, Class},
    device::Group,
    page::PageRead,
    tree::Tree,
};

fn build_multilevel_tree(
    group: &mut Group,
    key_count: usize,
    value_len: usize,
) -> (Address, Vec<Address>, Vec<Address>) {
    let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..key_count)
        .map(|i| {
            let key = format!("k/{i:08}").into_bytes();
            let val = vec![(i % 251) as u8; value_len];
            (key, val)
        })
        .collect();
    let tree = Tree::bulk_load(group, rows.into_iter().map(Ok)).unwrap();
    let root = tree.root().unwrap();
    group.commit(Some(root)).unwrap();

    let reader = group.snapshot_reader().unwrap();
    let mut branches = Vec::new();
    let mut leaves = Vec::new();
    tree.visit_pages(&reader, |addr| {
        let verified = reader.read_verified_page(addr)?;
        let header = verified.header();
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
    // 1. Power-of-two sharded geometry respects budget across tiny, 20 MiB auto-floor, and 1 GiB limits.
    assert_eq!(plan_geometry(0).shards, 0);
    assert_eq!(plan_geometry(PAGE_BYTES).shards, 0);
    let tiny_bytes = Cache::exact_cache_bytes_for_slots(4);
    let tiny = plan_geometry(tiny_bytes);
    assert_eq!((tiny.shards, tiny.slots_per_shard), (1, 4));
    for budget_bytes in [MIN_AUTO_MEMORY_BYTES, 1024 * 1024 * 1024] {
        let limits = Limits::for_memory_budget(budget_bytes).unwrap();
        let geo = plan_geometry(limits.cache_bytes);
        assert_eq!(geo.shards, 64);
        assert!(
            geo.metadata_bytes + geo.shards * geo.slots_per_shard * ENTRY_BYTES
                <= limits.cache_bytes
        );
    }

    // 2. Cache hits still validate committed bounds, reject retired/reused generations (raw + proof ABA), and keep concurrent published entries.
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
        assert_eq!(crate::tree::codec::checksum_checks() - before_checks, 1);
        assert_eq!(cache.page_reads(), 1);
        assert!(matches!(
            cache.read(&before_append, &budget, old),
            Err(Error::Corruption(_))
        ));
        let stale = Address {
            generation: old.generation + 1,
            ..old
        };
        assert!(matches!(
            cache.read(&current, &budget, stale),
            Err(Error::Corruption(_))
        ));

        // Concurrent fill preserves the already published Arc<CachedPage>.
        let hash = address_hash(old);
        let shard_idx = (hash as usize) & cache.shard_mask;
        let fresh = group.append_page(&[7; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        let fresh_reader = group.snapshot_reader().unwrap();
        let fhash = address_hash(fresh);
        let fshard = (fhash as usize) & cache.shard_mask;
        let published = cache
            .read_with(&fresh_reader, &budget, fresh, |_| {
                assert_eq!(cache.read(&fresh_reader, &budget, fresh)?, [7; PAGE_BYTES]);
                Ok(cache.shards[fshard].lock.read().get(fresh, fhash).unwrap())
            })
            .unwrap();
        let stored = cache.shards[fshard].lock.read().get(fresh, fhash).unwrap();
        assert!(Arc::ptr_eq(&stored, &published));
        assert!(cache.shards[shard_idx].lock.read().get(old, hash).is_some());

        drop((before_append, current, fresh_reader, published, stored));
        assert!(group.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
        let reused = Tree::empty()
            .insert(&mut group, b"new", b"correct")
            .unwrap()
            .root()
            .unwrap();
        assert_eq!((old.segment, old.offset), (reused.segment, reused.offset));
        assert_ne!(old.generation, reused.generation);
        group.commit(None).unwrap();
        let current = group.snapshot_reader().unwrap();
        assert!(cache.read_verified(&current, &budget, old).is_err());
        assert_eq!(crate::tree::codec::checksum_checks() - before_checks, 1);
        let page = cache.read_verified(&current, &budget, reused).unwrap();
        assert_eq!(page.bytes(), &group.read_page(reused).unwrap());
        assert_eq!(crate::tree::codec::checksum_checks() - before_checks, 2);
    }

    // 3. Eviction preserves external pins within budget, ghost ring promotes re-accessed Small evictions to Main, and tight cache keeps Branches resident.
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
        assert_eq!(
            cache.read(&reader, &budget, addrs[2]).unwrap(),
            [3; PAGE_BYTES]
        );
        assert_eq!(pinned.page.bytes(), &[2; PAGE_BYTES]);
        assert!(budget.stats().cache_bytes <= one_slot);
        drop(pinned);
        assert_eq!(budget.stats().cache_bytes, charged - ENTRY_BYTES);

        // Ghost ring admits re-accessed Small eviction straight into Main.
        let ten_slots = Cache::exact_cache_bytes_for_slots(10);
        let gbudget = Budget::new(Limits {
            cache_bytes: ten_slots,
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

    // Tight cache keeps B+Tree branches resident in Main across heavy cold leaf churn.
    let dir = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(dir.path().join("branch-prio"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    assert!(!branches.is_empty() && leaves.len() >= 80);
    let reader = group.snapshot_reader().unwrap();
    let tiny_slots = (branches.len() + 6).max(10);
    let tiny_budget = Budget::new(Limits {
        cache_bytes: Cache::exact_cache_bytes_for_slots(tiny_slots),
        ..Limits::default()
    })
    .unwrap();
    let tiny_cache = Cache::new(&tiny_budget).unwrap();
    for &b in &branches {
        tiny_cache.read_verified(&reader, &tiny_budget, b).unwrap();
    }
    assert_eq!(tiny_cache.counts().small, 0);
    assert_eq!(tiny_cache.counts().branches, branches.len());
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
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("bad-page"), 32 << 20).unwrap();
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
    assert_eq!(crate::tree::codec::checksum_checks() - before, 2);
    assert_eq!(cache.page_reads(), 2);
    assert_eq!(cache.counts().total, 0);
    cache.read(&reader, &budget, address).unwrap();
    assert_eq!(cache.counts().total, 1);
    assert!(cache.peek_verified(address).is_none());
    assert!(cache.read_verified(&reader, &budget, address).is_err());
    assert_eq!(cache.counts().total, 0);
    assert!(budget.stats().cache_bytes <= Limits::default().cache_bytes);
}

#[test]
fn scan_resistance_preserves_branches_and_hot_leaves_across_10x_cold_scan() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("scan-resist"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 8_000, 200);
    assert!(branches.len() >= 3 && leaves.len() >= 400);

    let reader = group.snapshot_reader().unwrap();
    let cache_slots = 32usize;
    let cache_bytes = Cache::exact_cache_bytes_for_slots(cache_slots);
    let budget = Budget::new(Limits {
        cache_bytes,
        ..Limits::default()
    })
    .unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.capacity_pages(), cache_slots);

    let hot_leaves = &leaves[..10];
    let cold_leaves = &leaves[10..];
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

    let mut branch_hits = 0usize;
    for &b in &branches {
        let before = cache.page_reads();
        cache.read_verified(&reader, &budget, b).unwrap();
        if cache.page_reads() == before {
            branch_hits += 1;
        }
    }
    let mut leaf_hits = 0usize;
    for &l in hot_leaves {
        let before = cache.page_reads();
        cache.read_verified(&reader, &budget, l).unwrap();
        if cache.page_reads() == before {
            leaf_hits += 1;
        }
    }
    let hit_rate_pct =
        ((branch_hits + leaf_hits) as f64 / (branches.len() + hot_leaves.len()) as f64) * 100.0;
    assert_eq!(branch_hits, branches.len());
    assert!(hit_rate_pct >= 90.0);
    assert!(budget.stats().cache_bytes <= cache_bytes);
}

#[test]
fn elastic_pressure_reclaim_orders_small_then_main_then_branch_without_oom() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("reclaim-order"), 64 << 20).unwrap();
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

    let base_fill = limits.memory_bytes - budget.stats().used_bytes;
    let _base_general = budget.reserve(base_fill, Class::General).unwrap();

    // Stage 1: Small reclaimed first.
    let stage1 = budget.reserve(3 * ENTRY_BYTES, Class::General).unwrap();
    let c1 = cache.counts();
    assert_eq!((c1.small, c1.main, c1.branches), (0, 6, 2));

    // Stage 2: Main Regular leaves reclaimed before Branches.
    let stage2 = budget.reserve(4 * ENTRY_BYTES, Class::General).unwrap();
    let c2 = cache.counts();
    assert_eq!((c2.small, c2.regulars, c2.branches), (0, 0, 2));

    // Stage 3: Branches reclaimed as last resort.
    let stage3 = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    let c3 = cache.counts();
    assert_eq!((c3.total, c3.branches), (0, 0));
    assert!(budget.stats().used_bytes <= limits.memory_bytes);
    assert!(matches!(
        budget.reserve(ENTRY_BYTES, Class::General),
        Err(Error::ResourceExhausted(_))
    ));
    drop((stage3, stage2, stage1));
}

#[test]
fn pinned_pages_are_never_evicted_during_reclaim_and_leases_stay_exact() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("reclaim-pin"), 32 << 20).unwrap();
    let p1 = group.append_page(&[1; PAGE_BYTES]).unwrap();
    let p2 = group.append_page(&[2; PAGE_BYTES]).unwrap();
    let p3 = group.append_page(&[3; PAGE_BYTES]).unwrap();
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
    let filler = limits.memory_bytes - budget.stats().used_bytes;
    let _fill = budget.reserve(filler, Class::General).unwrap();

    let reclaimed = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(cache.counts().total, 1);
    assert_eq!(budget.stats().cache_bytes, meta_bytes + ENTRY_BYTES);
    assert!(matches!(
        budget.reserve(ENTRY_BYTES, Class::General),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(pinned_p3.page.bytes(), &[3; PAGE_BYTES]);

    drop(pinned_p3);
    let last = budget.reserve(ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(cache.counts().total, 0);
    assert_eq!(budget.stats().cache_bytes, meta_bytes);
    drop((last, reclaimed, _fill));
    assert_eq!(budget.stats().used_bytes, meta_bytes);
}

#[test]
fn multithreaded_reads_and_elastic_reclaim_stress_is_deadlock_free() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("mt-stress"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    let reader = Arc::new(group.snapshot_reader().unwrap());

    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let budget = Arc::new(Budget::new(limits.clone()).unwrap());
    let cache = Cache::new(&budget).unwrap();
    let baseline_cache = budget.stats().cache_bytes;

    let all_pages: Arc<Vec<Address>> =
        Arc::new(branches.iter().chain(leaves.iter()).copied().collect());
    let stop = Arc::new(AtomicBool::new(false));
    let reader_threads = 6usize;
    let pressure_threads = 4usize;
    let barrier = Arc::new(Barrier::new(reader_threads + pressure_threads));

    let mut handles = Vec::new();
    for tid in 0..reader_threads {
        let reader = reader.clone();
        let budget = budget.clone();
        let cache = cache.clone();
        let pages = all_pages.clone();
        let barrier = barrier.clone();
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
                    let verified = cache.read_verified(&reader, &budget, addr).unwrap();
                    assert_eq!(&verified.bytes()[..8], b"GAMJAT02");
                }
                let stats = budget.stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
            }
        }));
    }

    for tid in 0..pressure_threads {
        let budget = budget.clone();
        let barrier = barrier.clone();
        let stop = stop.clone();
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
                    drop(lease);
                }
                let stats = budget.stats();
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

    cache.clear();
    let final_stats = budget.stats();
    assert_eq!(final_stats.used_bytes, baseline_cache);
    assert_eq!(final_stats.cache_bytes, baseline_cache);
}

#[test]
fn l1_branch_cache_hits_validate_read_and_bypass_shard_lock() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("l1-hit"), 64 << 20).unwrap();
    let before_tree = group.snapshot_reader().unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    assert!(!branches.is_empty() && !leaves.is_empty());

    let reader = group.snapshot_reader().unwrap();
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let branch = branches[0];
    let leaf = leaves[0];

    // 1. Cold miss on branch populates both L2 shard and thread-local L1.
    let v1 = cache.read_verified(&reader, &budget, branch).unwrap();
    assert_eq!(cache.page_reads(), 1);
    assert_eq!(cache.telemetry().misses_total, 1);
    assert_eq!(cache.telemetry().hits_total, 0);

    // 2. Subsequent read hits L1 WITHOUT acquiring shard RwLock (prove by holding shard write lock!).
    let b_shard = (address_hash(branch) as usize) & cache.shard_mask;
    {
        let _write_guard = cache.shards[b_shard].lock.write();
        let v2 = cache.read_verified(&reader, &budget, branch).unwrap();
        assert_eq!(v2.bytes(), v1.bytes());
        assert_eq!(cache.read(&reader, &budget, branch).unwrap(), *v1.bytes());
    }
    assert_eq!(cache.page_reads(), 1);
    assert_eq!(cache.telemetry().hits_total, 2);

    // 3. L1 hit MUST still invoke `reader.validate_read` and reject out-of-bounds / stale generations.
    assert!(matches!(
        cache.read_verified(&before_tree, &budget, branch),
        Err(Error::Corruption(_))
    ));
    let stale_branch = Address {
        generation: branch.generation + 1,
        ..branch
    };
    assert!(matches!(
        cache.read_verified(&reader, &budget, stale_branch),
        Err(Error::Corruption(_))
    ));

    // 4. Leaf pages do NOT populate L1 (second read still goes through L2 shard lock).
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
    let mut group_a = Group::create_image(dir.path().join("iso-a"), 64 << 20).unwrap();
    let (_root_a, branches_a, leaves_a) = build_multilevel_tree(&mut group_a, 2_000, 200);
    let reader_a = group_a.snapshot_reader().unwrap();

    let mut group_b = Group::create_image(dir.path().join("iso-b"), 64 << 20).unwrap();
    let (_root_b, branches_b, _) = build_multilevel_tree(&mut group_b, 2_000, 1_024);
    let reader_b = group_b.snapshot_reader().unwrap();

    let cache_slots = (branches_a.len() + 6).max(16);
    let cache_bytes = Cache::exact_cache_bytes_for_slots(cache_slots);
    let limits_a = Limits {
        memory_bytes: Limits::min_memory_bytes() + cache_bytes,
        cache_bytes,
        max_result_bytes: Limits::min_memory_bytes(),
        ..Limits::default()
    };
    let budget_a = Budget::new(limits_a.clone()).unwrap();
    let cache_a = Cache::new(&budget_a).unwrap();

    let budget_b = Budget::new(Limits::default()).unwrap();
    let cache_b = Cache::new(&budget_b).unwrap();
    assert_ne!(cache_a.cache_id(), cache_b.cache_id());

    // Populate L1 on `cache_a`, then read on `cache_b`: `cache_b` MUST NOT hit `cache_a`'s L1 entry.
    let branch_a = branches_a[0];
    let branch_b = branches_b[0];
    let expected_a = cache_a
        .read_verified(&reader_a, &budget_a, branch_a)
        .unwrap();
    assert_eq!(cache_a.page_reads(), 1);
    assert!(
        l1_lookup(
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
    assert_eq!(cache_b.page_reads(), 1);
    assert_ne!(expected_a.bytes(), expected_b.bytes());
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

    // 1. `Cache::clear()` increments `clear_epoch` and invalidates thread-local L1.
    let epoch0 = cache_a.clear_epoch();
    cache_a.clear();
    assert!(cache_a.clear_epoch() > epoch0);
    cache_a
        .read_verified(&reader_a, &budget_a, branch_a)
        .unwrap();
    assert_eq!(cache_a.page_reads(), 2);

    // 2. `Reclaimer::reclaim()` evicting `ReclaimTier::Branch` increments `clear_epoch` and invalidates L1.
    let epoch1 = cache_a.clear_epoch();
    for &l in leaves_a.iter().take(2) {
        cache_a.read_verified(&reader_a, &budget_a, l).unwrap();
    }
    let reclaimable = cache_a.counts().total * ENTRY_BYTES;
    assert_eq!(cache_a.counts().branches, 1);
    let fill = limits_a.memory_bytes - budget_a.stats().used_bytes;
    let _hold = budget_a.reserve(fill, Class::General).unwrap();
    let _reclaim_all = budget_a.reserve(reclaimable, Class::General).unwrap();
    assert_eq!(cache_a.counts().branches, 0);
    assert!(cache_a.clear_epoch() > epoch1);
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

    let slots = 32usize;
    let budget = Arc::new(
        Budget::new(Limits {
            cache_bytes: Cache::exact_cache_bytes_for_slots(slots),
            ..Limits::default()
        })
        .unwrap(),
    );
    let cache = Cache::new(&budget).unwrap();
    let pages: Arc<Vec<Address>> =
        Arc::new(branches.iter().chain(leaves.iter()).copied().collect());
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let reader = reader.clone();
        let budget = budget.clone();
        let cache = cache.clone();
        let pages = pages.clone();
        handles.push(thread::spawn(move || {
            for step in 0..200usize {
                let addr = pages[(tid * 17 + step) % pages.len()];
                cache.read_verified(&reader, &budget, addr).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let tel = cache.telemetry();
    assert_eq!(tel.misses_total, cache.page_reads() as u64);
    assert_eq!(tel.hits_total + tel.misses_total, 800);
}
