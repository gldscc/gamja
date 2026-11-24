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
    Error, Limits, MIN_AUTO_MEMORY_BYTES, Store,
    budget::{Budget, Class},
    device::Group,
    page::PageRead,
    tree::Tree,
};

/// Build a valid multi-level B+Tree in `group` and return `(root, branch_addrs, leaf_addrs)`.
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

    // Walk the committed tree via `Tree::visit_pages` to classify Branch and Leaf addresses.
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
fn cache_geometry_scales_power_of_two_shards_and_respects_budget() {
    assert_eq!(plan_geometry(0).shards, 0);
    assert_eq!(plan_geometry(PAGE_BYTES).shards, 0);

    // Tiny caches (< 16 slots) use 1 shard.
    let tiny_bytes = Cache::exact_cache_bytes_for_slots(4);
    let tiny = plan_geometry(tiny_bytes);
    assert_eq!(tiny.shards, 1);
    assert_eq!(tiny.slots_per_shard, 4);
    assert!(tiny.metadata_bytes + tiny.shards * tiny.slots_per_shard * ENTRY_BYTES <= tiny_bytes);

    // 20 MiB auto-floor -> 12 MiB cache -> 64 shards.
    let floor_limits = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
    let floor_geo = plan_geometry(floor_limits.cache_bytes);
    assert_eq!(floor_geo.shards, 64);
    assert!(floor_geo.shards.is_power_of_two());
    assert!(floor_geo.slots_per_shard >= 16);
    assert!(
        floor_geo.metadata_bytes + floor_geo.shards * floor_geo.slots_per_shard * ENTRY_BYTES
            <= floor_limits.cache_bytes
    );

    // 1 GiB budget -> 64 shards.
    let gib_limits = Limits::for_memory_budget(1024 * 1024 * 1024).unwrap();
    let gib_geo = plan_geometry(gib_limits.cache_bytes);
    assert_eq!(gib_geo.shards, 64);
    assert!(
        gib_geo.metadata_bytes + gib_geo.shards * gib_geo.slots_per_shard * ENTRY_BYTES
            <= gib_limits.cache_bytes
    );
}

#[test]
fn cache_hits_still_validate_the_readers_committed_bounds_and_generation() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("pool"), 32 << 20).unwrap();
    let before_append = group.snapshot_reader().unwrap();
    let address = group.append_page(&[7; PAGE_BYTES]).unwrap();
    group.commit(None).unwrap();
    let current = group.snapshot_reader().unwrap();
    assert!(current.committed_page_candidate(address).unwrap());
    assert!(!before_append.committed_page_candidate(address).unwrap());
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(
        cache.read(&current, &budget, address).unwrap(),
        [7; PAGE_BYTES]
    );
    assert_eq!(cache.page_reads(), 1);
    // Exact address hit, but the earlier root has not acknowledged these bytes.
    assert!(matches!(
        cache.read(&before_append, &budget, address),
        Err(Error::Corruption(_))
    ));
    assert_eq!(cache.page_reads(), 1);
    let stale = Address {
        generation: address.generation + 1,
        ..address
    };
    assert!(matches!(
        cache.read(&current, &budget, stale),
        Err(Error::Corruption(_))
    ));
    drop(before_append);
    drop(current);
    // Cached bytes own no read pin: fully drained GC can retire and reuse this extent.
    assert!(group.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
    let reused = group.append_page(&[9; PAGE_BYTES]).unwrap();
    assert_eq!(reused.segment, address.segment);
    assert_eq!(reused.offset, address.offset);
    assert_ne!(reused.generation, address.generation);
    group.commit(None).unwrap();
    let current = group.snapshot_reader().unwrap();
    // Old exact address is still cached; validation must reject its retired generation.
    assert!(matches!(
        current.committed_page_candidate(address),
        Err(Error::Corruption(_))
    ));
    assert!(current.committed_page_candidate(reused).unwrap());
    assert!(matches!(
        cache.read(&current, &budget, address),
        Err(Error::Corruption(_))
    ));
    assert_eq!(cache.page_reads(), 2); // The deliberately incorrect generation above missed.
    assert_eq!(
        cache.read(&current, &budget, reused).unwrap(),
        [9; PAGE_BYTES]
    );
}

#[test]
fn concurrent_fill_keeps_the_already_published_page() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("cache-race"), 32 << 20).unwrap();
    let address = group.append_page(&[7; PAGE_BYTES]).unwrap();
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let hash = address_hash(address);
    let shard_idx = (hash as usize) & cache.shard_mask;
    let published = cache
        .read_with(&reader, &budget, address, |_| {
            // Nested read fills the shard while the outer miss owns its result.
            assert_eq!(cache.read(&reader, &budget, address)?, [7; PAGE_BYTES]);
            Ok(cache.shards[shard_idx]
                .lock()
                .unwrap()
                .get(address, hash)
                .unwrap())
        })
        .unwrap();
    let current = cache.shards[shard_idx]
        .lock()
        .unwrap()
        .get(address, hash)
        .unwrap();
    assert!(Arc::ptr_eq(&current, &published));
}

#[test]
fn eviction_preserves_pinned_page_bytes_and_stays_within_budget() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("cache-pin"), 32 << 20).unwrap();
    let a = group.append_page(&[7; PAGE_BYTES]).unwrap();
    let b = group.append_page(&[8; PAGE_BYTES]).unwrap();
    let c = group.append_page(&[9; PAGE_BYTES]).unwrap();
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();
    let one_slot = Cache::exact_cache_bytes_for_slots(1);
    let budget = Budget::new(Limits {
        cache_bytes: one_slot,
        ..Limits::default()
    })
    .unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.shard_count(), 1);
    assert_eq!(cache.capacity_pages(), 1);

    assert_eq!(cache.read(&reader, &budget, a).unwrap(), [7; PAGE_BYTES]);
    let charged = budget.stats().cache_bytes;
    assert!(charged <= one_slot);

    // Reading b evicts unpinned a and charges the same slot budget.
    assert_eq!(cache.read(&reader, &budget, b).unwrap(), [8; PAGE_BYTES]);
    assert_eq!(budget.stats().cache_bytes, charged);

    // Pin b outside the cache, then read c: b stays valid & charged; cache stays <= cache_bytes.
    let pinned = cache.shards[0]
        .lock()
        .unwrap()
        .get(b, address_hash(b))
        .unwrap();
    assert_eq!(cache.read(&reader, &budget, c).unwrap(), [9; PAGE_BYTES]);
    assert_eq!(pinned.address, b);
    assert_eq!(pinned.page.bytes(), &[8; PAGE_BYTES]);
    assert_eq!(budget.stats().cache_bytes, charged);
    assert!(budget.stats().cache_bytes <= one_slot);

    // Dropping the pinned reference releases its ENTRY_BYTES lease back to Budget.
    drop(pinned);
    assert_eq!(budget.stats().cache_bytes, charged - ENTRY_BYTES);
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
    // Raw PageRead remains available, but it cannot manufacture a checksum proof.
    cache.read(&reader, &budget, address).unwrap();
    assert_eq!(cache.counts().total, 1);
    assert!(cache.peek_verified(address).is_none());
    assert!(cache.read_verified(&reader, &budget, address).is_err());
    assert_eq!(cache.counts().total, 0);
    assert!(budget.stats().cache_bytes <= Limits::default().cache_bytes);
}

#[test]
fn cached_checksum_proof_never_authorizes_a_collected_or_reused_generation() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("proof-aba"), 32 << 20).unwrap();
    let old = Tree::empty()
        .insert(&mut group, b"old", b"value")
        .unwrap()
        .root()
        .unwrap();
    group.commit(None).unwrap();
    let budget = Budget::new(Limits::default()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    let reader = group.snapshot_reader().unwrap();
    let before = crate::tree::codec::checksum_checks();
    cache.read_verified(&reader, &budget, old).unwrap();
    assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
    drop(reader);
    group.collect_segments(|_, _| Ok(())).unwrap();
    let reused = Tree::empty()
        .insert(&mut group, b"new", b"correct")
        .unwrap()
        .root()
        .unwrap();
    assert_eq!((old.segment, old.offset), (reused.segment, reused.offset));
    assert_ne!(old.generation, reused.generation);
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();
    assert!(cache.read_verified(&reader, &budget, old).is_err());
    assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
    let page = cache.read_verified(&reader, &budget, reused).unwrap();
    assert_eq!(page.bytes(), &group.read_page(reused).unwrap());
    assert_eq!(crate::tree::codec::checksum_checks() - before, 2);
}

#[test]
fn scan_resistance_preserves_branches_and_hot_leaves_across_10x_cold_scan() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("scan-resist"), 64 << 20).unwrap();
    // Create a multi-level tree with ~500+ leaves and multiple branch nodes (200-byte values -> ~16 entries/leaf).
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 8_000, 200);
    assert!(
        branches.len() >= 3,
        "expected multi-level branches, got {}",
        branches.len()
    );
    assert!(
        leaves.len() >= 400,
        "expected >= 400 leaves for 10x scan, got {}",
        leaves.len()
    );

    let reader = group.snapshot_reader().unwrap();
    // Single-shard 40-slot S3-FIFO cache (4 Small slots, 36 Main slots) so 400+ cold leaves = 10x cache!
    // Using 15 slots or 32 slots? Let's test a 32-slot sharded cache (2 shards x 16 slots = 32 slots,
    // Small = 1 slot/shard, Main = 15 slots/shard) AND verify a 10x cold scan (>= 320 cold leaves)!
    let cache_slots = 32usize;
    let cache_bytes = Cache::exact_cache_bytes_for_slots(cache_slots);
    let budget = Budget::new(Limits {
        cache_bytes,
        ..Limits::default()
    })
    .unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.capacity_pages(), cache_slots);

    // Select a hot working set that comfortably fits inside Main across shards:
    // all branches + 10 hot leaves.
    let hot_leaf_count = 10usize;
    let hot_leaves = &leaves[..hot_leaf_count];
    let cold_leaves = &leaves[hot_leaf_count..];
    assert!(
        cold_leaves.len() >= cache_slots * 10,
        "need >= 10x cold scan pages: cold={}, 10x={}",
        cold_leaves.len(),
        cache_slots * 10
    );

    // Warm branches (admit directly to Main with freq=2) and warm hot leaves (hit twice so freq>0 -> promoted to Main).
    for &b in &branches {
        cache.read_verified(&reader, &budget, b).unwrap();
    }
    for &l in hot_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
        // Second access increments freq in Small so eviction promotes it to Main.
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    // Trigger promotion of hot leaves from Small -> Main by reading a handful of cold leaves once,
    // then refresh hot working set so hot leaves sit in Main with freq >= 1.
    for &c in &cold_leaves[..8] {
        cache.read_verified(&reader, &budget, c).unwrap();
    }
    for &b in &branches {
        cache.read_verified(&reader, &budget, b).unwrap();
    }
    for &l in hot_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
    }

    // Run a 10x sequential cold scan (every cold leaf read strictly once).
    let scan_len = cache_slots * 10;
    for &c in &cold_leaves[..scan_len] {
        cache.read_verified(&reader, &budget, c).unwrap();
    }

    // Measure post-scan cache survival of Branch nodes and hot leaves!
    let reads_before_branches = cache.page_reads();
    let mut branch_hits = 0usize;
    for &b in &branches {
        let before = cache.page_reads();
        cache.read_verified(&reader, &budget, b).unwrap();
        if cache.page_reads() == before {
            branch_hits += 1;
        }
    }
    let branch_misses = cache.page_reads() - reads_before_branches;

    let reads_before_leaves = cache.page_reads();
    let mut leaf_hits = 0usize;
    for &l in hot_leaves {
        let before = cache.page_reads();
        cache.read_verified(&reader, &budget, l).unwrap();
        if cache.page_reads() == before {
            leaf_hits += 1;
        }
    }
    let leaf_misses = cache.page_reads() - reads_before_leaves;

    let total_hot = branches.len() + hot_leaves.len();
    let total_hits = branch_hits + leaf_hits;
    let hit_rate_pct = (total_hits as f64 / total_hot as f64) * 100.0;
    println!(
        "[SCAN_RESISTANCE] cache_slots={cache_slots} shards={} cold_scan_pages={scan_len} \
         branch_hits={branch_hits}/{} (misses={branch_misses}) \
         hot_leaf_hits={leaf_hits}/{} (misses={leaf_misses}) \
         total_hot_hit_rate={hit_rate_pct:.1}%",
        cache.shard_count(),
        branches.len(),
        hot_leaves.len()
    );

    // Every single Branch node MUST survive the 10x sequential cold scan!
    assert_eq!(
        branch_hits,
        branches.len(),
        "all branch nodes must survive 10x cold scan"
    );
    // Hot leaves in Main must also survive with >= 90% hit rate (typically 100%).
    assert!(
        hit_rate_pct >= 90.0,
        "expected >= 90% hot working set hit rate after 10x cold scan, got {hit_rate_pct:.1}%"
    );
    assert!(budget.stats().cache_bytes <= cache_bytes);
}

#[test]
fn ghost_ring_admits_reaccessed_small_eviction_directly_to_main() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("ghost"), 32 << 20).unwrap();
    let mut addrs = Vec::new();
    for i in 0u8..20 {
        addrs.push(group.append_page(&[i; PAGE_BYTES]).unwrap());
    }
    group.commit(None).unwrap();
    let reader = group.snapshot_reader().unwrap();

    // 10-slot single shard: small_cap = 1, main_cap = 9, ghost_cap = 9.
    let cache_bytes = Cache::exact_cache_bytes_for_slots(10);
    let budget = Budget::new(Limits {
        cache_bytes,
        ..Limits::default()
    })
    .unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.shard_count(), 1);

    // Read addrs[0] once -> enters Small (small=1, main=0).
    cache.read(&reader, &budget, addrs[0]).unwrap();
    assert_eq!(cache.counts().small, 1);
    assert_eq!(cache.counts().main, 0);

    // Read addrs[1] once -> evicts cold addrs[0] from Small into Ghost!
    cache.read(&reader, &budget, addrs[1]).unwrap();
    assert_eq!(cache.counts().small, 1);
    assert_eq!(cache.counts().main, 0);
    assert_eq!(cache.counts().ghost, 1);

    // Re-read addrs[0]: Ghost hit admits it straight into Main!
    cache.read(&reader, &budget, addrs[0]).unwrap();
    assert_eq!(cache.counts().main, 1);
    assert_eq!(cache.counts().ghost, 0);
}

#[test]
fn branch_priority_under_tight_cache_and_20mib_auto_floor_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tight-20m.img");

    // 1. Verify tight 20 MiB auto-floor Store metrics and branch residency.
    let limits_20m = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
    limits_20m.validate().unwrap();
    let store = Store::new(
        Group::create_image(&path, 64 << 20).unwrap(),
        limits_20m.clone(),
    )
    .unwrap();

    // Bulk populate enough keys to produce a 2-3 level B+Tree inside the 20 MiB Store.
    for batch in 0u32..25 {
        store
            .transaction(|tx| {
                for j in 0u32..100 {
                    let id = batch * 100 + j;
                    let key = format!("row/{id:06}");
                    let val = vec![(id % 251) as u8; 256];
                    tx.put(key.as_bytes(), &val)?;
                }
                Ok(())
            })
            .unwrap();
    }

    let snapshot = store.snapshot().unwrap();
    let before_reads = store.inner.cache.page_reads();
    for id in 0u32..2500 {
        let key = format!("row/{id:06}");
        assert_eq!(snapshot.get(key.as_bytes()).unwrap().unwrap().len(), 256);
    }
    let cold_reads = store.inner.cache.page_reads() - before_reads;

    // Second pass over all 2500 keys should be 100% cached inside the 12 MiB smart cache!
    let before_warm = store.inner.cache.page_reads();
    for id in 0u32..2500 {
        let key = format!("row/{id:06}");
        assert_eq!(snapshot.get(key.as_bytes()).unwrap().unwrap().len(), 256);
    }
    let warm_reads = store.inner.cache.page_reads() - before_warm;
    let stats_20m = store.budget_stats();
    let counts_20m = store.inner.cache.counts();
    println!(
        "[20MIB_MODE] memory_bytes={} cache_limit={} shards={} cap_pages={} \
         used_bytes={} peak_bytes={} cache_bytes={} cached_total={} branches={} regulars={} \
         cold_disk_reads={} warm_disk_reads={}",
        limits_20m.memory_bytes,
        limits_20m.cache_bytes,
        store.inner.cache.shard_count(),
        store.inner.cache.capacity_pages(),
        stats_20m.used_bytes,
        stats_20m.peak_bytes,
        stats_20m.cache_bytes,
        counts_20m.total,
        counts_20m.branches,
        counts_20m.regulars,
        cold_reads,
        warm_reads
    );
    assert_eq!(
        warm_reads, 0,
        "entire 2500-key dataset fits in 12 MiB smart cache"
    );
    assert!(
        counts_20m.branches >= 1,
        "B+Tree branch nodes must be classified as Branch"
    );
    assert!(stats_20m.used_bytes <= limits_20m.memory_bytes);
    assert!(stats_20m.cache_bytes <= limits_20m.cache_bytes);

    // 2. Verify tiny cache (12 slots, 1 shard) keeps Branch nodes resident across heavy leaf churn.
    drop(snapshot);
    drop(store);
    let mut group = Group::open(&[path]).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 2_000, 200);
    assert!(!branches.is_empty() && branches.len() <= 8);
    assert!(leaves.len() >= 80);

    let reader = group.snapshot_reader().unwrap();
    let tiny_slots = (branches.len() + 6).max(10);
    let tiny_bytes = Cache::exact_cache_bytes_for_slots(tiny_slots);
    let tiny_budget = Budget::new(Limits {
        cache_bytes: tiny_bytes,
        ..Limits::default()
    })
    .unwrap();
    let tiny_cache = Cache::new(&tiny_budget).unwrap();

    // Load branches (enter Main directly with freq=2, zero Small entries).
    for &b in &branches {
        tiny_cache.read_verified(&reader, &tiny_budget, b).unwrap();
    }
    assert_eq!(tiny_cache.counts().small, 0, "branches bypass Small");
    assert_eq!(tiny_cache.counts().main, branches.len());
    assert_eq!(tiny_cache.counts().branches, branches.len());

    // Stream all cold leaves through the tiny cache; branches stay protected in Main.
    for &l in &leaves {
        tiny_cache.read_verified(&reader, &tiny_budget, l).unwrap();
    }
    let reads_before = tiny_cache.page_reads();
    for &b in &branches {
        tiny_cache.read_verified(&reader, &tiny_budget, b).unwrap();
    }
    assert_eq!(
        tiny_cache.page_reads(),
        reads_before,
        "branch nodes must remain cached under tight cache churn"
    );
}

#[test]
fn elastic_pressure_reclaim_orders_small_then_main_then_branch_without_oom() {
    let directory = tempfile::tempdir().unwrap();
    let mut group = Group::create_image(directory.path().join("reclaim-order"), 64 << 20).unwrap();
    let (_root, branches, leaves) = build_multilevel_tree(&mut group, 5_000, 200);
    assert!(
        branches.len() >= 2,
        "expected >= 2 branches, got {}",
        branches.len()
    );
    assert!(leaves.len() >= 30);
    let reader = group.snapshot_reader().unwrap();

    // Use a 15-slot single-shard cache (small_cap = 1? Wait: use 30 slots -> 1? No, 30 slots -> 1 shard,
    // small_cap = 3, main_cap = 27! Wait: 30 / 16 = 1 -> 1 shard, small_cap = 3, main_cap = 27!).
    let cache_slots = 30usize;
    let cache_bytes = Cache::exact_cache_bytes_for_slots(cache_slots);
    let limits = Limits {
        memory_bytes: Limits::min_memory_bytes() + cache_bytes,
        cache_bytes,
        max_result_bytes: Limits::min_memory_bytes(),
        ..Limits::default()
    };
    let budget = Budget::new(limits.clone()).unwrap();
    let cache = Cache::new(&budget).unwrap();
    assert_eq!(cache.shard_count(), 1);

    // 1. Insert 2 Branch nodes (straight to Main, branches=2).
    let branch_subset = &branches[..2];
    for &b in branch_subset {
        cache.read_verified(&reader, &budget, b).unwrap();
    }

    // 2. Insert 4 warm leaves and hit them twice + push them into Main via Small promotion.
    let main_leaves = &leaves[..4];
    for &l in main_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    // Insert 3 cold leaves (1 hit each) -> promotes the 4 warm leaves into Main and fills Small with 3 cold leaves.
    let small_leaves = &leaves[4..7];
    for &l in small_leaves {
        cache.read_verified(&reader, &budget, l).unwrap();
    }
    // Wait: small_cap = 3, so reading 4 warm leaves promoted 1 warm leaf on the 4th warm insert,
    // and reading 3 cold leaves promoted the other 3 warm leaves into Main, leaving all 3 cold leaves in Small!
    let c0 = cache.counts();
    assert_eq!(c0.branches, 2, "expected 2 branches in Main");
    assert_eq!(c0.small, 3, "expected 3 cold leaves in Small");
    assert_eq!(
        c0.main,
        2 + 4,
        "expected 2 branches + 4 warm leaves in Main"
    );

    // Pre-fill General memory right up to `memory_bytes - current_used`, leaving 0 free headroom.
    let base_fill = limits.memory_bytes - budget.stats().used_bytes;
    let _base_general = budget.reserve(base_fill, Class::General).unwrap();
    assert_eq!(budget.stats().used_bytes, limits.memory_bytes);

    // Stage 1: Request 3 * ENTRY_BYTES of General -> MUST reclaim ONLY the 3 Small pages!
    let stage1 = budget.reserve(3 * ENTRY_BYTES, Class::General).unwrap();
    let c1 = cache.counts();
    assert_eq!(c1.small, 0, "Stage 1 must drain Small first");
    assert_eq!(c1.main, 6, "Stage 1 must not touch Main");
    assert_eq!(c1.branches, 2, "Stage 1 must keep all Branches");

    // Stage 2: Request 4 * ENTRY_BYTES of General -> MUST reclaim ONLY the 4 Main Regular leaves!
    let stage2 = budget.reserve(4 * ENTRY_BYTES, Class::General).unwrap();
    let c2 = cache.counts();
    assert_eq!(c2.small, 0);
    assert_eq!(c2.regulars, 0, "Stage 2 must reclaim Main Regular leaves");
    assert_eq!(
        c2.branches, 2,
        "Stage 2 must preserve Branches until last resort"
    );

    // Stage 3: Request 2 * ENTRY_BYTES of General -> MUST reclaim the 2 Branch pages as last resort!
    let stage3 = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    let c3 = cache.counts();
    assert_eq!(c3.total, 0, "Stage 3 reclaims Branches as last resort");
    assert_eq!(c3.branches, 0);
    assert!(budget.stats().used_bytes <= limits.memory_bytes);

    // Now no reclaimable pages remain; requesting another ENTRY_BYTES fails cleanly with ResourceExhausted.
    assert!(matches!(
        budget.reserve(ENTRY_BYTES, Class::General),
        Err(Error::ResourceExhausted(_))
    ));

    drop(stage3);
    drop(stage2);
    drop(stage1);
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

    // Load 3 pages (p1 & p2 promoted to Main via double hit, p3 in Small).
    cache.read(&reader, &budget, p1).unwrap();
    cache.read(&reader, &budget, p1).unwrap();
    cache.read(&reader, &budget, p2).unwrap();
    cache.read(&reader, &budget, p2).unwrap();
    cache.read(&reader, &budget, p3).unwrap();
    assert_eq!(budget.stats().cache_bytes, meta_bytes + 3 * ENTRY_BYTES);

    // Pin p3 (the Small tail) so reclaim must skip it and reclaim unpinned p1/p2 instead!
    let pinned_p3 = cache.shards[0]
        .lock()
        .unwrap()
        .get(p3, address_hash(p3))
        .unwrap();

    let filler = limits.memory_bytes - budget.stats().used_bytes;
    let _fill = budget.reserve(filler, Class::General).unwrap();

    // Ask for 2 * ENTRY_BYTES -> reclaims unpinned p1 and p2 while skipping pinned p3!
    let reclaimed = budget.reserve(2 * ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(cache.counts().total, 1, "only pinned p3 should remain");
    assert_eq!(budget.stats().cache_bytes, meta_bytes + ENTRY_BYTES);
    assert!(budget.stats().used_bytes <= limits.memory_bytes);

    // Asking for 1 more ENTRY_BYTES must fail because p3 is pinned!
    assert!(matches!(
        budget.reserve(ENTRY_BYTES, Class::General),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(pinned_p3.page.bytes(), &[3; PAGE_BYTES]);

    // Unpin p3 -> now General reservation succeeds by reclaiming p3!
    drop(pinned_p3);
    let last = budget.reserve(ENTRY_BYTES, Class::General).unwrap();
    assert_eq!(cache.counts().total, 0);
    assert_eq!(budget.stats().cache_bytes, meta_bytes);
    assert!(budget.stats().used_bytes <= limits.memory_bytes);

    drop(last);
    drop(reclaimed);
    drop(_fill);
    assert_eq!(budget.stats().used_bytes, meta_bytes);
    assert_eq!(budget.stats().cache_bytes, meta_bytes);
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
                let idx = (state as usize) % pages.len();
                let addr = pages[idx];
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

    // Clear cache and confirm zero lease leaks.
    cache.clear();
    let final_stats = budget.stats();
    assert_eq!(final_stats.used_bytes, baseline_cache);
    assert_eq!(final_stats.cache_bytes, baseline_cache);
    assert!(final_stats.peak_bytes <= limits.memory_bytes);
}
