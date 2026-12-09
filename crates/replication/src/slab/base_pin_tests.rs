//! Deterministic barrier-controlled regression tests for WAL-safe delta-base pins
//! across the check-to-publication window (`batch.rs` validation -> physical shard append ->
//! `MetaWal::apply_committed_stripes`).
#![forbid(unsafe_code)]

use super::{
    batch::with_before_commit_hook,
    block_transport::BlockTransport,
    format::SlabDescribePayload,
    store::{SlabConfig, SlabFabric},
    transport::{ShardAppendItem, ShardTransport},
};
use contracts::{
    replication::ReplicaId,
    slab::{Codec, ExtentPtr, SlabId, SlabPort},
};
use model::{Result, cdc::GearTable};
use placement::replication::ReplicaTarget;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
use tempfile::TempDir;

fn make_target(id: u8, node: &str, zone: &str, rack: &str) -> ReplicaTarget {
    ReplicaTarget {
        replica: ReplicaId([id; 16]),
        pool: format!("{:032x}", u128::from(id)),
        node: node.into(),
        zone: Some(zone.into()),
        rack: Some(rack.into()),
        backing_devices: vec![format!("nvme-{id:02}")],
        capacity_bytes: 64 << 20,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 100,
        unhealthy: false,
        draining: false,
    }
}

fn make_semi_compressible_base(seed: u64, len: usize) -> Vec<u8> {
    let mut base = vec![0u8; len];
    let mut state = seed;
    for block in base.chunks_mut(256) {
        state = state
            .wrapping_mul(2_862_933_555_777_941_757)
            .wrapping_add(1);
        let pat = state.to_le_bytes();
        for (i, b) in block.iter_mut().enumerate() {
            *b = pat[i % 4];
        }
    }
    base
}

fn make_delta_variant(base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    for b in &mut out[32 * 1024..32 * 1024 + 32] {
        *b ^= 0x5A;
    }
    out
}

struct CountingTransport {
    inner: Arc<BlockTransport>,
    appended_stripes: AtomicUsize,
}

impl ShardTransport for CountingTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let off = self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )?;
        self.appended_stripes.fetch_add(1, Ordering::AcqRel);
        Ok(off)
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        let offsets = self.inner.append_batch(items)?;
        self.appended_stripes
            .fetch_add(items.len(), Ordering::AcqRel);
        Ok(offsets)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.inner
            .read_range(replica, slab_id, shard_index, offset, len)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.inner
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.inner.describe_slab(replica, slab_id)
    }
}

fn run_release_after_validation_before_append_test(use_idempotent: bool) -> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("delta-base-pin-race.img");
    let target = make_target(11, "node-11", "zone-a", "rack-1");
    let replica = target.replica;

    let base = make_semi_compressible_base(0xD1B5_4A32_D192_ED03, 64 * 1024);
    let delta_like = make_delta_variant(&base);

    let base_ptr: ExtentPtr;
    let batch_ptrs: Vec<ExtentPtr>;
    let committed_stripes: usize;
    {
        let block = Arc::new(BlockTransport::new());
        let ring = block.open_or_format_disk(replica, &img, 32 << 20, "disk-11")?;
        let transport = Arc::new(CountingTransport {
            inner: Arc::clone(&block),
            appended_stripes: AtomicUsize::new(0),
        });
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = Arc::new(SlabFabric::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);

        base_ptr = fabric.put(&base)?;
        assert_eq!(base_ptr.codec, Codec::Zstd);
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
        let stripes_after_base = transport.appended_stripes.load(Ordering::Acquire);
        assert_eq!(stripes_after_base, 1);

        let barrier = Arc::new(Barrier::new(2));
        let barrier_rel = Arc::clone(&barrier);
        let fabric_rel = Arc::clone(&fabric);
        let releaser = std::thread::spawn(move || -> Result<()> {
            barrier_rel.wait();
            if use_idempotent {
                fabric_rel.release_idempotent_batch(&[([0x42; 32], base_ptr)])
            } else {
                fabric_rel.release(&base_ptr)
            }
        });

        let batch_items = vec![(
            delta_like.as_slice(),
            GearTable::DEFAULT.sketch(&delta_like),
        )];
        let fabric_hook = Arc::clone(&fabric);
        let transport_hook = Arc::clone(&transport);
        batch_ptrs = with_before_commit_hook(
            move |delta_bases| {
                assert!(
                    delta_bases.contains(&base_ptr.content_id),
                    "staged delta must reference base_ptr before commit"
                );
                // Base pin must NOT mutate durable CAS refcounts.
                assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), Some(1));
                // Release the concurrent releaser thread AFTER validation+pin and BEFORE
                // physical shard append (`store.rs:519`), then wait deterministically until
                // the releaser blocks on the in-memory base pin.
                barrier.wait();
                fabric_hook.cas.base_pins.wait_for_release_waiters(1);
                assert_eq!(
                    transport_hook.appended_stripes.load(Ordering::Acquire),
                    stripes_after_base,
                    "no batch shards may be appended before releaser is observed blocked"
                );
                assert_eq!(
                    fabric_hook.cas.refcount_of(base_ptr.content_id),
                    Some(1),
                    "blocked releaser must not mutate CAS refcounts before publication"
                );
            },
            || fabric.put_batch(&batch_items),
        )?;

        releaser.join().expect("releaser thread must not panic")?;

        assert_eq!(batch_ptrs.len(), 1);
        assert_eq!(batch_ptrs[0].codec, Codec::Delta);
        assert_eq!(
            batch_ptrs[0].delta_base.map(|b| b.content_id),
            Some(base_ptr.content_id)
        );
        committed_stripes = fabric.directory.snapshot_all_stripes().len();
        assert_eq!(
            transport.appended_stripes.load(Ordering::Acquire),
            committed_stripes,
            "publication must leave zero orphaned stripes outside MetaWal"
        );
        // Caller's original base reference was released; committed delta still owns 1 ref.
        assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
        assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
        assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());
    }

    // Reopen from disk and verify exact stripes, refcounts, data, and cascade cleanup.
    {
        let block2 = Arc::new(BlockTransport::new());
        let ring = block2.open_or_format_disk(replica, &img, 32 << 20, "disk-11")?;
        let mut cfg2 = SlabConfig::new(vec![target.clone()]);
        cfg2.meta_ring = Some(ring);
        cfg2.cache_budget_bytes = 0;
        let reopened = SlabFabric::new(cfg2, Arc::clone(&block2) as Arc<dyn ShardTransport>)?;

        assert_eq!(
            reopened.directory.snapshot_all_stripes().len(),
            committed_stripes
        );
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), Some(1));
        assert_eq!(reopened.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
        assert_eq!(
            reopened.get(&batch_ptrs[0])?.as_ref(),
            delta_like.as_slice()
        );

        reopened.release_batch(&batch_ptrs)?;
        assert_eq!(reopened.cas.live_bytes(), 0);
        assert_eq!(reopened.cas.refcount_of(base_ptr.content_id), None);
        assert_eq!(reopened.cas.refcount_of(batch_ptrs[0].content_id), None);
        assert_eq!(reopened.cas.slab_live_extents(base_ptr.slab_id), Some(0));
        assert_eq!(
            reopened.cas.slab_live_extents(batch_ptrs[0].slab_id),
            Some(0)
        );
    }

    // Second reopen confirms zero live bytes and zero dangling references persist on disk.
    let block3 = Arc::new(BlockTransport::new());
    let ring = block3.open_or_format_disk(replica, &img, 32 << 20, "disk-11")?;
    let mut cfg3 = SlabConfig::new(vec![target]);
    cfg3.meta_ring = Some(ring);
    cfg3.cache_budget_bytes = 0;
    let reopened2 = SlabFabric::new(cfg3, Arc::clone(&block3) as Arc<dyn ShardTransport>)?;
    assert_eq!(reopened2.cas.live_bytes(), 0);
    assert_eq!(reopened2.cas.refcount_of(base_ptr.content_id), None);
    assert_eq!(reopened2.cas.refcount_of(batch_ptrs[0].content_id), None);
    Ok(())
}

#[test]
fn concurrent_base_release_after_validation_before_append_succeeds_without_orphans_across_reopen()
-> Result<()> {
    run_release_after_validation_before_append_test(false)
}

#[test]
fn concurrent_idempotent_release_after_validation_before_append_succeeds_without_orphans_across_reopen()
-> Result<()> {
    run_release_after_validation_before_append_test(true)
}

#[test]
fn concurrent_no_wal_pin_batch_error_rollback_waits_for_base_pin_and_cleans_up() -> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("delta-base-pin-no-wal-rollback.img");
    let target = make_target(12, "node-12", "zone-a", "rack-1");
    let replica = target.replica;

    let base = make_semi_compressible_base(0xD1B5_4A32_D192_ED04, 64 * 1024);
    let delta_like = make_delta_variant(&base);

    let block = Arc::new(BlockTransport::new());
    let _ring = block.open_or_format_disk(replica, &img, 32 << 20, "disk-12")?;
    let transport = Arc::new(CountingTransport {
        inner: Arc::clone(&block),
        appended_stripes: AtomicUsize::new(0),
    });
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.meta_ring = None;
    cfg.cache_budget_bytes = 0;
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn ShardTransport>,
    )?);

    let base_ptr = fabric.put(&base)?;
    assert_eq!(base_ptr.codec, Codec::Zstd);
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
    let stripes_after_base = transport.appended_stripes.load(Ordering::Acquire);
    assert_eq!(stripes_after_base, 1);

    // Mismatched raw_len forces no-WAL pin_batch to pin base_ptr and then roll it back.
    let mut bad_raw_len_ptr = base_ptr;
    bad_raw_len_ptr.raw_len = base_ptr.raw_len - 1;

    let barrier = Arc::new(Barrier::new(2));
    let barrier_pin = Arc::clone(&barrier);
    let fabric_pin = Arc::clone(&fabric);
    let pin_rollback = std::thread::spawn(move || -> Result<Vec<ExtentPtr>> {
        barrier_pin.wait();
        fabric_pin.pin_batch(&[bad_raw_len_ptr])
    });

    let batch_items = vec![(
        delta_like.as_slice(),
        GearTable::DEFAULT.sketch(&delta_like),
    )];
    let fabric_hook = Arc::clone(&fabric);
    let transport_hook = Arc::clone(&transport);
    let batch_ptrs = with_before_commit_hook(
        move |delta_bases| {
            assert!(
                delta_bases.contains(&base_ptr.content_id),
                "staged delta must reference base_ptr before commit"
            );
            assert_eq!(fabric_hook.cas.refcount_of(base_ptr.content_id), Some(1));
            barrier.wait();
            fabric_hook.cas.base_pins.wait_for_release_waiters(1);
            assert_eq!(
                transport_hook.appended_stripes.load(Ordering::Acquire),
                stripes_after_base,
                "no batch shards may be appended before rollback is observed blocked"
            );
            assert_eq!(
                fabric_hook.cas.refcount_of(base_ptr.content_id),
                Some(2),
                "blocked no-WAL pin_batch rollback must not release pinned base before publication"
            );
        },
        || fabric.put_batch(&batch_items),
    )?;

    let pin_res = pin_rollback
        .join()
        .expect("pin_batch rollback thread must not panic");
    assert!(
        matches!(pin_res, Err(model::Error::Corruption(_))),
        "expected raw_len mismatch Corruption error, got {pin_res:?}"
    );

    assert_eq!(batch_ptrs.len(), 1);
    assert_eq!(batch_ptrs[0].codec, Codec::Delta);
    assert_eq!(
        batch_ptrs[0].delta_base.map(|b| b.content_id),
        Some(base_ptr.content_id)
    );
    // Once the delta-base pin dropped, rollback cleaned up its temporary pin (3 -> 2),
    // leaving 1 ref from the initial put and 1 ref owned by the published delta.
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(2));
    assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), Some(1));
    assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());

    // Releasing the original base ref and then the delta must leave zero live bytes/orphans.
    fabric.release(&base_ptr)?;
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), Some(1));
    assert_eq!(fabric.get(&batch_ptrs[0])?.as_ref(), delta_like.as_slice());

    fabric.release_batch(&batch_ptrs)?;
    assert_eq!(fabric.cas.live_bytes(), 0);
    assert_eq!(fabric.cas.refcount_of(base_ptr.content_id), None);
    assert_eq!(fabric.cas.refcount_of(batch_ptrs[0].content_id), None);
    assert_eq!(fabric.cas.slab_live_extents(base_ptr.slab_id), Some(0));
    assert_eq!(fabric.cas.slab_live_extents(batch_ptrs[0].slab_id), Some(0));
    Ok(())
}
