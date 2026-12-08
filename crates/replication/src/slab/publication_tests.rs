//! Real-write-path regression tests verifying that new stripe directory records remain staged
//! outside the live `StripeDir` until `MetaWal` append succeeds across normal, remapped, and
//! degraded write paths, and never leak into a post-failure checkpoint or reopened state.
#![forbid(unsafe_code)]

use super::{
    block_transport::BlockTransport,
    format::SlabDescribePayload,
    store::{SlabConfig, SlabFabric},
    transport::{ShardAppendItem, ShardTransport},
    wal::MetaWal,
};
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, SlabId, SlabPort},
};
use model::{Error, ErrorKind, Result, cdc::GearTable};
use placement::replication::ReplicaTarget;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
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

fn make_distinct_chunks(tag: u8, count: usize, len: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut buf = vec![tag; len];
            let idx = (i as u32).to_be_bytes();
            buf[0..4].copy_from_slice(&idx);
            buf[len - 4..len].copy_from_slice(&idx);
            buf
        })
        .collect()
}

/// Fill `wal` with dummy `OP_PIN` frames until remaining free space is `< target_free_bytes`,
/// leaving enough room for a small baseline `force_checkpoint` while guaranteeing a larger real
/// stripe write batch fails deterministically with `ErrorKind::ResourceExhausted`.
fn fill_wal_leaving_slack(wal: &MetaWal, target_free_bytes: u64) -> Result<()> {
    let big_pins: Vec<(ContentId, u64)> = (0..512u32)
        .map(|i| (ContentId::from_bytes(&i.to_be_bytes()), 1))
        .collect();
    let small_pins: Vec<(ContentId, u64)> = (0..32u32)
        .map(|i| (ContentId::from_bytes(&i.to_be_bytes()), 1))
        .collect();
    while wal.used_bytes().saturating_add(32 * 1024) < wal.capacity_bytes() {
        wal.apply_committed_stripes(
            || Ok(((), Vec::new(), Vec::new(), big_pins.clone())),
            |()| Ok(()),
        )?;
    }
    while wal.used_bytes().saturating_add(target_free_bytes) < wal.capacity_bytes() {
        match wal.apply_committed_stripes(
            || Ok(((), Vec::new(), Vec::new(), small_pins.clone())),
            |()| Ok(()),
        ) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::ResourceExhausted => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct FailReplicaAppendTransport {
    inner: Arc<BlockTransport>,
    fail_replica: ReplicaId,
    enabled: AtomicBool,
}

impl ShardTransport for FailReplicaAppendTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if self.enabled.load(Ordering::Acquire) && replica == self.fail_replica {
            return Err(Error::OutcomeUnknown(
                "injected replica append failure".into(),
            ));
        }
        self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }

    fn append_batch(&self, items: &[ShardAppendItem<'_>]) -> Result<Vec<u64>> {
        if self.enabled.load(Ordering::Acquire)
            && items.iter().any(|item| item.replica == self.fail_replica)
        {
            return Err(Error::OutcomeUnknown(
                "injected replica append_batch failure".into(),
            ));
        }
        self.inner.append_batch(items)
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

#[test]
fn real_write_path_wal_append_failure_hides_normal_and_remapped_stripes_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let img = dir.path().join("pub-normal-remap.img");
    let target = make_target(1, "node-1", "zone-a", "rack-1");
    let replica = target.replica;

    let baseline = vec![0x42u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let normal_chunks = make_distinct_chunks(0xA1, 96, 1024);
    let remapped_chunks = make_distinct_chunks(0xB2, 96, 1024);
    let normal_cids: Vec<ContentId> = normal_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();
    let remapped_cids: Vec<ContentId> = remapped_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let transport = Arc::new(BlockTransport::new());
        let ring = transport.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
        let mut cfg = SlabConfig::new(vec![target.clone()]);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, Arc::clone(&transport) as Arc<dyn ShardTransport>)?;

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");
        fill_wal_leaving_slack(wal, 4096)?;

        // 1. Real normal write path fails WAL append: stripe must NOT enter live directory or CAS.
        let normal_refs: Vec<(&[u8], _)> = normal_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err = fabric
            .put_batch(&normal_refs)
            .expect_err("normal write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_normal = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_normal.len(), 1);
        assert_eq!(live_after_normal[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &normal_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 2. Real remapped write path (active slab retired before commit) fails WAL append:
        // remapped stripe must NOT enter live directory or CAS.
        let active_slab = fabric.packer.lock().active_slab_id();
        fabric.retired_slabs.write().insert(active_slab);
        let remapped_refs: Vec<(&[u8], _)> = remapped_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err = fabric
            .put_batch(&remapped_refs)
            .expect_err("remapped write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        let live_after_remap = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_after_remap.len(), 1);
        assert_eq!(live_after_remap[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &remapped_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        // 3. Checkpoint after definite WAL append failures must persist ONLY the baseline stripe.
        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // 4. Reopen from disk and verify failed stripes are absent from BOTH directory and CAS.
    let transport2 = Arc::new(BlockTransport::new());
    let ring2 = transport2.open_or_format_disk(replica, &img, 32 << 20, "disk-0")?;
    let mut cfg2 = SlabConfig::new(vec![target]);
    cfg2.meta_ring = Some(ring2);
    cfg2.cache_budget_bytes = 0;
    let reopened = SlabFabric::new(cfg2, Arc::clone(&transport2) as Arc<dyn ShardTransport>)?;

    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed normal/remapped stripes must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in normal_cids.iter().chain(remapped_cids.iter()) {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed normal/remapped extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}

#[test]
fn real_write_path_wal_append_failure_hides_degraded_stripe_across_checkpoint_and_reopen()
-> Result<()> {
    let dir = TempDir::new()?;
    let img1 = dir.path().join("pub-degraded-1.img");
    let img2 = dir.path().join("pub-degraded-2.img");
    let t1 = make_target(1, "node-1", "zone-a", "rack-1");
    let t2 = make_target(2, "node-2", "zone-b", "rack-2");

    let baseline = vec![0x55u8; 4096];
    let baseline_cid = ContentId::from_bytes(&baseline);
    let degraded_chunks = make_distinct_chunks(0xC3, 96, 1024);
    let degraded_cids: Vec<ContentId> = degraded_chunks
        .iter()
        .map(|c| ContentId::from_bytes(c))
        .collect();

    let baseline_ptr;
    {
        let block = Arc::new(BlockTransport::new());
        let ring = block.open_or_format_disk(t1.replica, &img1, 32 << 20, "disk-1")?;
        let _ring2 = block.open_or_format_disk(t2.replica, &img2, 32 << 20, "disk-2")?;
        let fault = Arc::new(FailReplicaAppendTransport {
            inner: Arc::clone(&block),
            fail_replica: t1.replica,
            enabled: AtomicBool::new(false),
        });

        let mut cfg = SlabConfig::new(vec![t1.clone(), t2.clone()]);
        cfg.fault_tolerance = 0;
        cfg.primary_hint = Some(t1.replica);
        cfg.meta_ring = Some(ring);
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, Arc::clone(&fault) as Arc<dyn ShardTransport>)?;

        baseline_ptr = fabric.put(&baseline)?;
        fabric.seal_active_slab()?;
        assert_eq!(fabric.directory.snapshot_all_stripes().len(), 1);

        let wal = fabric.wal.as_ref().expect("MetaWal attached");
        fill_wal_leaving_slack(wal, 4096)?;

        // Ensure the active slab places its shard on `t1` (or fail whichever replica it selects)
        // so `commit_packed_stripes_batch` deterministically takes `degrade_write_failure` and
        // writes a degraded replacement stripe onto the healthy replica before hitting MetaWal.
        let active_slab = fabric.packer.lock().active_slab_id();
        let active_plan = fabric.ensure_plan_for_slab(active_slab)?;
        assert_eq!(active_plan.targets[0].replica, t1.replica);
        fault.enabled.store(true, Ordering::Release);
        let degraded_refs: Vec<(&[u8], _)> = degraded_chunks
            .iter()
            .map(|c| (c.as_slice(), GearTable::DEFAULT.sketch(c)))
            .collect();
        let err = fabric
            .put_batch(&degraded_refs)
            .expect_err("degraded write must fail on full MetaWal");
        assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        assert!(
            fabric.unhealthy_replicas.read().contains(&t1.replica),
            "test must exercise the real degrade_write_failure path"
        );

        let live_stripes = fabric.directory.snapshot_all_stripes();
        assert_eq!(live_stripes.len(), 1);
        assert_eq!(live_stripes[0].header.slab_id, baseline_ptr.slab_id);
        for &cid in &degraded_cids {
            assert_eq!(fabric.cas.refcount_of(cid), None);
        }

        wal.force_checkpoint(
            &fabric.directory,
            &fabric.cas,
            &fabric.pending_deletes,
            None,
        )?;
    }

    // Reopen from disk: degraded failed stripe must be absent from BOTH directory and CAS.
    let block2 = Arc::new(BlockTransport::new());
    let ring = block2.open_or_format_disk(t1.replica, &img1, 32 << 20, "disk-1")?;
    let _ring2 = block2.open_or_format_disk(t2.replica, &img2, 32 << 20, "disk-2")?;
    let mut cfg2 = SlabConfig::new(vec![t1, t2]);
    cfg2.meta_ring = Some(ring);
    cfg2.cache_budget_bytes = 0;
    let reopened = SlabFabric::new(cfg2, Arc::clone(&block2) as Arc<dyn ShardTransport>)?;

    let reopened_stripes = reopened.directory.snapshot_all_stripes();
    assert_eq!(
        reopened_stripes.len(),
        1,
        "failed degraded stripe must be absent from reopened directory"
    );
    assert_eq!(reopened_stripes[0].header.slab_id, baseline_ptr.slab_id);
    assert_eq!(reopened.cas.refcount_of(baseline_cid), Some(1));
    assert_eq!(reopened.get(&baseline_ptr)?.as_ref(), baseline.as_slice());
    for &cid in &degraded_cids {
        assert_eq!(
            reopened.cas.refcount_of(cid),
            None,
            "failed degraded extent must be absent from reopened CAS index"
        );
    }
    Ok(())
}
