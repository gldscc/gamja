use super::*;
use crate::{
    BlockTransport, OrphanShardGcConfig, ReplState, SlabConfig,
    slab::ShardTransport,
    test_support::{ManualClock, create_store, make_target, pattern_bytes},
};
use contracts::slab::SlabPort;
use model::{Error, STRIPE_CHUNK_BYTES};
use std::sync::atomic::{AtomicU64, Ordering};
use volume::{Limits, block_container::MIN_CONTAINER_CAPACITY};

#[derive(Default)]
struct FailRepairReadback {
    local: BlockTransport,
    replacement: Mutex<Option<ReplicaId>>,
    appended_bytes: AtomicU64,
}

impl ShardTransport for FailRepairReadback {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let offset = self.local.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )?;
        if *self.replacement.lock() == Some(replica) {
            self.appended_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        Ok(offset)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        if *self.replacement.lock() == Some(replica) {
            return Err(Error::backend_message("injected repair readback failure"));
        }
        self.local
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
        self.local
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.local.delete_shard(replica, slab_id, shard_index)
    }
}

#[test]
fn failed_repair_readback_consumes_policy_budget() -> Result<()> {
    assert_failed_repair_throttles_retry(STRIPE_CHUNK_BYTES as u64)
}

#[test]
fn failed_repair_readback_consumes_live_rebalance_budget() -> Result<()> {
    assert_failed_repair_throttles_retry(4 * REBALANCE_BYTES_PER_MBPS)
}

fn assert_failed_repair_throttles_retry(policy_rate: u64) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "heal.img", 64 << 20, Limits::default())?;
    let transport = Arc::new(FailRepairReadback::default());
    let mut targets: Vec<_> = (1..=4)
        .map(|id| make_target(id, &format!("rack-{id}")))
        .collect();
    for (index, target) in targets.iter().enumerate() {
        let disk = format!("disk-{index}");
        transport.local.open_or_format_disk(
            target.replica,
            dir.path().join(format!("{disk}.img")),
            MIN_CONTAINER_CAPACITY,
            disk,
        )?;
    }
    let mut config = SlabConfig::new(targets.clone());
    config.fault_tolerance = 1;
    let fabric = Arc::new(SlabFabric::new(config, transport.clone())?);
    fabric.put(&pattern_bytes(2 * STRIPE_CHUNK_BYTES, 0x807))?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    let [stripe] = stripes.as_slice() else {
        panic!("fixture must contain one stripe");
    };
    let shard_bytes = u64::from(stripe.header.shard_bytes);
    let old_shard = stripe.location.shards.last().unwrap();
    targets
        .iter_mut()
        .find(|target| target.replica.0 == old_shard.replica)
        .unwrap()
        .unhealthy = true;
    let spare = targets
        .iter()
        .find(|target| {
            !stripe
                .location
                .shards
                .iter()
                .any(|s| s.replica == target.replica.0)
        })
        .unwrap();
    *transport.replacement.lock() = Some(spare.replica);
    fabric.update_targets(targets, None)?;

    let clock = ManualClock::new(10_000);
    let orphan_gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig::default(),
    )?);
    let healer = SelfHealer::new(
        fabric,
        orphan_gc,
        ReconcilePolicy {
            grace_window_secs: 0,
            max_repair_bytes_per_sec: policy_rate,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?
    .with_rebalance_throttle(Arc::new(AtomicU32::new(1)));

    let limiting_rate = policy_rate.min(REBALANCE_BYTES_PER_MBPS);
    assert!(shard_bytes <= limiting_rate);
    let attempts = limiting_rate / shard_bytes;
    for _ in 0..attempts {
        let report = healer.sweep()?;
        assert_eq!(report.brake_triggered, None);
        assert_eq!(report.bytes_repaired, 0);
    }
    let spent = attempts * shard_bytes;
    assert_eq!(transport.appended_bytes.load(Ordering::Relaxed), spent);

    let report = healer.sweep()?;
    assert_eq!(
        report.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );
    assert_eq!(transport.appended_bytes.load(Ordering::Relaxed), spent);

    clock.advance_secs(1);
    let report = healer.sweep()?;
    assert_eq!(report.brake_triggered, None);
    assert_eq!(report.bytes_repaired, 0);
    assert_eq!(
        transport.appended_bytes.load(Ordering::Relaxed),
        spent + shard_bytes
    );
    Ok(())
}
