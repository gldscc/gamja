use super::*;
use crate::{
    BlockTransport, OrphanShardGcConfig, ReplState, SlabConfig,
    slab::{
        ErasureProfile, SLAB_SHARD_ALIGN_BYTES, ShardTransport, SlabDescribePayload,
        SlabShardStripeFrame, SlabShardStripeLocation, StripeHeader,
    },
    test_support::{ManualClock, create_store, make_target, pattern_bytes},
};
use contracts::slab::{ShardLoc, SlabPort};
use model::{ChunkId, Error, STRIPE_CHUNK_BYTES};
use std::sync::atomic::{AtomicU64, Ordering};
use volume::{Limits, block_container::MIN_CONTAINER_CAPACITY};

struct DescribeOnlyTransport(BTreeMap<ReplicaId, SlabDescribePayload>);

impl ShardTransport for DescribeOnlyTransport {
    fn append_stripe(
        &self,
        _: ReplicaId,
        _: SlabId,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<u64> {
        unreachable!("metadata-only probe must not append shard data")
    }

    fn read_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: usize) -> Result<Vec<u8>> {
        unreachable!("metadata-only probe must not read shard data")
    }

    fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
        unreachable!("metadata-only probe must not repair shard data")
    }

    fn delete_shard(&self, _: ReplicaId, _: SlabId, _: u8) -> Result<()> {
        unreachable!("metadata-only probe must not delete shard data")
    }

    fn describe_slab(&self, replica: ReplicaId, _: SlabId) -> Result<Option<SlabDescribePayload>> {
        Ok(self.0.get(&replica).cloned())
    }
}

#[test]
fn metadata_only_probe_requires_an_exact_descriptor_for_every_stripe() -> Result<()> {
    let profile = ErasureProfile::RS_4_2;
    let targets: Vec<_> = (1..=profile.total_shards() as u8)
        .map(|id| make_target(id, &format!("rack-{id}")))
        .collect();
    let slab_id = SlabId(1);
    let location = Arc::new(SlabLoc {
        slab_id,
        primary_node: targets[0].node.clone(),
        primary_replica: targets[0].replica.0,
        shards: targets
            .iter()
            .enumerate()
            .map(|(index, target)| ShardLoc {
                index: index as u8,
                replica: target.replica.0,
                node: target.node.clone(),
            })
            .collect(),
    });
    let shard_bytes = SLAB_SHARD_ALIGN_BYTES as u32;
    let stripe_bytes = shard_bytes * profile.data_shards() as u32;
    let stripes: Vec<_> = (0..1024)
        .map(|stripe_index| {
            Arc::new(StripeRecord {
                header: StripeHeader {
                    version: StripeHeader::VERSION,
                    slab_id,
                    stripe_index,
                    logical_offset: stripe_index * stripe_bytes,
                    payload_bytes: stripe_bytes,
                    padded_stripe_bytes: stripe_bytes,
                    shard_bytes,
                    profile,
                },
                location: Arc::clone(&location),
                shard_disk_offsets: vec![
                    Some(u64::from((stripe_index + 1) * shard_bytes));
                    profile.total_shards()
                ],
                shard_digests: vec![ChunkId([0; 32]); profile.total_shards()],
            })
        })
        .collect();

    let mut responses = BTreeMap::new();
    for shard in &location.shards {
        let mut descriptors: Vec<_> = stripes
            .iter()
            .rev()
            .map(|stripe| SlabShardStripeLocation {
                shard_index: shard.index,
                disk_offset: stripe.shard_disk_offsets[usize::from(shard.index)].unwrap(),
                frame: SlabShardStripeFrame {
                    header: stripe.header,
                    shard_digests: stripe.shard_digests.iter().map(|digest| digest.0).collect(),
                },
            })
            .collect();
        match shard.index {
            0 => {
                // An exact duplicate and a conflicting offset must both leave the valid match intact.
                let exact = descriptors[0].clone();
                let mut conflict = exact.clone();
                conflict.disk_offset += 1;
                descriptors.insert(0, conflict.clone());
                descriptors.push(exact);
                descriptors.push(conflict);
            }
            1 => {
                descriptors.remove(0);
            }
            2 => descriptors[0].disk_offset += 1,
            3 => descriptors[0].frame.header.logical_offset += 1,
            4 => descriptors[0].shard_index = 5,
            _ => {}
        }
        responses.insert(
            ReplicaId(shard.replica),
            SlabDescribePayload {
                location: (*location).clone(),
                stripes: descriptors,
            },
        );
    }
    let transport = Arc::new(DescribeOnlyTransport(responses));
    let fabric = SlabFabric::new(SlabConfig::new(targets.clone()), transport)?;
    let target_by_replica = targets
        .iter()
        .map(|target| (target.replica, target))
        .collect();

    let probe = probe_slab(&fabric, slab_id, &stripes, &target_by_replica, false);

    assert_eq!(probe.present, [true, false, false, false, false, true]);
    assert!(probe.corrupt_online.is_empty());
    assert_eq!(probe.missing_or_unreachable, [1, 2, 3, 4]);
    assert_eq!(probe.not_found_online, [1, 2, 3, 4].into_iter().collect());
    Ok(())
}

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
