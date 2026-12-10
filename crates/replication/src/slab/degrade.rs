//! Fail-closed `SlabFabric` stripe remapping and topology degradation without
//! poisoning `cfg.targets` or `unhealthy_replicas` on sub-quorum write failures.
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    format::{ErasureProfile, StripeHeader},
    packer::{PackedStripe, StripePacker},
    store::SlabFabric,
    topology::{PlacementPlan, plan_placement},
    writer::{StagedStripe, StripeWriteFailure, write_packed_stripe_inner},
};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::Result;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::sync::{Arc, atomic::Ordering};

impl SlabFabric {
    pub(super) fn remap_to_fresh_slab(
        &self,
        packed: PackedStripe,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        let new_slab_id = self.mint_pinned_slab(slab_pins);
        let new_plan = self.ensure_plan_for_slab(new_slab_id)?;
        let remapped = remap_packed_stripe(packed, new_slab_id, new_plan.profile)?;
        match write_packed_stripe_inner(remapped, &new_plan, epoch, &self.transport) {
            Ok(out) => Ok(out),
            Err(failure) => self.degrade_write_failure(failure, epoch, slab_pins),
        }
    }

    /// Mint a fresh local `SlabId`, write-pinned before any shard append or `MetaWal` publication
    /// exposes it in CAS usage, so compaction cannot drain it at `0%` live before `insert_live`.
    fn mint_pinned_slab(&self, slab_pins: &mut SlabWritePinGuard<'_>) -> SlabId {
        let seq = self.next_local_seq.fetch_add(1, Ordering::AcqRel).max(1);
        let new_slab_id = SlabId((u64::from(self.replica_prefix) << 32) | u64::from(seq));
        slab_pins.pin(new_slab_id);
        new_slab_id
    }

    fn plan_degraded_targets(
        &self,
        slab_id: SlabId,
        failed_replicas: &[ReplicaId],
    ) -> Result<(Vec<ReplicaTarget>, Option<ClusterMap>, PlacementPlan)> {
        let (mut candidate_targets, primary_hint, fault_tolerance) = {
            let cfg = self.config.read();
            (cfg.targets.clone(), cfg.primary_hint, cfg.fault_tolerance)
        };
        for target in &mut candidate_targets {
            if failed_replicas.contains(&target.replica) {
                target.unhealthy = true;
            }
        }
        let candidate_map = resolve_cluster_map(&candidate_targets, None)?;
        let plan = plan_placement(
            slab_id,
            &candidate_targets,
            candidate_map.as_ref(),
            primary_hint,
            fault_tolerance,
        )?;
        Ok((candidate_targets, candidate_map, plan))
    }

    pub(super) fn degrade_write_failure(
        &self,
        failure: StripeWriteFailure,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        if let model::Error::ResourceExhausted(ref msg) = failure.error {
            if msg.contains("slot capacity") {
                self.retired_slabs
                    .write()
                    .insert(failure.packed.header.slab_id);
                {
                    let mut packer = self.packer.lock();
                    if packer.active_slab_id() == failure.packed.header.slab_id {
                        packer.rotate_slab();
                    }
                }
                let new_slab_id = self.mint_pinned_slab(slab_pins);
                let new_plan = self.ensure_plan_for_slab(new_slab_id)?;
                let remapped = remap_packed_stripe(*failure.packed, new_slab_id, new_plan.profile)?;
                return write_packed_stripe_inner(remapped, &new_plan, epoch, &self.transport)
                    .map_err(|f| f.error);
            }
            return Err(failure.error);
        }
        if failure.failed_replicas.is_empty() {
            return Err(failure.error);
        }
        let new_slab_id = self.mint_pinned_slab(slab_pins);
        let (candidate_targets, candidate_map, new_plan) =
            self.plan_degraded_targets(new_slab_id, &failure.failed_replicas)?;
        let new_plan = Arc::new(new_plan);

        {
            let mut unhealthy = self.unhealthy_replicas.write();
            for &rep in &failure.failed_replicas {
                unhealthy.insert(rep);
            }
            let mut cfg = self.config.write();
            cfg.targets = candidate_targets;
            cfg.cluster_map = candidate_map;
        }
        self.retired_slabs
            .write()
            .insert(failure.packed.header.slab_id);
        {
            let mut plans = self.slab_plans.lock();
            plans.clear();
            plans.insert(new_slab_id, Arc::clone(&new_plan));
        }
        {
            let mut packer = self.packer.lock();
            if packer.active_slab_id() == failure.packed.header.slab_id {
                packer.rotate_slab();
            }
        }

        let remapped = remap_packed_stripe(*failure.packed, new_slab_id, new_plan.profile)?;
        match write_packed_stripe_inner(remapped, &new_plan, epoch, &self.transport) {
            Ok(out) => Ok(out),
            Err(f) => {
                if !f.failed_replicas.is_empty()
                    && let Err(plan_err) =
                        self.plan_degraded_targets(new_slab_id, &f.failed_replicas)
                {
                    return Err(plan_err);
                }
                Err(f.error)
            }
        }
    }
}

fn remap_packed_stripe(
    mut packed: PackedStripe,
    new_slab_id: SlabId,
    new_profile: ErasureProfile,
) -> Result<PackedStripe> {
    let old_header = packed.header;
    let payload_len = old_header.payload_bytes as usize;
    let (shard_bytes, padded_stripe_bytes) =
        StripePacker::stripe_geometry(payload_len, new_profile.data_shards())?;
    packed.stripe_bytes.truncate(payload_len);
    packed.stripe_bytes.resize(padded_stripe_bytes as usize, 0);
    let old_logical_offset = old_header.logical_offset;
    for ext in &mut packed.extents {
        ext.slab_id = new_slab_id;
        ext.byte_offset -= old_logical_offset;
    }
    packed.header = StripeHeader {
        version: StripeHeader::VERSION,
        slab_id: new_slab_id,
        stripe_index: 0,
        logical_offset: 0,
        payload_bytes: old_header.payload_bytes,
        padded_stripe_bytes,
        shard_bytes,
        profile: new_profile,
    };
    Ok(packed)
}

pub(super) fn query_volume_capacity(store: Option<&std::sync::Arc<volume::Store>>) -> u64 {
    store.map_or(0, |s| {
        let extra = s.stats().ok().map_or(0, |st| {
            st.devices
                .into_iter()
                .filter(|d| d.id > 0)
                .fold(0u64, |a, d| a.saturating_add(d.capacity))
        });
        s.block_container()
            .superblock()
            .capacity
            .saturating_add(extra)
    })
}

pub(super) fn resolve_cluster_map(
    targets: &[placement::replication::ReplicaTarget],
    existing: Option<placement::ClusterMap>,
) -> Result<Option<placement::ClusterMap>> {
    match existing {
        Some(map) if map.covers_membership(targets) => Ok(Some(map)),
        Some(_) => Err(model::Error::InvalidArgument(
            "ClusterMap membership disagrees with SlabFabric targets".into(),
        )),
        None if targets.len() > 1 => Ok(Some(placement::ClusterMap::build(
            1,
            targets.to_vec(),
            Default::default(),
        )?)),
        None => Ok(None),
    }
}
