//! Fail-closed `SlabFabric` stripe remapping and topology degradation without
//! poisoning `cfg.targets` or `unhealthy_replicas` on sub-quorum write failures.
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    format::{ErasureProfile, StripeHeader},
    packer::{PackedStripe, StripePacker},
    store::{PlacementGeneration, SlabFabric},
    topology::{PlacementPlan, plan_placement_with_policy},
    writer::{StagedStripe, StripeRecord, StripeWriteFailure, write_packed_stripe_inner},
};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::Result;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::HashSet,
    sync::{Arc, atomic::Ordering},
};

pub(super) struct DegradedPlacement {
    pub(super) generation: PlacementGeneration,
    pub(super) targets: Vec<ReplicaTarget>,
    pub(super) cluster_map: Option<ClusterMap>,
    pub(super) plan: Arc<PlacementPlan>,
}

impl SlabFabric {
    pub(super) fn remap_to_fresh_slab(
        &self,
        packed: PackedStripe,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        let new_slab_id = self.mint_pinned_slab(slab_pins);
        let (generation, plan) = self.plan_for_admission(new_slab_id)?;
        match self.retry_fresh_slab(packed, new_slab_id, &plan, &generation, epoch)? {
            Ok(out) => Ok(out),
            Err(failure) => self.degrade_write_failure(failure, epoch, slab_pins, &HashSet::new()),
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

    pub(super) fn plan_degraded_targets(
        &self,
        slab_id: SlabId,
        failed_replicas: &[ReplicaId],
    ) -> Result<DegradedPlacement> {
        let (generation, mut candidate_targets, primary_hint, fault_tolerance, policy, map_meta) = {
            let admission = self.admitted_placement()?;
            let cfg = self.config.read();
            let map_meta = cfg
                .cluster_map
                .as_ref()
                .map(|m| (m.epoch(), m.overrides().clone()));
            (
                admission.generation.clone(),
                cfg.targets.clone(),
                cfg.primary_hint,
                cfg.fault_tolerance,
                cfg.placement_policy.load_full(),
                map_meta,
            )
        };
        for target in &mut candidate_targets {
            if failed_replicas.contains(&target.replica) {
                target.unhealthy = true;
            }
        }
        let (epoch, overrides) = map_meta.unwrap_or((1, Default::default()));
        let candidate_map = ClusterMap::build(epoch, candidate_targets.clone(), overrides)?;
        let plan = plan_placement_with_policy(
            slab_id,
            &candidate_targets,
            Some(&candidate_map),
            primary_hint,
            fault_tolerance,
            &policy,
        )?;
        Ok(DegradedPlacement {
            generation,
            targets: candidate_targets,
            cluster_map: Some(candidate_map),
            plan: Arc::new(plan),
        })
    }

    /// Fresh-slab retries have their own admission point; an earlier admitted
    /// write or published candidate is not authority to append under a newer
    /// topology. Do not hold topology locks across fan-out transport I/O.
    pub(super) fn retry_fresh_slab(
        &self,
        packed: PackedStripe,
        new_slab_id: SlabId,
        plan: &Arc<PlacementPlan>,
        generation: &PlacementGeneration,
        epoch: u64,
    ) -> Result<std::result::Result<StagedStripe, StripeWriteFailure>> {
        let remapped = remap_packed_stripe(packed, new_slab_id, plan.profile)?;
        self.validate_placement_generation(generation)?;
        Ok(write_packed_stripe_inner(
            remapped,
            plan,
            epoch,
            &self.transport,
        ))
    }

    /// Best-effort cleanup of partial shard appends left behind by a failed stripe attempt on an
    /// uncommitted slab (`stripe_index == 0`, absent from `StripeDir`, and not protected by another
    /// committed stripe in the same batch). Never deletes shards belonging to slabs with live data.
    pub(super) fn cleanup_uncommitted_staged_shards(
        &self,
        failure: &StripeWriteFailure,
        protected_slabs: &HashSet<SlabId>,
    ) {
        let slab_id = failure.packed.header.slab_id;
        if failure.staged_shards.is_empty()
            || failure.packed.header.stripe_index != 0
            || protected_slabs.contains(&slab_id)
            || self.directory.locate_arc(slab_id).is_some()
        {
            return;
        }
        for &(replica, sid, shard_index) in &failure.staged_shards {
            let _ = self.transport.delete_shard(replica, sid, shard_index);
        }
    }

    /// Best-effort cleanup of staged shard segments for stripes that succeeded physically but whose
    /// batch aborted before `MetaWal` publication. Only unlinks slabs with zero live stripes.
    pub(super) fn cleanup_uncommitted_records<'a>(
        &self,
        records: impl IntoIterator<Item = &'a StripeRecord>,
    ) {
        let mut cleaned = HashSet::new();
        for record in records {
            let slab_id = record.header.slab_id;
            if record.header.stripe_index != 0
                || !cleaned.insert(slab_id)
                || self.directory.locate_arc(slab_id).is_some()
            {
                continue;
            }
            for (shard_idx, shard) in record.location.shards.iter().enumerate() {
                if record
                    .shard_disk_offsets
                    .get(shard_idx)
                    .is_some_and(Option::is_some)
                {
                    let _ =
                        self.transport
                            .delete_shard(ReplicaId(shard.replica), slab_id, shard.index);
                }
            }
        }
    }

    pub(super) fn degrade_write_failure(
        &self,
        failure: StripeWriteFailure,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
        protected_slabs: &HashSet<SlabId>,
    ) -> Result<StagedStripe> {
        self.cleanup_uncommitted_staged_shards(&failure, protected_slabs);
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
                let (generation, plan) = self.plan_for_admission(new_slab_id)?;
                return self
                    .retry_fresh_slab(*failure.packed, new_slab_id, &plan, &generation, epoch)?
                    .map_err(|f| {
                        self.cleanup_uncommitted_staged_shards(&f, &HashSet::new());
                        f.error
                    });
            }
            return Err(failure.error);
        }
        if failure.failed_replicas.is_empty() {
            return Err(failure.error);
        }
        let new_slab_id = self.mint_pinned_slab(slab_pins);
        let candidate = self.plan_degraded_targets(new_slab_id, &failure.failed_replicas)?;
        let (generation, new_plan) =
            self.publish_degraded_placement(candidate, failure.packed.header.slab_id, new_slab_id)?;
        match self.retry_fresh_slab(*failure.packed, new_slab_id, &new_plan, &generation, epoch)? {
            Ok(out) => Ok(out),
            Err(f) => {
                self.cleanup_uncommitted_staged_shards(&f, &HashSet::new());
                self.slab_plans.lock().remove(&new_slab_id);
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
        Some(map) if map.matches_targets(targets) => Ok(Some(map)),
        Some(map) if map.covers_membership(targets) => Ok(Some(placement::ClusterMap::build(
            map.epoch(),
            targets.to_vec(),
            map.overrides().clone(),
        )?)),
        Some(_) => Err(model::Error::InvalidArgument(
            "ClusterMap membership disagrees with SlabFabric targets".into(),
        )),
        None => Ok(Some(placement::ClusterMap::build(
            1,
            targets.to_vec(),
            Default::default(),
        )?)),
    }
}
