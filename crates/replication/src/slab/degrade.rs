//! Fail-closed `SlabFabric` stripe remapping and topology degradation without
//! poisoning `cfg.targets` or `unhealthy_replicas` on sub-quorum write failures.
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    format::{ErasureProfile, StripeHeader},
    packer::{PackedStripe, StripePacker},
    store::{PlacementGeneration, SlabFabric},
    topology::{PlacementPlan, plan_placement_with_policy},
    wal::MetaWal,
    writer::{StagedStripe, StripeRecord, StripeWriteFailure, write_packed_stripe_inner},
};
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabLoc},
};
use model::Result;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::sync::{Arc, atomic::Ordering};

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

    /// Record a slab that had transport I/O attempted (or staged stripes aborted before publication)
    /// for exclusive pin-drained reconciliation. Never deletes shards directly while writers or
    /// packer state may still reference the slab.
    pub(super) fn record_abandoned_slab(&self, slab_id: SlabId, loc: Arc<SlabLoc>) {
        if slab_id.is_zero() {
            return;
        }
        self.abandoned_slabs.lock().entry(slab_id).or_insert(loc);
    }

    pub(super) fn record_abandoned_failure(&self, failure: &StripeWriteFailure) {
        if let Some(loc) = &failure.location {
            self.record_abandoned_slab(failure.packed.header.slab_id, Arc::clone(loc));
        }
    }

    pub(super) fn record_abandoned_records<'a>(
        &self,
        records: impl IntoIterator<Item = &'a StripeRecord>,
    ) {
        for record in records {
            self.record_abandoned_slab(record.header.slab_id, Arc::clone(&record.location));
        }
    }

    /// Attempt to delete all shards of `slab_id`, continuing across remaining targets if one
    /// replica fails and treating `Error::NotFound` as already unlinked.
    pub(super) fn delete_slab_shards(&self, slab_id: SlabId, loc: &SlabLoc) -> Result<()> {
        let mut first_err: Option<model::Error> = None;
        for shard in &loc.shards {
            match self.transport.delete_shard(
                contracts::replication::ReplicaId(shard.replica),
                slab_id,
                shard.index,
            ) {
                Ok(()) | Err(model::Error::NotFound) => {}
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Reconcile abandoned staged slabs against active packer state, in-flight write pins, and
    /// published directory/CAS/WAL state. Exclusively owned zero-live slabs are unlinked
    /// immediately (consuming zero WAL space on normal/WAL-full aborts); any slab with a failed
    /// shard deletion is durably queued into `pending_deletes` (via `MetaWal`) for retry.
    pub(super) fn reclaim_abandoned_slabs_inner(&self) -> Result<usize> {
        if self.abandoned_slabs.lock().is_empty() {
            return Ok(0);
        }
        if self.wal.as_ref().is_some_and(MetaWal::is_fenced) {
            return Ok(0);
        }

        let mut ready_to_delete: Vec<(SlabId, Arc<SlabLoc>)> = Vec::new();
        {
            let mut packer = self.packer.lock();
            // Lock order: packer -> base_pins.state -> abandoned_slabs / directory / cas.slabs.
            self.cas.with_pinned_slabs(|pinned_slabs| {
                let mut abandoned = self.abandoned_slabs.lock();
                let candidates: Vec<SlabId> = abandoned.keys().copied().collect();
                for slab_id in candidates {
                    // Any slab with committed stripes belongs to StripeDir / CasIndex / GC,
                    // never to uncommitted abandoned-slab cleanup.
                    if self.directory.locate_arc(slab_id).is_some()
                        || self.cas.slab_usage(slab_id).is_some()
                    {
                        abandoned.remove(&slab_id);
                        continue;
                    }
                    // Seal the packer away from an abandoned uncommitted active slab so no new
                    // writer can pack or pin additional stripes into it.
                    if packer.active_slab_id() == slab_id {
                        if packer.has_pending() {
                            continue;
                        }
                        packer.rotate_slab();
                    }
                    // Defer reclamation until every in-flight writer holding a write pin on this
                    // slab finishes (either publishing live data or aborting and dropping its pin).
                    if pinned_slabs.contains_key(&slab_id) {
                        continue;
                    }
                    if let Some(loc) = abandoned.remove(&slab_id) {
                        ready_to_delete.push((slab_id, loc));
                    }
                }
            });
        }

        let mut reclaimed = 0usize;
        let mut first_err: Option<model::Error> = None;
        for (slab_id, loc) in ready_to_delete {
            self.slab_plans.lock().remove(&slab_id);
            self.retired_slabs.write().remove(&slab_id);
            let can_delete = match &self.wal {
                Some(wal) => wal.can_delete_uncommitted_slab(&self.directory, slab_id),
                None => {
                    self.directory.locate_arc(slab_id).is_none()
                        && self.cas.slab_usage(slab_id).is_none()
                }
            };
            if !can_delete {
                continue;
            }
            match self.delete_slab_shards(slab_id, &loc) {
                Ok(()) => {
                    reclaimed += 1;
                }
                Err(delete_err) => {
                    if first_err.is_none() {
                        first_err = Some(delete_err);
                    }
                    if let Some(wal) = &self.wal {
                        match wal.apply_pending_delete_slab(
                            &self.directory,
                            &self.pending_deletes,
                            Arc::clone(&loc),
                        ) {
                            Ok(true) => {
                                let _ = self.checkpoint_wal_if_needed();
                            }
                            Ok(false) => {}
                            Err(_) => {
                                if !wal.is_fenced() {
                                    self.abandoned_slabs.lock().entry(slab_id).or_insert(loc);
                                }
                            }
                        }
                    } else if self.directory.locate_arc(slab_id).is_none()
                        && self.cas.slab_usage(slab_id).is_none()
                    {
                        self.pending_deletes.lock().insert(slab_id, loc);
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(reclaimed),
        }
    }

    /// Best-effort post-unpin reconciliation: delete newly exclusively owned abandoned slabs
    /// immediately and durably queue any failed deletes into `pending_deletes` for retry via
    /// `drain_pending_shard_deletes`, `compact_slabs`, or restart replay.
    pub(super) fn reclaim_abandoned_slabs(&self) {
        let _ = self.reclaim_abandoned_slabs_inner();
    }

    pub(super) fn degrade_write_failure(
        &self,
        failure: StripeWriteFailure,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        self.record_abandoned_failure(&failure);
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
                        self.record_abandoned_failure(&f);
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
                self.record_abandoned_failure(&f);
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
