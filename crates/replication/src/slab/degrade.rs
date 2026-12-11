//! Fail-closed `SlabFabric` stripe remapping and topology degradation without
//! poisoning `cfg.targets` or `unhealthy_replicas` on sub-quorum write failures.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    cas_pins::{ActiveDeleteGuard, SlabWritePinGuard},
    format::{ErasureProfile, StripeHeader},
    packer::{PackedStripe, StripePacker},
    store::{PlacementGeneration, SlabFabric},
    topology::{PlacementPlan, plan_placement_with_policy},
    transport::ShardTransport,
    wal::MetaWal,
    writer::{
        StagedStripe, StripeDir, StripeRecord, StripeWriteFailure, write_packed_stripe_inner,
    },
};
use contracts::{
    replication::ReplicaId,
    slab::{ShardLoc, SlabId, SlabLoc},
};
use model::Result;
use parking_lot::Mutex;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

pub(super) struct ReconciledOpenState {
    pub(super) max_local_seq: u32,
    pub(super) abandoned_slabs: HashMap<SlabId, Arc<SlabLoc>>,
    pub(super) retired_slabs: HashSet<SlabId>,
}

/// Reconcile physical local shards and replayed pending deletes against authoritative `MetaWal`
/// publication before minting any new `SlabId`. Never marks a live slab abandoned and always
/// advances `max_local_seq` past every replayed or on-disk slab carrying `replica_prefix`.
#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_on_open(
    replica_prefix: u32,
    local_replica: ReplicaId,
    has_wal: bool,
    wal_max_slab_id: u64,
    directory: &StripeDir,
    cas: &CasIndex,
    pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
    transport: &dyn ShardTransport,
) -> ReconciledOpenState {
    let mut max_local_seq = if (wal_max_slab_id >> 32) as u32 == replica_prefix {
        wal_max_slab_id as u32
    } else {
        0
    };
    for rec in directory.snapshot_all_stripes() {
        let slab_id = rec.header.slab_id;
        if (slab_id.0 >> 32) as u32 == replica_prefix {
            max_local_seq = max_local_seq.max(slab_id.0 as u32);
        }
    }
    let mut retired_slabs = HashSet::new();
    let pending_ids: HashSet<SlabId> = pending_deletes.lock().keys().copied().collect();
    for &slab_id in &pending_ids {
        if (slab_id.0 >> 32) as u32 == replica_prefix {
            max_local_seq = max_local_seq.max(slab_id.0 as u32);
        }
        retired_slabs.insert(slab_id);
        cas.seal_slab_for_delete(slab_id);
    }

    let mut abandoned_slabs = HashMap::new();
    if let Ok(local_shards) = transport.list_local_shards() {
        let mut uncommitted: HashMap<SlabId, Vec<(ReplicaId, u8)>> = HashMap::new();
        for shard in local_shards {
            if (shard.slab_id.0 >> 32) as u32 != replica_prefix {
                continue;
            }
            max_local_seq = max_local_seq.max(shard.slab_id.0 as u32);
            if has_wal
                && directory.locate_arc(shard.slab_id).is_none()
                && cas.slab_usage(shard.slab_id).is_none()
                && !pending_ids.contains(&shard.slab_id)
            {
                uncommitted
                    .entry(shard.slab_id)
                    .or_default()
                    .push((shard.replica, shard.shard_index));
            }
        }
        for (slab_id, shards) in uncommitted {
            let loc = reconstruct_uncommitted_slab_loc(transport, local_replica, slab_id, &shards);
            abandoned_slabs.insert(slab_id, Arc::new(loc));
            retired_slabs.insert(slab_id);
            cas.seal_slab_for_delete(slab_id);
        }
    }

    ReconciledOpenState {
        max_local_seq,
        abandoned_slabs,
        retired_slabs,
    }
}

fn reconstruct_uncommitted_slab_loc(
    transport: &dyn ShardTransport,
    local_replica: ReplicaId,
    slab_id: SlabId,
    discovered: &[(ReplicaId, u8)],
) -> SlabLoc {
    for &(replica, shard_index) in discovered {
        if let Ok(hdr) = transport.read_local_segment_header(replica, slab_id, shard_index)
            && hdr.slab_id == slab_id
            && !hdr.location.primary_node.is_empty()
            && !hdr.location.shards.is_empty()
        {
            let mut loc = hdr.location;
            for &(rep, idx) in discovered {
                if !loc
                    .shards
                    .iter()
                    .any(|s| s.replica == rep.0 && s.index == idx)
                {
                    loc.shards.push(ShardLoc {
                        index: idx,
                        replica: rep.0,
                        node: "local".into(),
                    });
                }
            }
            return loc;
        }
    }
    let shards = discovered
        .iter()
        .map(|&(rep, idx)| ShardLoc {
            index: idx,
            replica: rep.0,
            node: "local".into(),
        })
        .collect();
    SlabLoc {
        slab_id,
        primary_node: "local".into(),
        primary_replica: local_replica.0,
        shards,
    }
}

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
        let new_slab_id = self.mint_pinned_slab(slab_pins)?;
        let (generation, plan) = self.plan_for_admission(new_slab_id)?;
        match self.retry_fresh_slab(packed, new_slab_id, &plan, &generation, epoch)? {
            Ok(out) => Ok(out),
            Err(failure) => self.degrade_write_failure(failure, epoch, slab_pins),
        }
    }

    /// Mint a fresh local `SlabId`, write-pinned before any shard append or `MetaWal` publication
    /// exposes it in CAS usage, so compaction cannot drain it at `0%` live before `insert_live`.
    fn mint_pinned_slab(&self, slab_pins: &mut SlabWritePinGuard<'_>) -> Result<SlabId> {
        let seq = self.next_local_seq.fetch_add(1, Ordering::AcqRel).max(1);
        let new_slab_id = SlabId((u64::from(self.replica_prefix) << 32) | u64::from(seq));
        slab_pins.pin(new_slab_id)?;
        Ok(new_slab_id)
    }

    /// Rotate `packer` away from any retired, closed, or deletion-sealed slab before staging new
    /// chunks so neither foreground nor compaction packers can reuse a slab undergoing retirement.
    pub(super) fn ensure_open_packer_slab(&self, packer: &mut StripePacker) {
        if packer.has_pending() {
            return;
        }
        loop {
            let slab_id = packer.active_slab_id();
            if self.retired_slabs.read().contains(&slab_id)
                || self.cas.is_slab_sealed_for_delete(slab_id)
                || self.cas.slab_is_closed(slab_id)
            {
                packer.rotate_slab();
            } else {
                break;
            }
        }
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

    /// Canonical abandoned-slab retirement: seal every packer (foreground and compaction), claim
    /// exclusive zero-pin ownership, persist durable `OP_PENDING_DELETE_SLAB` intent BEFORE the
    /// first physical shard unlink, and complete deletion only after every shard is unlinked.
    pub(super) fn reclaim_abandoned_slabs_inner(&self, checkpoint_after: bool) -> Result<usize> {
        if self.abandoned_slabs.lock().is_empty() {
            return Ok(0);
        }
        if self.wal.as_ref().is_some_and(MetaWal::is_fenced) {
            return Ok(0);
        }

        let mut claimed_raw: Vec<(SlabId, Arc<SlabLoc>)> = Vec::new();
        {
            let mut packer = self.packer.lock();
            let mut comp_packer = self.compaction_packer.lock();
            let mut retired = self.retired_slabs.write();
            // Lock order: packer -> compaction_packer -> retired_slabs -> base_pins.state
            //             -> abandoned_slabs / directory / cas.slabs.
            self.cas
                .with_pin_state_mut(|pinned_slabs, sealed_for_delete, active_deletes| {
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
                        // Seal both foreground and compaction packers away from this slab before
                        // relinquishing ownership so no new writer can pack or pin into it.
                        if packer.active_slab_id() == slab_id {
                            if packer.has_pending() {
                                continue;
                            }
                            packer.rotate_slab();
                        }
                        if let Some(cp) = comp_packer.as_ref()
                            && cp.active_slab_id() == slab_id
                        {
                            if cp.has_pending() {
                                continue;
                            }
                            *comp_packer = None;
                        }
                        // Defer until every in-flight writer pin drops and no concurrent deleter
                        // already owns this slab.
                        if pinned_slabs.contains_key(&slab_id) || active_deletes.contains(&slab_id)
                        {
                            continue;
                        }
                        if let Some(loc) = abandoned.remove(&slab_id) {
                            retired.insert(slab_id);
                            sealed_for_delete.insert(slab_id);
                            active_deletes.insert(slab_id);
                            claimed_raw.push((slab_id, loc));
                        }
                    }
                });
        }

        let claimed: Vec<(SlabId, Arc<SlabLoc>, ActiveDeleteGuard<'_>)> = claimed_raw
            .into_iter()
            .map(|(slab_id, loc)| {
                (
                    slab_id,
                    loc,
                    ActiveDeleteGuard::from_claimed(&self.cas, slab_id),
                )
            })
            .collect();

        let mut reclaimed = 0usize;
        let mut first_err: Option<model::Error> = None;
        for (slab_id, loc, guard) in claimed {
            self.slab_plans.lock().remove(&slab_id);
            if let Some(wal) = &self.wal {
                // Durable intent FIRST: record OP_PENDING_DELETE_SLAB before any physical delete.
                match wal.apply_pending_delete_slab(
                    &self.directory,
                    &self.pending_deletes,
                    Arc::clone(&loc),
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        // Authoritative MetaWal/StripeDir already published this slab; never delete.
                        guard.finish_completed();
                        continue;
                    }
                    Err(wal_err) => {
                        if first_err.is_none() {
                            first_err = Some(wal_err);
                        }
                        // Preserve retirement ownership in memory even across failed/fenced WAL
                        // appends; guard drop releases active_deletes while keeping sealed_for_delete.
                        self.abandoned_slabs.lock().entry(slab_id).or_insert(loc);
                        continue;
                    }
                }
            } else {
                if self.directory.locate_arc(slab_id).is_some()
                    || self.cas.slab_usage(slab_id).is_some()
                {
                    guard.finish_completed();
                    continue;
                }
                self.pending_deletes
                    .lock()
                    .insert(slab_id, Arc::clone(&loc));
            }
            match self.execute_pending_slab_delete(slab_id, &loc, guard, checkpoint_after) {
                Ok(()) => reclaimed += 1,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(reclaimed),
        }
    }

    /// Execute physical shard deletion and durable `OP_COMPLETE_DELETE_SLAB` completion for an
    /// exclusively claimed pending-delete slab. Keeps `sealed_for_delete` and `retired_slabs`
    /// active until both physical unlinks and durable completion succeed.
    pub(super) fn execute_pending_slab_delete(
        &self,
        slab_id: SlabId,
        loc: &SlabLoc,
        guard: ActiveDeleteGuard<'_>,
        checkpoint_after: bool,
    ) -> Result<()> {
        if self.cas.slab_pinned(slab_id) {
            return Err(model::Error::Conflict(
                format!("refusing to delete write-pinned slab {}", slab_id.0).into(),
            ));
        }
        self.delete_slab_shards(slab_id, loc)?;
        if let Some(wal) = &self.wal {
            wal.apply_complete_delete_slab(&self.pending_deletes, slab_id)?;
        } else {
            self.pending_deletes.lock().remove(&slab_id);
        }
        self.slab_plans.lock().remove(&slab_id);
        self.retired_slabs.write().remove(&slab_id);
        guard.finish_completed();
        if checkpoint_after && self.wal.is_some() {
            self.checkpoint_wal_if_needed()?;
        }
        Ok(())
    }

    /// Best-effort post-unpin reconciliation: durably enqueue and delete exclusively owned
    /// abandoned slabs without triggering mid-write WAL checkpoints.
    pub(super) fn reclaim_abandoned_slabs(&self) {
        let _ = self.reclaim_abandoned_slabs_inner(false);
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
                let old_slab = failure.packed.header.slab_id;
                {
                    let mut packer = self.packer.lock();
                    let mut comp_packer = self.compaction_packer.lock();
                    self.retired_slabs.write().insert(old_slab);
                    if packer.active_slab_id() == old_slab {
                        packer.rotate_slab();
                    }
                    if comp_packer
                        .as_ref()
                        .is_some_and(|cp| cp.active_slab_id() == old_slab)
                    {
                        *comp_packer = None;
                    }
                }
                let new_slab_id = self.mint_pinned_slab(slab_pins)?;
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
        let new_slab_id = self.mint_pinned_slab(slab_pins)?;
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
