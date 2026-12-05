use super::{
    AutoSealReport, AutoSealer, has_sufficient_domains_with_map, reclaim_redundant_local_shards,
    segment_id_for_ref,
};
use crate::{ClusterSnapshot, LocalShardStore, ManifestStore, SealRequest, sealer::TempDirGuard};
use contracts::replication::{ErasureScheme, SegmentId};
use model::{BandwidthBucket, Error, Result};
use placement::{ClusterMap, PlacementPolicy};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    sync::{Arc, atomic::Ordering},
};
use volume::SegmentRef;

struct SweepContext<'a> {
    manifests: &'a dyn ManifestStore,
    cluster: &'a ClusterSnapshot,
    local_shards: Option<&'a LocalShardStore>,
    scheme: ErasureScheme,
    policy: Arc<PlacementPolicy>,
    exclude: BTreeSet<contracts::replication::ReplicaId>,
}

impl AutoSealer {
    pub(super) fn sweep_store_inner(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
        segment_filter: Option<SegmentId>,
        scheme: ErasureScheme,
        dry_run: bool,
    ) -> Result<AutoSealReport> {
        let mut report = AutoSealReport::default();
        if self.should_abort_sweep() {
            return Ok(report);
        }

        // Phase 1: enumerate closed immutable segments from a short-lived COW snapshot, then drop
        // the snapshot immediately so auto-sealing never pins Online GC epochs.
        let candidates = self.collect_closed_candidates(segment_filter)?;
        report.segments_inspected = candidates.len() as u64;
        if candidates.is_empty() {
            return Ok(report);
        }

        // Phase 2: filter out already-sealed segments idempotently via Tier 1 ManifestStore.
        let unsealed = filter_unsealed_candidates(manifests, candidates, &mut report)?;
        if unsealed.is_empty() {
            return Ok(report);
        }

        // Phase 3: check failure-domain disjointness BEFORE reading any segment bytes.
        // Cleanly skip with ZERO errors on single-node clusters or when healthy disjoint domains
        // are insufficient for the configured EC scheme!
        let policy = self.placement_policy.load_full();
        let mut cluster_map: Option<ClusterMap> = None;
        let (_, probe_seg_id, probe_len) = unsealed[0];
        let probe_shard_bytes = scheme.shard_bytes_for(probe_len)?;
        if !has_sufficient_domains_with_map(
            &mut cluster_map,
            probe_seg_id,
            scheme,
            probe_shard_bytes,
            cluster,
            policy.as_ref(),
        ) {
            report.skipped_insufficient_domains = unsealed.len() as u64;
            if !dry_run {
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(report);
        }

        if dry_run {
            return Ok(report);
        }

        // Phase 4: stream, encode, push shards, commit RPL1 manifest, and reclaim redundant local
        // copies for up to `max_segments_per_sweep` closed segments.
        let ctx = SweepContext {
            manifests,
            cluster,
            local_shards,
            scheme,
            policy,
            exclude: BTreeSet::new(),
        };
        for candidate in unsealed
            .into_iter()
            .take(self.config.max_segments_per_sweep)
        {
            if self.should_abort_sweep() {
                break;
            }
            if let ControlFlow::Break(()) =
                self.seal_sweep_candidate(&ctx, candidate, &mut cluster_map, &mut report)?
            {
                break;
            }
        }

        Ok(report)
    }

    fn should_abort_sweep(&self) -> bool {
        self.stop.load(Ordering::Acquire) || self.store.is_fenced() || self.store.is_draining()
    }

    fn collect_closed_candidates(
        &self,
        segment_filter: Option<SegmentId>,
    ) -> Result<Vec<(SegmentRef, SegmentId, u64)>> {
        let snap = self.store.snapshot()?;
        let mut closed = snap.allocated_closed_segments(snap.generation().saturating_add(1))?;
        closed.sort_unstable();
        closed.dedup();
        let mut list = Vec::new();
        for seg in closed {
            let seg_id = segment_id_for_ref(self.config.group, seg);
            if segment_filter.is_some_and(|want| want != seg_id) {
                continue;
            }
            let payload_len = match snap.closed_segment_payload_len(seg) {
                Ok(len) if len > 0 => len,
                Ok(_) | Err(Error::NotFound) | Err(Error::Conflict(_)) => continue,
                Err(err) => return Err(err),
            };
            list.push((seg, seg_id, payload_len));
        }
        Ok(list)
    }

    fn seal_sweep_candidate(
        &self,
        ctx: &SweepContext<'_>,
        (seg, seg_id, payload_len): (SegmentRef, SegmentId, u64),
        cluster_map: &mut Option<ClusterMap>,
        report: &mut AutoSealReport,
    ) -> Result<ControlFlow<()>> {
        if ctx.manifests.get_manifest(seg_id)?.is_some() {
            report.segments_already_sealed += 1;
            return Ok(ControlFlow::Continue(()));
        }

        let shard_bytes = ctx.scheme.shard_bytes_for(payload_len)?;
        if !has_sufficient_domains_with_map(
            cluster_map,
            seg_id,
            ctx.scheme,
            shard_bytes,
            ctx.cluster,
            ctx.policy.as_ref(),
        ) {
            report.skipped_insufficient_domains += 1;
            self.skipped_insufficient_domains_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(ControlFlow::Continue(()));
        }

        // In non-sleep deterministic mode, enforce token bucket before reading segment bytes.
        if !self.config.sleep_on_throttle && !self.try_reserve_nonblocking(payload_len)? {
            report.throttled = true;
            return Ok(ControlFlow::Break(()));
        }

        let Ok(work) = TempDirGuard::create(&self.scratch_root, seg_id) else {
            report.errors += 1;
            self.errors_total.fetch_add(1, Ordering::Relaxed);
            return Ok(ControlFlow::Continue(()));
        };
        let spool_path = work.path().join("closed.seg");
        match self.spool_closed_segment(seg, payload_len, &spool_path) {
            Ok(true) => {}
            Ok(false) => {
                return Ok(if self.stop.load(Ordering::Acquire) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                });
            }
            Err(_) => {
                report.errors += 1;
                self.errors_total.fetch_add(1, Ordering::Relaxed);
                return Ok(ControlFlow::Continue(()));
            }
        }

        let seal_res = self.sealer.seal_file_with_policy(
            &spool_path,
            SealRequest {
                group: self.config.group,
                segment: seg_id,
                scheme: ctx.scheme,
                targets: &ctx.cluster.targets,
                exclude_replicas: &ctx.exclude,
                stores: &ctx.cluster.stores,
                manifests: ctx.manifests,
            }
            .with_cluster_map(cluster_map.as_ref()),
            ctx.policy.as_ref(),
        );
        // Always drop spool temp file immediately once sealing completes or fails.
        drop(work);

        match seal_res {
            Ok(manifest) => {
                let mut reclaimed = 1u64;
                if let Some(local) = ctx.local_shards {
                    reclaimed = reclaimed.saturating_add(reclaim_redundant_local_shards(
                        local,
                        &manifest,
                        self.config.local_replica,
                    ));
                }
                self.record_sealed(manifest.segment_bytes);
                report.segments_sealed += 1;
                report.bytes_sealed = report.bytes_sealed.saturating_add(manifest.segment_bytes);
                report.local_copies_reclaimed =
                    report.local_copies_reclaimed.saturating_add(reclaimed);
                report.sealed_manifests.push(manifest);
            }
            Err(Error::Conflict(_)) if ctx.manifests.get_manifest(seg_id)?.is_some() => {
                report.segments_already_sealed += 1;
            }
            Err(Error::ResourceExhausted(_))
                if !has_sufficient_domains_with_map(
                    cluster_map,
                    seg_id,
                    ctx.scheme,
                    shard_bytes,
                    ctx.cluster,
                    ctx.policy.as_ref(),
                ) =>
            {
                report.skipped_insufficient_domains += 1;
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                report.errors += 1;
                self.errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    pub(super) fn try_reserve_nonblocking(&self, needed_bytes: u64) -> Result<bool> {
        Ok(self.throttle.lock().try_acquire(needed_bytes))
    }

    pub(super) fn acquire_bandwidth(&self, bytes: u64) -> Result<bool> {
        if bytes == 0 {
            return Ok(true);
        }
        if !self.config.sleep_on_throttle {
            return self.try_reserve_nonblocking(bytes);
        }
        BandwidthBucket::acquire_interruptible_with(bytes, &self.stop, |rem| {
            Ok(self.throttle.lock().try_consume_bounded(rem))
        })
    }
}

fn filter_unsealed_candidates(
    manifests: &dyn ManifestStore,
    candidates: Vec<(SegmentRef, SegmentId, u64)>,
    report: &mut AutoSealReport,
) -> Result<Vec<(SegmentRef, SegmentId, u64)>> {
    let mut unsealed = Vec::new();
    for (seg, seg_id, payload_len) in candidates {
        if manifests.get_manifest(seg_id)?.is_some() {
            report.segments_already_sealed += 1;
            continue;
        }
        unsealed.push((seg, seg_id, payload_len));
    }
    Ok(unsealed)
}
