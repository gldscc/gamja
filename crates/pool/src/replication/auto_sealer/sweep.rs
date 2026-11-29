use super::{
    AutoSealReport, AutoSealer, ThrottleState, has_sufficient_domains_with_map,
    reclaim_redundant_local_shards, segment_id_for_ref,
};
use crate::replication::{ClusterSnapshot, LocalShardStore, ManifestStore, SealRequest};
use contracts::replication::{ErasureScheme, SegmentId};
use model::{Error, Result};
use placement::ClusterMap;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    thread,
    time::Duration,
};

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
        if self.stop.load(Ordering::Acquire) || self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        // Phase 1: enumerate closed immutable segments from a short-lived COW snapshot, then drop
        // the snapshot immediately so auto-sealing never pins Online GC epochs.
        let candidates = {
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
            list
        };

        report.segments_inspected = candidates.len() as u64;
        if candidates.is_empty() {
            return Ok(report);
        }

        // Phase 2: filter out already-sealed segments idempotently via Tier 1 ManifestStore.
        let mut unsealed = Vec::new();
        for (seg, seg_id, payload_len) in candidates {
            if manifests.get_manifest(seg_id)?.is_some() {
                report.segments_already_sealed += 1;
                continue;
            }
            unsealed.push((seg, seg_id, payload_len));
        }

        if unsealed.is_empty() {
            return Ok(report);
        }

        // Phase 3: check failure-domain disjointness BEFORE reading any segment bytes.
        // Cleanly skip with ZERO errors on single-node clusters or when healthy disjoint domains
        // are insufficient for the configured EC scheme!
        let mut cluster_map: Option<ClusterMap> = None;
        let (_, probe_seg_id, probe_len) = unsealed[0];
        let probe_shard_bytes = scheme.shard_bytes_for(probe_len)?;
        if !has_sufficient_domains_with_map(
            &mut cluster_map,
            probe_seg_id,
            scheme,
            probe_shard_bytes,
            cluster,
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
        let exclude = BTreeSet::new();
        for (seg, seg_id, payload_len) in unsealed
            .into_iter()
            .take(self.config.max_segments_per_sweep)
        {
            if self.stop.load(Ordering::Acquire)
                || self.store.is_fenced()
                || self.store.is_draining()
            {
                break;
            }
            if manifests.get_manifest(seg_id)?.is_some() {
                report.segments_already_sealed += 1;
                continue;
            }

            let shard_bytes = scheme.shard_bytes_for(payload_len)?;
            if !has_sufficient_domains_with_map(
                &mut cluster_map,
                seg_id,
                scheme,
                shard_bytes,
                cluster,
            ) {
                report.skipped_insufficient_domains += 1;
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // In non-sleep deterministic mode, enforce token bucket before reading segment bytes.
            if !self.config.sleep_on_throttle && !self.try_reserve_nonblocking(payload_len)? {
                report.throttled = true;
                break;
            }

            // Spool closed segment payload in 64 KiB throttled chunks and immediately drop snapshot.
            let work = match TempDirGuard::create(&self.scratch_root, seg_id) {
                Ok(dir) => dir,
                Err(_) => {
                    report.errors += 1;
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let spool_path = work.path().join("closed.seg");
            match self.spool_closed_segment(seg, payload_len, &spool_path) {
                Ok(true) => {}
                Ok(false) => {
                    // Stopped or segment vanished/reclaimed concurrently.
                    if self.stop.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    report.errors += 1;
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            let seal_res = self.sealer.seal_file(
                &spool_path,
                SealRequest {
                    group: self.config.group,
                    segment: seg_id,
                    scheme,
                    targets: &cluster.targets,
                    exclude_replicas: &exclude,
                    stores: &cluster.stores,
                    manifests,
                },
            );
            // Always drop spool temp file immediately once sealing completes or fails.
            drop(work);

            match seal_res {
                Ok(manifest) => {
                    let mut reclaimed = 1u64; // Temp spool copy reclaimed
                    if let Some(local) = local_shards {
                        reclaimed = reclaimed.saturating_add(reclaim_redundant_local_shards(
                            local,
                            &manifest,
                            self.config.local_replica,
                        ));
                    }
                    self.record_sealed(manifest.segment_bytes);
                    report.segments_sealed += 1;
                    report.bytes_sealed =
                        report.bytes_sealed.saturating_add(manifest.segment_bytes);
                    report.local_copies_reclaimed =
                        report.local_copies_reclaimed.saturating_add(reclaimed);
                    report.sealed_manifests.push(manifest);
                }
                Err(Error::Conflict(_)) if manifests.get_manifest(seg_id)?.is_some() => {
                    report.segments_already_sealed += 1;
                }
                Err(Error::ResourceExhausted(_))
                    if !has_sufficient_domains_with_map(
                        &mut cluster_map,
                        seg_id,
                        scheme,
                        shard_bytes,
                        cluster,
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
        }

        Ok(report)
    }

    pub(super) fn try_reserve_nonblocking(&self, needed_bytes: u64) -> Result<bool> {
        let now_ms = self.clock.now_ms();
        let mut state = self.throttle.lock().map_err(|_| poisoned())?;
        refill_tokens(&mut state, now_ms, self.config.max_bytes_per_sec);
        let allowed = state.tokens_bytes >= needed_bytes
            || (needed_bytes > self.config.max_bytes_per_sec
                && state.tokens_bytes >= self.config.max_bytes_per_sec);
        if !allowed {
            return Ok(false);
        }
        spend_tokens(&mut state, needed_bytes, self.config.max_bytes_per_sec);
        Ok(true)
    }

    pub(super) fn acquire_bandwidth(&self, bytes: u64) -> Result<bool> {
        if bytes == 0 {
            return Ok(true);
        }
        if !self.config.sleep_on_throttle {
            return self.try_reserve_nonblocking(bytes);
        }
        let mut remaining = bytes;
        let burst = self.config.max_bytes_per_sec;
        while remaining > 0 {
            if self.stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let step = remaining.min(burst);
            let wait_ms = {
                let now_ms = self.clock.now_ms();
                let mut state = self.throttle.lock().map_err(|_| poisoned())?;
                refill_tokens(&mut state, now_ms, self.config.max_bytes_per_sec);
                if state.tokens_bytes >= step {
                    state.tokens_bytes -= step;
                    remaining -= step;
                    0
                } else {
                    let deficit = step - state.tokens_bytes;
                    let ms = ((u128::from(deficit) * 1000)
                        .div_ceil(u128::from(self.config.max_bytes_per_sec).max(1)))
                        as u64;
                    ms.clamp(1, 20)
                }
            };
            if wait_ms > 0 {
                // Sync auto-sealer rate-limiter sleep inside dedicated pool sweep thread.
                #[allow(clippy::disallowed_methods)]
                thread::sleep(Duration::from_millis(wait_ms));
            }
        }
        Ok(true)
    }
}

fn refill_tokens(state: &mut ThrottleState, now_ms: u64, rate_bytes_per_sec: u64) {
    if now_ms <= state.last_refill_ms {
        return;
    }
    let elapsed_ms = now_ms - state.last_refill_ms;
    let added = ((u128::from(elapsed_ms) * u128::from(rate_bytes_per_sec)) / 1000) as u64;
    state.tokens_bytes = state
        .tokens_bytes
        .saturating_add(added)
        .min(rate_bytes_per_sec);
    state.last_refill_ms = now_ms;
}

fn spend_tokens(state: &mut ThrottleState, spent: u64, rate_bytes_per_sec: u64) {
    if spent <= state.tokens_bytes {
        state.tokens_bytes -= spent;
    } else {
        let deficit = spent - state.tokens_bytes;
        state.tokens_bytes = 0;
        let debt_ms = ((u128::from(deficit) * 1000) / u128::from(rate_bytes_per_sec).max(1)) as u64;
        state.last_refill_ms = state.last_refill_ms.saturating_add(debt_ms);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(root: &Path, segment: SegmentId) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = root.join(format!(
            "{}-{:016x}",
            segment.to_hex(),
            u64::from_be_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("Tier 2 auto-sealer throttle mutex poisoned".into())
}
