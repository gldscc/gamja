//! Dedicated approval workers and 2-Tier Asymmetric Replication lifecycle for `gamja-agent`.

use crate::config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole, encode_hex};
use contracts::{
    agent::{
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    replication::{
        AuthorityTerm, AutoSealStats, ErasureScheme, MAX_SEGMENT_BYTES, OrphanShardGcStats,
        PeerStatus, QuorumReplica, ReconcileReport, ReplicaId, ReplicationStatus, SegmentId,
        ShardKey, ShardStore, StripeManifest,
    },
};
use model::{Error, Result, io};
use placement::replication::ReplicaTarget;
use pool::{
    approval::{Owner, Runtime},
    replication::{
        AutoSealReport, AutoSealer, AutoSealerConfig, CatchupLog, Clock, ClusterSnapshot,
        LocalShardStore, OrphanShardGc, OrphanShardGcConfig, QuorumConfig, QuorumCoordinator,
        QuorumPeer, ReplState, ReplicaApplier, RetireStripeReport, ReverseScrubReport,
        SegmentSealer, SelfHealer, SweepPendingDeletesReport, SystemClock,
    },
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use transport::ReplicationClient;
use volume::budget::MemoryLease;

const DISPATCH_WAIT: Duration = Duration::from_millis(50);
const CHECKPOINT_WAIT: Duration = Duration::from_millis(250);
const WORKER_STATE_BYTES: usize = 4096;
const HEALER_STATE_BYTES: usize = 4096;
const AUTO_SEAL_STATE_BYTES: usize = 4096;
const ORPHAN_GC_STATE_BYTES: usize = 4096;
const MAX_STOPPING_CONTENTION_RETRIES: usize = 200;

/// Combined summary of one orphan shard GC tick (remote `DeleteShard` sweep + local reverse-scrub).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanGcTickReport {
    pub pending_sweep: Option<SweepPendingDeletesReport>,
    pub reverse_scrub: ReverseScrubReport,
}

const PROBE_KEY: ShardKey = ShardKey {
    segment: SegmentId([0xff; 16]),
    shard_index: 0,
};

// ---------------------------------------------------------------------------
// Dedicated OS Approval Dispatch & Checkpoint Workers
// ---------------------------------------------------------------------------

pub struct ApprovalWorkers {
    workers: Vec<RuntimeWorkers>,
    failed: Arc<AtomicBool>,
}

struct RuntimeWorkers {
    runtime: Arc<Runtime>,
    stop_checkpoint: Arc<AtomicBool>,
    dispatch: Vec<JoinHandle<()>>,
    checkpoint: Option<JoinHandle<()>>,
    _memory: MemoryLease,
}

struct PanicGuard<'a> {
    failed: &'a AtomicBool,
    runtime: &'a Runtime,
    armed: bool,
}

impl<'a> PanicGuard<'a> {
    fn new(failed: &'a AtomicBool, runtime: &'a Runtime) -> Self {
        Self {
            failed,
            runtime,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.store(true, Ordering::Release);
            self.runtime.notify_checkpoint();
        }
    }
}

impl ApprovalWorkers {
    pub fn start(owners: &[(&Owner, usize)]) -> Result<Self> {
        let failed = Arc::new(AtomicBool::new(false));
        let mut set = Self {
            workers: Vec::new(),
            failed: failed.clone(),
        };
        for (index, (owner, requested_dispatch)) in owners.iter().enumerate() {
            let runtime = owner.runtime();
            let dispatch_count = (*requested_dispatch).clamp(1, 2);
            let memory = runtime
                .pool()
                .raw_store()
                .reserve_memory(WORKER_STATE_BYTES * (dispatch_count + 1))?;
            let stop_checkpoint = Arc::new(AtomicBool::new(false));
            let mut entry = RuntimeWorkers {
                runtime: runtime.clone(),
                stop_checkpoint: stop_checkpoint.clone(),
                dispatch: Vec::with_capacity(dispatch_count),
                checkpoint: None,
                _memory: memory,
            };
            for slot in 0..dispatch_count {
                let worker_runtime = runtime.clone();
                let worker_failed = failed.clone();
                let handle = match thread::Builder::new()
                    .name(format!("gamja-apv-d-{index}-{slot}"))
                    .spawn(move || dispatch_loop(worker_runtime, worker_failed))
                {
                    Ok(handle) => handle,
                    Err(error) => {
                        set.workers.push(entry);
                        return Err(error.into());
                    }
                };
                entry.dispatch.push(handle);
            }
            let worker_runtime = runtime.clone();
            let worker_failed = failed.clone();
            let handle = match thread::Builder::new()
                .name(format!("gamja-apv-c-{index}"))
                .spawn(move || checkpoint_loop(worker_runtime, stop_checkpoint, worker_failed))
            {
                Ok(handle) => handle,
                Err(error) => {
                    set.workers.push(entry);
                    return Err(error.into());
                }
            };
            entry.checkpoint = Some(handle);
            set.workers.push(entry);
        }
        Ok(set)
    }

    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn shutdown(&mut self) -> Result<()> {
        let workers = std::mem::take(&mut self.workers);
        if workers.is_empty() {
            return if self.has_failed() {
                Err(Error::OutcomeUnknown(
                    "shared approval worker stopped; reopen the Store".into(),
                ))
            } else {
                Ok(())
            };
        }
        let mut failure = None;
        for worker in &workers {
            capture(&mut failure, worker.runtime.close_admission());
        }
        for mut worker in workers {
            for handle in worker.dispatch.drain(..) {
                if handle.join().is_err() {
                    self.failed.store(true, Ordering::Release);
                    capture(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "shared approval dispatch worker panicked".into(),
                        )),
                    );
                }
            }
            worker.stop_checkpoint.store(true, Ordering::Release);
            worker.runtime.notify_checkpoint();
            if let Some(handle) = worker.checkpoint.take()
                && handle.join().is_err()
            {
                self.failed.store(true, Ordering::Release);
                capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "shared approval checkpoint worker panicked".into(),
                    )),
                );
            }
        }
        if self.has_failed() {
            capture(
                &mut failure,
                Err(Error::OutcomeUnknown(
                    "shared approval worker stopped; reopen the Store".into(),
                )),
            );
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for ApprovalWorkers {
    fn drop(&mut self) {
        if !self.workers.is_empty() {
            let _ = self.shutdown();
        }
    }
}

fn dispatch_loop(runtime: Arc<Runtime>, failed: Arc<AtomicBool>) {
    let mut guard = PanicGuard::new(&failed, &runtime);
    loop {
        match runtime.dispatch_batch(DISPATCH_WAIT) {
            Ok(count) if count > 0 => continue,
            Ok(_) => match runtime.is_closed_and_idle() {
                Ok(true) => break,
                Ok(false) => {
                    if runtime
                        .pending_status()
                        .is_ok_and(|status| status.max_occupied() >= status.max_lane / 2)
                    {
                        runtime.notify_checkpoint();
                    }
                }
                Err(_) => {
                    failed.store(true, Ordering::Release);
                    runtime.notify_checkpoint();
                    break;
                }
            },
            Err(_) => {
                failed.store(true, Ordering::Release);
                runtime.notify_checkpoint();
                break;
            }
        }
    }
    guard.disarm();
}

fn checkpoint_loop(
    runtime: Arc<Runtime>,
    stop_checkpoint: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime);
    let batch = runtime.checkpoint_batch_limit();
    let mut stopping_retries = 0usize;
    loop {
        let stopping = stop_checkpoint.load(Ordering::Acquire);
        let pending = match runtime.pending_status() {
            Ok(status) => status.total,
            Err(_) => {
                failed.store(true, Ordering::Release);
                break;
            }
        };
        if pending > 0 {
            match io::with_class(io::Class::Background, || runtime.checkpoint(batch)) {
                Ok(0) => {
                    if stopping {
                        break;
                    }
                }
                Ok(_) => {
                    stopping_retries = 0;
                    continue;
                }
                Err(Error::ResourceExhausted(message))
                    if is_retryable_checkpoint(&message) && runtime.require_healthy().is_ok() =>
                {
                    if stopping {
                        stopping_retries += 1;
                        if stopping_retries > MAX_STOPPING_CONTENTION_RETRIES {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    } else {
                        thread::sleep(Duration::from_millis(2));
                    }
                    continue;
                }
                Err(Error::ResourceExhausted(_))
                    if !stopping && runtime.require_healthy().is_ok() =>
                {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => {
                    if !(stopping && runtime.require_healthy().is_ok()) {
                        failed.store(true, Ordering::Release);
                    }
                    break;
                }
            }
        }
        if stopping {
            break;
        }
        if runtime.require_healthy().is_err() {
            failed.store(true, Ordering::Release);
            break;
        }
        runtime.wait_checkpoint(CHECKPOINT_WAIT);
    }
    guard.disarm();
}

fn is_retryable_checkpoint(message: &str) -> bool {
    matches!(
        message,
        "approval checkpoint is busy"
            | "approval checkpoint cut changed"
            | "raw writer is busy"
            | "raw writer wait timed out"
            | "raw writer waiter limit reached"
            | "writer admission ticket exhausted"
    )
}

// ---------------------------------------------------------------------------
// 2-Tier Asymmetric Replication Cluster (mounted on :7000 MultiplexServices)
// ---------------------------------------------------------------------------

struct PeerEndpoint {
    config: ReplicationPeer,
    client: Arc<ReplicationClient>,
}

pub struct ReplicationCluster {
    config: ReplicationConfig,
    ec: EcSettings,
    node_id: String,
    rack: Option<String>,
    pool_id_hex: String,
    runtime: Arc<Runtime>,
    clock: Arc<dyn Clock>,
    local_shards: Arc<LocalShardStore>,
    healer: Arc<SelfHealer>,
    sealer: Arc<SegmentSealer>,
    auto_sealer: Arc<AutoSealer>,
    orphan_gc: Arc<OrphanShardGc>,
    coordinator: Option<Arc<QuorumCoordinator>>,
    applier: Arc<ReplicaApplier>,
    peers: Vec<PeerEndpoint>,
    reconcile_lock: Mutex<()>,
    auto_seal_lock: Mutex<()>,
    orphan_gc_lock: Mutex<()>,
}

impl ReplicationCluster {
    pub fn open(
        node_id: &str,
        rack: &str,
        config: &ReplicationConfig,
        ec: &EcSettings,
        owner: &Owner,
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
    ) -> Result<Arc<Self>> {
        let runtime = owner.runtime().clone();
        let store = owner.raw_store();
        let pool_id_hex = encode_hex(&owner.id());

        let state = Arc::new(ReplState::new(store.clone()));
        let local_shards = Arc::new(LocalShardStore::open(
            config.replica_id,
            config.shard_directory.clone(),
            store.clone(),
        )?);
        let catchup = Arc::new(CatchupLog::open(
            config.catchup_directory.clone(),
            store.clone(),
            config.max_catchup_bytes,
        )?);

        if config.role == ReplicationRole::Follower {
            state.ensure_meta(
                config.group_id,
                config.replica_id,
                AuthorityTerm(config.term),
            )?;
        }

        let applier = Arc::new(ReplicaApplier::new(
            config.group_id,
            config.replica_id,
            runtime.clone(),
            state.clone(),
            catchup.clone(),
        )?);

        let mut peers = Vec::with_capacity(config.peers.len());
        for peer_cfg in &config.peers {
            let client = Arc::new(peer_cfg.connect(config.rpc_timeout(), tls, bearer)?);
            peers.push(PeerEndpoint {
                config: peer_cfg.clone(),
                client,
            });
        }

        let coordinator = if config.role == ReplicationRole::Primary {
            let quorum_peers: Vec<QuorumPeer> = peers
                .iter()
                .filter(|peer| peer.config.quorum)
                .map(|peer| QuorumPeer {
                    replica: peer.config.replica_id,
                    node: peer.config.node.clone(),
                    client: peer.client.clone(),
                })
                .collect();
            let mut quorum_cfg = QuorumConfig::new(
                config.group_id,
                config.replica_id,
                AuthorityTerm(config.term),
            );
            quorum_cfg.rpc_timeout = config.rpc_timeout();
            let coord = QuorumCoordinator::new(
                quorum_cfg,
                quorum_peers,
                state.clone(),
                catchup,
                runtime.last_order(),
                AuthorityTerm(runtime.last_term()),
            )?;
            applier.attach_coordinator(&coord);
            runtime.attach_quorum(coord.clone())?;
            Some(coord)
        } else {
            None
        };

        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let healer = Arc::new(
            SelfHealer::new(store.clone(), config.reconcile.clone(), clock.clone())?
                .with_orphan_delete_grace_ms(ec.orphan_grace_ms())?,
        );
        let sealer = Arc::new(SegmentSealer::new(
            store.clone(),
            config.shard_directory.clone(),
        )?);
        let mut auto_seal_cfg =
            AutoSealerConfig::new(config.group_id, config.replica_id, config.erasure);
        auto_seal_cfg.max_bytes_per_sec = ec.auto_seal_max_bytes_per_sec();
        let auto_sealer = Arc::new(AutoSealer::new(
            store,
            sealer.clone(),
            config.shard_directory.clone(),
            auto_seal_cfg,
            clock.clone(),
        )?);
        let orphan_gc = Arc::new(OrphanShardGc::new(
            state,
            OrphanShardGcConfig {
                grace_window_ms: ec.orphan_grace_ms(),
                ..OrphanShardGcConfig::default()
            },
        )?);

        Ok(Arc::new(Self {
            config: config.clone(),
            ec: *ec,
            node_id: node_id.to_owned(),
            rack: (!rack.is_empty()).then(|| rack.to_owned()),
            pool_id_hex,
            runtime,
            clock,
            local_shards,
            healer,
            sealer,
            auto_sealer,
            orphan_gc,
            coordinator,
            applier,
            peers,
            reconcile_lock: Mutex::new(()),
            auto_seal_lock: Mutex::new(()),
            orphan_gc_lock: Mutex::new(()),
        }))
    }

    pub fn quorum_service(&self) -> Arc<dyn QuorumReplica> {
        self.applier.clone()
    }

    pub fn shard_service(&self) -> Arc<dyn ShardStore> {
        self.local_shards.clone()
    }

    pub fn role(&self) -> ReplicationRole {
        self.config.role
    }

    pub fn sweep_interval(&self) -> Option<Duration> {
        (self.config.role == ReplicationRole::Primary
            && self.config.reconcile.sweep_interval_ms > 0)
            .then(|| Duration::from_millis(self.config.reconcile.sweep_interval_ms))
    }

    pub fn auto_seal_interval(&self) -> Option<Duration> {
        (self.config.role == ReplicationRole::Primary
            && self.ec.auto_seal_enabled
            && self.ec.auto_seal_interval_secs > 0)
            .then(|| Duration::from_secs(self.ec.auto_seal_interval_secs))
    }

    pub fn orphan_scrub_interval(&self) -> Option<Duration> {
        (self.ec.orphan_scrub_interval_secs > 0)
            .then(|| Duration::from_secs(self.ec.orphan_scrub_interval_secs))
    }

    pub fn request_auto_seal_stop(&self) {
        self.auto_sealer.request_stop();
    }

    pub fn auto_seal_stats(&self) -> AutoSealStats {
        self.auto_sealer.stats()
    }

    pub fn orphan_gc_stats(&self) -> OrphanShardGcStats {
        self.orphan_gc.stats_snapshot()
    }

    pub fn local_shards(&self) -> &Arc<LocalShardStore> {
        &self.local_shards
    }

    pub fn startup_follower_catchup(&self) -> Result<()> {
        if self.config.role != ReplicationRole::Follower {
            return Ok(());
        }
        let initial_order = self.applier.applied_order();
        let mut pruned_conflict: Option<Error> = None;
        for peer in self.peers.iter().filter(|peer| peer.config.quorum) {
            match self.applier.catch_up_from(peer.client.as_ref()) {
                Ok(report) => {
                    if report.applied_entries > 0 {
                        eprintln!(
                            "gamja-agent: follower caught up from {}: entries={} order={} term={}",
                            peer.config.node,
                            report.applied_entries,
                            report.durable_order,
                            report.term
                        );
                    }
                }
                Err(Error::Conflict(message))
                    if message.contains("lags behind leader earliest retained order") =>
                {
                    if pruned_conflict.is_none() {
                        pruned_conflict = Some(Error::Conflict(message));
                    }
                }
                Err(_) => {}
            }
        }
        if let Some(conflict) = pruned_conflict
            && self.applier.applied_order() == initial_order
        {
            return Err(conflict);
        }
        Ok(())
    }

    pub fn status(&self) -> Result<ReplicationStatus> {
        let (local_shards, local_shard_bytes) = self.local_shards.stats()?;
        let stripe_manifests = self.runtime.count_stripe_manifests()?;
        let last_reconcile = self.healer.last_report();
        let applied_order = self.applier.applied_order();
        let (term, committed_order, fenced, peers) = if let Some(coord) = &self.coordinator {
            let mut statuses = coord.peer_statuses();
            for peer in &self.peers {
                if !peer.config.quorum {
                    statuses.push(PeerStatus {
                        replica: peer.config.replica_id,
                        node: peer.config.node.clone(),
                        reachable: !peer.config.unhealthy,
                        durable_order: 0,
                    });
                }
            }
            (
                coord.current_term(),
                coord.committed_order(),
                coord.is_stepped_down() || self.runtime.require_healthy().is_err(),
                statuses,
            )
        } else {
            let term = self.applier.current_term()?;
            let committed_order = self.applier.committed_order();
            let fenced = self.runtime.require_healthy().is_err();
            let peers = self
                .peers
                .iter()
                .map(|peer| PeerStatus {
                    replica: peer.config.replica_id,
                    node: peer.config.node.clone(),
                    reachable: !peer.config.unhealthy,
                    durable_order: 0,
                })
                .collect();
            (term, committed_order, fenced, peers)
        };
        Ok(ReplicationStatus {
            role: self.config.role.to_contract(),
            group: self.config.group_id,
            replica: self.config.replica_id,
            term,
            committed_order,
            applied_order,
            fenced,
            peers,
            local_shards,
            local_shard_bytes,
            stripe_manifests,
            last_reconcile,
            auto_seal: self.auto_sealer.stats(),
            orphan_gc: self.orphan_gc.stats_snapshot(),
        })
    }

    pub fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.require_active_primary()?;
        let _guard = self
            .reconcile_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("reconcile mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        self.healer.sweep(self.runtime.as_ref(), &snapshot)
    }

    pub fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("step-down group_id mismatch"));
        }
        let coord = self.coordinator.as_ref().ok_or_else(|| {
            Error::Conflict("planned_step_down requires a Primary replica".into())
        })?;
        let (fenced_term, final_order) = coord.planned_step_down(
            req.expected_term,
            Duration::from_millis(req.drain_timeout_ms),
        )?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    pub fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("promote_term group_id mismatch"));
        }
        let durable_order = self
            .applier
            .promote_to_term(req.new_term, req.min_required_order)?;
        Ok(PromoteTermReply {
            term: req.new_term,
            leader: self.config.replica_id,
            durable_order,
        })
    }

    pub fn seal_segment(&self, req: SealSegmentRequest) -> Result<SealSegmentReport> {
        req.validate()?;
        self.require_active_primary()?;
        let _guard = self
            .auto_seal_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("auto-seal mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        let report = self.auto_sealer.sweep_store_with_options(
            self.runtime.as_ref(),
            &snapshot,
            Some(self.local_shards.as_ref()),
            req.segment,
            req.scheme,
            req.dry_run,
        )?;
        let detail = if req.dry_run {
            let manifests = self.runtime.count_stripe_manifests()?;
            format!(
                "dry_run ok; existing stripe manifests={manifests} inspected={} already_sealed={} skipped_insufficient_domains={}",
                report.segments_inspected,
                report.segments_already_sealed,
                report.skipped_insufficient_domains
            )
        } else if report.segments_sealed > 0 {
            format!(
                "sealed {} closed segment(s) ({} bytes)",
                report.segments_sealed, report.bytes_sealed
            )
        } else if report.skipped_insufficient_domains > 0 {
            format!(
                "skipped {} closed segment(s): insufficient healthy disjoint failure domains",
                report.skipped_insufficient_domains
            )
        } else {
            "no unsealed closed segments queued".into()
        };
        Ok(SealSegmentReport {
            segments_sealed: report.segments_sealed,
            bytes_sealed: report.bytes_sealed,
            detail,
        })
    }

    pub fn trigger_auto_seal(&self) -> Result<AutoSealReport> {
        self.require_active_primary()?;
        let _guard = self
            .auto_seal_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("auto-seal mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        self.auto_sealer.sweep_store(
            self.runtime.as_ref(),
            &snapshot,
            Some(self.local_shards.as_ref()),
        )
    }

    pub fn try_auto_seal_tick(&self) -> Result<Option<AutoSealReport>> {
        if self.require_active_primary().is_err() {
            return Ok(None);
        }
        let Ok(_guard) = self.auto_seal_lock.try_lock() else {
            return Ok(None);
        };
        let snapshot = self.build_cluster_snapshot()?;
        self.auto_sealer
            .sweep_store(
                self.runtime.as_ref(),
                &snapshot,
                Some(self.local_shards.as_ref()),
            )
            .map(Some)
    }

    pub fn trigger_orphan_gc(&self) -> Result<OrphanGcTickReport> {
        let _guard = self
            .orphan_gc_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("orphan-gc mutex poisoned".into()))?;
        self.run_orphan_gc_locked()
    }

    pub fn try_orphan_gc_tick(&self) -> Result<Option<OrphanGcTickReport>> {
        let Ok(_guard) = self.orphan_gc_lock.try_lock() else {
            return Ok(None);
        };
        self.run_orphan_gc_locked().map(Some)
    }

    pub fn retire_stripe(&self, segment: SegmentId) -> Result<RetireStripeReport> {
        self.require_active_primary()?;
        let _guard = self
            .orphan_gc_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("orphan-gc mutex poisoned".into()))?;
        self.orphan_gc
            .retire_stripe(self.runtime.as_ref(), segment, self.clock.now_ms())
    }

    fn run_orphan_gc_locked(&self) -> Result<OrphanGcTickReport> {
        self.runtime.require_healthy()?;
        let now_ms = self.clock.now_ms();
        let pending_sweep = if self.require_active_primary().is_ok() {
            let stores = self.shard_store_map();
            Some(self.orphan_gc.sweep_pending_deletes_checked(
                &stores,
                Some(self.runtime.as_ref()),
                now_ms,
            )?)
        } else {
            None
        };
        let reverse_scrub = self.orphan_gc.reverse_scrub_local(
            &self.local_shards,
            self.runtime.as_ref(),
            now_ms,
        )?;
        Ok(OrphanGcTickReport {
            pending_sweep,
            reverse_scrub,
        })
    }

    fn shard_store_map(&self) -> BTreeMap<ReplicaId, Arc<dyn ShardStore>> {
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        stores.insert(self.config.replica_id, self.local_shards.clone());
        for peer in &self.peers {
            stores.insert(peer.config.replica_id, peer.client.clone());
        }
        stores
    }

    pub fn seal_segment_bytes(
        &self,
        segment: SegmentId,
        bytes: &[u8],
        scheme: Option<ErasureScheme>,
    ) -> Result<StripeManifest> {
        self.require_active_primary()?;
        let _guard = self
            .reconcile_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("reconcile mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        let exclude = std::collections::BTreeSet::new();
        self.sealer.seal_bytes(
            bytes,
            pool::replication::SealRequest {
                group: self.config.group_id,
                segment,
                scheme: scheme.unwrap_or(self.config.erasure),
                targets: &snapshot.targets,
                exclude_replicas: &exclude,
                stores: &snapshot.stores,
                manifests: self.runtime.as_ref(),
            },
        )
    }

    pub fn shutdown_coordinator(&self) {
        if let Some(coord) = &self.coordinator {
            coord.shutdown();
        }
    }

    fn require_active_primary(&self) -> Result<&Arc<QuorumCoordinator>> {
        let coord = self.coordinator.as_ref().ok_or_else(|| {
            Error::Conflict("operation requires an active primary replication role".into())
        })?;
        if coord.is_stepped_down() {
            return Err(Error::Conflict(
                "primary replica has stepped down due to a higher authority term".into(),
            ));
        }
        self.runtime.require_healthy()?;
        Ok(coord)
    }

    fn build_cluster_snapshot(&self) -> Result<ClusterSnapshot> {
        let (_, local_shard_bytes) = self.local_shards.stats()?;
        let pool_capacity: u64 = self
            .runtime
            .pool()
            .stats()
            .map(|stats| stats.devices.iter().map(|d| d.capacity).sum())
            .unwrap_or(0);
        let local_capacity = pool_capacity.max(MAX_SEGMENT_BYTES.saturating_mul(2));
        let local_unavailable = local_shard_bytes.min(local_capacity.saturating_sub(1));

        let reachability: Vec<bool> = thread::scope(|scope| {
            let handles: Vec<_> = self
                .peers
                .iter()
                .map(|peer| {
                    let statically_unhealthy = peer.config.unhealthy;
                    let client = peer.client.clone();
                    scope.spawn(move || {
                        if statically_unhealthy {
                            return false;
                        }
                        matches!(
                            client.head_shard(PROBE_KEY, false),
                            Ok(_) | Err(Error::NotFound)
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or(false))
                .collect()
        });

        let mut targets = Vec::with_capacity(1 + self.peers.len());
        let mut stores = BTreeMap::<_, Arc<dyn ShardStore>>::new();
        targets.push(ReplicaTarget {
            replica: self.config.replica_id,
            pool: self.pool_id_hex.clone(),
            node: self.node_id.clone(),
            rack: self.rack.clone(),
            backing_devices: self.config.backing_devices.clone(),
            capacity_bytes: local_capacity,
            unavailable_bytes: local_unavailable,
            weight: 1,
            draining: false,
            unhealthy: false,
        });
        stores.insert(self.config.replica_id, self.local_shards.clone());

        for (peer, reachable) in self.peers.iter().zip(reachability) {
            targets.push(ReplicaTarget {
                replica: peer.config.replica_id,
                pool: peer.config.pool_id_hex(),
                node: peer.config.node.clone(),
                rack: peer.config.rack.clone(),
                backing_devices: peer.config.backing_devices.clone(),
                capacity_bytes: peer.config.capacity_bytes,
                unavailable_bytes: peer.config.unavailable_bytes,
                weight: peer.config.weight,
                draining: peer.config.draining,
                unhealthy: peer.config.unhealthy || !reachable,
            });
            stores.insert(peer.config.replica_id, peer.client.clone());
        }
        Ok(ClusterSnapshot { targets, stores })
    }
}

pub struct HealerWorker {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl HealerWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let lease = store.reserve_memory(HEALER_STATE_BYTES)?;
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_stop = stop.clone();
        let handle = thread::Builder::new()
            .name("gamja-repl-healer".into())
            .spawn(move || {
                let _lease = lease;
                let (lock, cvar) = &*worker_stop;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    let (guard, timeout) = match cvar.wait_timeout(guard, interval) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    if !timeout.timed_out() {
                        continue;
                    }
                    if cluster
                        .coordinator
                        .as_ref()
                        .is_some_and(|coord| coord.is_stepped_down())
                    {
                        continue;
                    }
                    if let Err(err) = cluster.trigger_reconcile() {
                        eprintln!("gamja-agent: self-healer sweep skipped: {err}");
                    }
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        if let Ok(mut stopped) = self.stop.0.lock() {
            *stopped = true;
            self.stop.1.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for HealerWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct AutoSealWorker {
    cluster: Arc<ReplicationCluster>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl AutoSealWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let lease = store.reserve_memory(AUTO_SEAL_STATE_BYTES)?;
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_stop = stop.clone();
        let worker_cluster = cluster.clone();
        let handle = thread::Builder::new()
            .name("gamja-ec-auto-seal".into())
            .spawn(move || {
                let _lease = lease;
                let (lock, cvar) = &*worker_stop;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    let (guard, timeout) = match cvar.wait_timeout(guard, interval) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    if !timeout.timed_out() {
                        continue;
                    }
                    if let Err(err) = worker_cluster.try_auto_seal_tick() {
                        eprintln!("gamja-agent: tier-2 auto-seal tick skipped: {err}");
                    }
                }
            })?;
        Ok(Self {
            cluster,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.cluster.request_auto_seal_stop();
        if let Ok(mut stopped) = self.stop.0.lock() {
            *stopped = true;
            self.stop.1.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AutoSealWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct OrphanGcWorker {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl OrphanGcWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let lease = store.reserve_memory(ORPHAN_GC_STATE_BYTES)?;
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_stop = stop.clone();
        let handle = thread::Builder::new()
            .name("gamja-orphan-gc".into())
            .spawn(move || {
                let _lease = lease;
                let (lock, cvar) = &*worker_stop;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    let (guard, timeout) = match cvar.wait_timeout(guard, interval) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    if !timeout.timed_out() {
                        continue;
                    }
                    if let Err(err) = cluster.try_orphan_gc_tick() {
                        eprintln!("gamja-agent: orphan shard GC tick skipped: {err}");
                    }
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        if let Ok(mut stopped) = self.stop.0.lock() {
            *stopped = true;
            self.stop.1.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OrphanGcWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
