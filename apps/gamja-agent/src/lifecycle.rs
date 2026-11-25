//! Dedicated approval workers and 2-Tier Asymmetric Replication lifecycle for `gamja-agent`.

use crate::config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole, encode_hex};
use contracts::{
    agent::{
        PromotePeer, PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest,
        StepDownReply, StepDownRequest,
    },
    replication::{
        AuthorityTerm, AutoSealStats, ErasureScheme, MAX_SEGMENT_BYTES, OrphanShardGcStats,
        PeerStatus, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReconcileReport, ReplicaId,
        ReplicationStatus, SegmentId, ShardKey, ShardStore, StripeManifest,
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
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use transport::ReplicationClient;
use volume::budget::MemoryLease;
use zeroize::Zeroizing;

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

#[derive(Clone)]
struct PeerEndpoint {
    config: ReplicationPeer,
    client: Arc<ReplicationClient>,
}

#[derive(Clone)]
struct PeerTls {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
}

struct ActiveRoleState {
    role: ReplicationRole,
    coordinator: Option<Arc<QuorumCoordinator>>,
    peers: Vec<PeerEndpoint>,
}

pub struct ReplicationCluster {
    config: ReplicationConfig,
    ec: EcSettings,
    node_id: String,
    rack: Option<String>,
    pool_id_hex: String,
    runtime: Arc<Runtime>,
    state: Arc<ReplState>,
    catchup: Arc<CatchupLog>,
    clock: Arc<dyn Clock>,
    local_shards: Arc<LocalShardStore>,
    healer: Arc<SelfHealer>,
    sealer: Arc<SegmentSealer>,
    auto_sealer: Arc<AutoSealer>,
    orphan_gc: Arc<OrphanShardGc>,
    applier: Arc<ReplicaApplier>,
    role_state: RwLock<ActiveRoleState>,
    retired_coordinators: Mutex<Vec<Arc<QuorumCoordinator>>>,
    tls: RwLock<Option<PeerTls>>,
    bearer: Option<Zeroizing<String>>,
    heartbeat_wake: Arc<(Mutex<bool>, Condvar)>,
    promote_lock: Mutex<()>,
    reconcile_lock: Mutex<()>,
    auto_seal_lock: Mutex<()>,
    orphan_gc_lock: Mutex<()>,
}

impl ReplicationCluster {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        node_id: &str,
        rack: &str,
        config: &ReplicationConfig,
        ec: &EcSettings,
        owner: &Owner,
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
        heartbeat_wake: Arc<(Mutex<bool>, Condvar)>,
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

        let existing_meta = state.load_meta()?;

        let mut peers = Vec::with_capacity(config.peers.len());
        for peer_cfg in &config.peers {
            let client = Arc::new(peer_cfg.connect(config.rpc_timeout(), tls, bearer)?);
            peers.push(PeerEndpoint {
                config: peer_cfg.clone(),
                client,
            });
        }

        // Determine live initial role safely:
        // - Follower boots in Follower mode (rejecting direct client writes).
        // - Primary whose durable ReplMeta OR live peers report a strictly higher term
        //   is fenced immediately and steps down permanently to Follower before serving.
        let mut live_role = config.role;
        if live_role == ReplicationRole::Primary {
            let configured_term = AuthorityTerm(config.term);
            if let Some(meta) = existing_meta
                && meta.current_term > configured_term
            {
                eprintln!(
                    "gamja-agent: durable term {} exceeds configured primary term {}; booting as Follower",
                    meta.current_term, configured_term
                );
                live_role = ReplicationRole::Follower;
            } else if let Some(higher_term) =
                probe_higher_peer_term(config, &peers, runtime.last_order())
            {
                eprintln!(
                    "gamja-agent: startup ReadFence observed higher peer term {higher_term} (configured {}); stepping down to Follower",
                    configured_term
                );
                state.ensure_meta(config.group_id, config.replica_id, higher_term)?;
                live_role = ReplicationRole::Follower;
            }
        }

        if live_role == ReplicationRole::Follower {
            state.ensure_meta(
                config.group_id,
                config.replica_id,
                AuthorityTerm(config.term),
            )?;
            runtime.set_follower_mode();
        }

        let applier = Arc::new(ReplicaApplier::new(
            config.group_id,
            config.replica_id,
            runtime.clone(),
            state.clone(),
            catchup.clone(),
        )?);

        let coordinator = if live_role == ReplicationRole::Primary {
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
                catchup.clone(),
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
            state.clone(),
            OrphanShardGcConfig {
                grace_window_ms: ec.orphan_grace_ms(),
                ..OrphanShardGcConfig::default()
            },
        )?);

        let peer_tls = tls.map(|(ca, cert, key)| PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        });

        let cluster = Arc::new(Self {
            config: config.clone(),
            ec: *ec,
            node_id: node_id.to_owned(),
            rack: (!rack.is_empty()).then(|| rack.to_owned()),
            pool_id_hex,
            runtime,
            state,
            catchup,
            clock,
            local_shards,
            healer,
            sealer,
            auto_sealer,
            orphan_gc,
            applier,
            role_state: RwLock::new(ActiveRoleState {
                role: live_role,
                coordinator,
                peers,
            }),
            retired_coordinators: Mutex::new(Vec::new()),
            tls: RwLock::new(peer_tls),
            bearer: bearer.map(|b| Zeroizing::new(b.to_owned())),
            heartbeat_wake,
            promote_lock: Mutex::new(()),
            reconcile_lock: Mutex::new(()),
            auto_seal_lock: Mutex::new(()),
            orphan_gc_lock: Mutex::new(()),
        });

        // Permanently demote to Follower whenever an incoming higher-term ReadFence or
        // ReplicateBatch arrives from a newly promoted Primary.
        let weak = Arc::downgrade(&cluster);
        cluster.applier.set_step_down_hook(Arc::new(move |higher| {
            if let Some(c) = weak.upgrade() {
                c.demote_to_follower_on_higher_term(higher);
            }
        }));

        Ok(cluster)
    }

    pub fn update_tls(&self, ca: &[u8], cert: &[u8], key: &[u8]) {
        if let Ok(mut guard) = self.tls.write() {
            *guard = Some(PeerTls {
                ca: ca.to_vec(),
                cert: cert.to_vec(),
                key: Zeroizing::new(key.to_vec()),
            });
        }
    }

    fn wake_heartbeat(&self) {
        if let Ok(mut pending) = self.heartbeat_wake.0.lock() {
            *pending = true;
            self.heartbeat_wake.1.notify_all();
        }
    }

    fn retire_coordinator(&self, coord: Arc<QuorumCoordinator>) {
        coord.close_queues();
        if let Ok(mut retired) = self.retired_coordinators.lock() {
            retired.push(coord);
        }
    }

    fn demote_to_follower_on_higher_term(&self, higher_term: AuthorityTerm) {
        let detached = {
            let mut guard = self.role_state.write().unwrap_or_else(|e| e.into_inner());
            let should_demote = guard.role == ReplicationRole::Primary
                && guard
                    .coordinator
                    .as_ref()
                    .is_some_and(|c| higher_term > c.term());
            if !should_demote {
                return;
            }
            guard.role = ReplicationRole::Follower;
            guard.coordinator.take()
        };
        let rt_old = self.runtime.demote_to_follower();
        if let Some(coord) = detached {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        if let Some(coord) = rt_old {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        self.wake_heartbeat();
    }

    fn reconcile_deposed(&self) {
        let deposed_term = {
            let guard = self.role_state.read().unwrap_or_else(|e| e.into_inner());
            guard
                .coordinator
                .as_ref()
                .filter(|c| c.is_deposed_by_higher_term())
                .map(|c| c.current_term())
        };
        if let Some(higher_term) = deposed_term {
            self.demote_to_follower_on_higher_term(higher_term);
        }
    }

    pub fn quorum_service(&self) -> Arc<dyn QuorumReplica> {
        self.applier.clone()
    }

    pub fn shard_service(&self) -> Arc<dyn ShardStore> {
        self.local_shards.clone()
    }

    pub fn role(&self) -> ReplicationRole {
        self.reconcile_deposed();
        self.role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .role
    }

    pub fn sweep_interval(&self) -> Option<Duration> {
        (self.config.reconcile.sweep_interval_ms > 0)
            .then(|| Duration::from_millis(self.config.reconcile.sweep_interval_ms))
    }

    pub fn auto_seal_interval(&self) -> Option<Duration> {
        (self.ec.auto_seal_enabled && self.ec.auto_seal_interval_secs > 0)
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
        if self.role() != ReplicationRole::Follower {
            return Ok(());
        }
        let peers = self
            .role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .clone();
        let initial_order = self.applier.applied_order();
        let mut pruned_conflict: Option<Error> = None;
        for peer in peers.iter().filter(|peer| peer.config.quorum) {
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
        self.reconcile_deposed();
        let (local_shards, local_shard_bytes) = self.local_shards.stats()?;
        let stripe_manifests = self.runtime.count_stripe_manifests()?;
        let last_reconcile = self.healer.last_report();
        let applied_order = self.applier.applied_order();
        let (role, coordinator, peers_snapshot) = {
            let guard = self.role_state.read().unwrap_or_else(|e| e.into_inner());
            (guard.role, guard.coordinator.clone(), guard.peers.clone())
        };
        let (term, committed_order, fenced, peers) = if let Some(coord) = &coordinator {
            let mut statuses = coord.peer_statuses();
            for peer in &peers_snapshot {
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
            let peers = peers_snapshot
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
            role: role.to_contract(),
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
        let coord = self.require_active_primary()?;
        let (fenced_term, final_order) = coord.planned_step_down(
            req.expected_term,
            Duration::from_millis(req.drain_timeout_ms),
        )?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    /// Complete Tier 1 promotion & fencing handshake:
    /// 1. Resolve quorum peer endpoints (from `req.peers` or configured quorum peers).
    /// 2. Execute `FetchLog` catch-up from surviving peers if local order < `min_required_order`.
    /// 3. Persist `ReplMeta.term = new_term` and verify `durable_order >= min_required_order`.
    /// 4. Build `QuorumCoordinator` at `new_term` and execute `ReadFence(new_term)` across quorum
    ///    (fencing any returning stale Primary); fail closed without switching role if quorum fails.
    /// 5. ONLY after `ReadFence` + catch-up succeed, attach/switch `Runtime` quorum and flip role
    ///    to `Primary` (caller then wakes immediate heartbeat to `gamja-controller`).
    pub fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("promote_term group_id mismatch"));
        }
        let _promote_guard = self
            .promote_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("promote_term lock poisoned".into()))?;

        let existing_peers = self
            .role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .clone();
        let quorum_endpoints = self.resolve_promote_peers(&req, &existing_peers)?;

        // 1. Pull missing log entries from surviving peers BEFORE advancing local term.
        if self.applier.applied_order() < req.min_required_order {
            let mut catchup_peers = quorum_endpoints.clone();
            for existing in &existing_peers {
                if existing.config.quorum
                    && !catchup_peers
                        .iter()
                        .any(|p| p.config.replica_id == existing.config.replica_id)
                {
                    catchup_peers.push(existing.clone());
                }
            }
            for _round in 0..4 {
                let before = self.applier.applied_order();
                if before >= req.min_required_order {
                    break;
                }
                for peer in &catchup_peers {
                    let _ = self.applier.catch_up_from(peer.client.as_ref());
                    if self.applier.applied_order() >= req.min_required_order {
                        break;
                    }
                }
                if self.applier.applied_order() == before {
                    break;
                }
            }
        }

        // 2. Persist `ReplMeta.term = new_term` and enforce `durable_order >= min_required_order`.
        let durable_order = self
            .applier
            .promote_to_term(req.new_term, req.min_required_order)?;

        // 3. Connect `QuorumCoordinator` at `new_term` and execute quorum `ReadFence(new_term)`.
        let quorum_peers: Vec<QuorumPeer> = quorum_endpoints
            .iter()
            .map(|peer| QuorumPeer {
                replica: peer.config.replica_id,
                node: peer.config.node.clone(),
                client: peer.client.clone(),
            })
            .collect();
        let mut quorum_cfg =
            QuorumConfig::new(self.config.group_id, self.config.replica_id, req.new_term);
        quorum_cfg.rpc_timeout = self.config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            quorum_peers,
            self.state.clone(),
            self.catchup.clone(),
            self.runtime.last_order(),
            AuthorityTerm(self.runtime.last_term()),
        )?;

        if let Err(err) = coord.read_fence(durable_order) {
            // Fail closed: do NOT flip role or attach coordinator if quorum ReadFence failed!
            coord.shutdown();
            return Err(err);
        }

        // 4. Quorum ReadFence + catch-up succeeded -> switch Runtime quorum and flip to Primary!
        self.applier.attach_coordinator(&coord);
        let prev_rt_coord = self.runtime.replace_quorum(coord.clone());
        let prev_role_coord = {
            let mut guard = self.role_state.write().unwrap_or_else(|e| e.into_inner());
            guard.role = ReplicationRole::Primary;
            let mut next_peers: Vec<PeerEndpoint> = guard
                .peers
                .iter()
                .filter(|p| !p.config.quorum)
                .cloned()
                .collect();
            next_peers.extend(quorum_endpoints);
            guard.peers = next_peers;
            guard.coordinator.replace(coord)
        };
        if let Some(old) = prev_role_coord {
            self.retire_coordinator(old);
        }
        if let Some(old) = prev_rt_coord {
            self.retire_coordinator(old);
        }

        Ok(PromoteTermReply {
            term: req.new_term,
            leader: self.config.replica_id,
            durable_order,
        })
    }

    fn resolve_promote_peers(
        &self,
        req: &PromoteTermRequest,
        existing_peers: &[PeerEndpoint],
    ) -> Result<Vec<PeerEndpoint>> {
        if !req.force_subquorum && req.peers.is_empty() {
            return Ok(existing_peers
                .iter()
                .filter(|p| p.config.quorum)
                .cloned()
                .collect());
        }
        let tls_guard = self.tls.read().unwrap_or_else(|e| e.into_inner());
        let tls_tuple = tls_guard
            .as_ref()
            .map(|t| (t.ca.as_slice(), t.cert.as_slice(), t.key.as_slice()));
        let bearer = self.bearer.as_deref().map(String::as_str);

        let mut out = Vec::with_capacity(req.peers.len());
        for promote_peer in &req.peers {
            if promote_peer.replica == self.config.replica_id {
                continue;
            }
            let addr = parse_promote_peer_addr(promote_peer)?;
            if let Some(existing) = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica && p.config.address == addr)
            {
                let mut cloned = existing.clone();
                cloned.config.quorum = true;
                out.push(cloned);
                continue;
            }
            let base = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica);
            let peer_cfg = ReplicationPeer {
                replica_id: promote_peer.replica,
                node: promote_peer.node.clone(),
                rack: base.and_then(|b| b.config.rack.clone()),
                pool: base.and_then(|b| b.config.pool.clone()),
                address: addr,
                quorum: true,
                backing_devices: base
                    .map(|b| b.config.backing_devices.clone())
                    .unwrap_or_default(),
                capacity_bytes: base.map_or(100 << 30, |b| b.config.capacity_bytes),
                unavailable_bytes: base.map_or(0, |b| b.config.unavailable_bytes),
                weight: base.map_or(1, |b| b.config.weight),
                draining: false,
                unhealthy: false,
            };
            let client =
                Arc::new(peer_cfg.connect(self.config.rpc_timeout(), tls_tuple, bearer)?);
            out.push(PeerEndpoint {
                config: peer_cfg,
                client,
            });
        }
        Ok(out)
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
        let peers = self
            .role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .clone();
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        stores.insert(self.config.replica_id, self.local_shards.clone());
        for peer in &peers {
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
        let active = self
            .role_state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .coordinator
            .take();
        if let Some(coord) = active {
            coord.shutdown();
        }
        let retired = {
            let mut guard = self
                .retired_coordinators
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for coord in retired {
            coord.shutdown();
        }
    }

    fn require_active_primary(&self) -> Result<Arc<QuorumCoordinator>> {
        self.reconcile_deposed();
        let coord = {
            let guard = self.role_state.read().unwrap_or_else(|e| e.into_inner());
            if guard.role != ReplicationRole::Primary {
                return Err(Error::Conflict(
                    "operation requires an active primary replication role".into(),
                ));
            }
            guard.coordinator.clone().ok_or_else(|| {
                Error::Conflict("operation requires an active primary replication role".into())
            })?
        };
        if coord.is_stepped_down() {
            return Err(Error::Conflict(
                "primary replica has stepped down due to a higher authority term".into(),
            ));
        }
        self.runtime.require_healthy()?;
        Ok(coord)
    }

    fn build_cluster_snapshot(&self) -> Result<ClusterSnapshot> {
        let peers = self
            .role_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .clone();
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
            let handles: Vec<_> = peers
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

        let mut targets = Vec::with_capacity(1 + peers.len());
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

        for (peer, reachable) in peers.iter().zip(reachability) {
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

fn probe_higher_peer_term(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    read_order: u64,
) -> Option<AuthorityTerm> {
    let quorum_peers: Vec<&PeerEndpoint> = peers.iter().filter(|p| p.config.quorum).collect();
    if quorum_peers.is_empty() {
        return None;
    }
    let req = ReadFenceRequest {
        group: config.group_id,
        term: AuthorityTerm(config.term),
        leader: config.replica_id,
        read_order,
    };
    thread::scope(|scope| {
        let handles: Vec<_> = quorum_peers
            .iter()
            .map(|peer| {
                let client = peer.client.clone();
                scope.spawn(move || match client.read_fence(req) {
                    Ok(ReadFenceReply::StaleTerm { current_term })
                        if current_term > AuthorityTerm(config.term) =>
                    {
                        Some(current_term)
                    }
                    _ => None,
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .max()
    })
}

fn parse_promote_peer_addr(peer: &PromotePeer) -> Result<SocketAddr> {
    peer.rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            peer.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        })
        .ok_or(Error::InvalidArgument("invalid promote peer rpc_addr"))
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
                    if cluster.require_active_primary().is_err() {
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
