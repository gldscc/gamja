//! Live lifecycle management for Gamja's 2-Tier Asymmetric Replication protocol.
//!
//! Coordinates `LocalShardStore`, `CatchupLog`, `ReplicaApplier`, Primary
//! `QuorumCoordinator` attachment onto `pool::approval::Runtime`, multiplexed
//! TCP/mTLS replication RPC serving, follower startup catch-up, bounded
//! `SelfHealer` sweeps, and deterministic shutdown drain ordering.

use super::super::{
    config::{Replication, ReplicationPeer, ReplicationRole, Settings},
    control,
};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, MAX_SEGMENT_BYTES, PeerStatus, QuorumReplica, ReconcileReport,
    ReplicationStatus, SegmentId, ShardKey, ShardStore, StripeManifest,
};
use model::{Error, Result};
use placement::replication::ReplicaTarget;
use pool::{
    approval::{Owner, Runtime},
    replication::{
        CatchupLog, ClusterSnapshot, LocalShardStore, QuorumConfig, QuorumCoordinator, QuorumPeer,
        ReplState, ReplicaApplier, SealRequest, SegmentSealer, SelfHealer,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};
use transport::{ReplicationClient, ServerHandle};
use volume::budget::MemoryLease;

const HEALER_STATE_BYTES: usize = 4096;
const PROBE_KEY: ShardKey = ShardKey {
    segment: SegmentId([0xff; 16]),
    shard_index: 0,
};

struct PeerEndpoint {
    config: ReplicationPeer,
    client: Arc<ReplicationClient>,
}

struct SharedCluster {
    config: Replication,
    pool_id_hex: String,
    runtime: Arc<Runtime>,
    local_shards: Arc<LocalShardStore>,
    healer: Arc<SelfHealer>,
    sealer: Arc<SegmentSealer>,
    coordinator: Option<Arc<QuorumCoordinator>>,
    applier: Arc<ReplicaApplier>,
    peers: Vec<PeerEndpoint>,
    reconcile_lock: Mutex<()>,
}

impl SharedCluster {
    fn status(&self) -> Result<ReplicationStatus> {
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
        })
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
            node: self.config.node.clone(),
            rack: self.config.rack.clone(),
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

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.require_active_primary()?;
        let _guard = self
            .reconcile_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("reconcile mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        self.healer.sweep(self.runtime.as_ref(), &snapshot)
    }

    fn seal_segment(
        &self,
        segment: SegmentId,
        source: &Path,
        scheme: Option<ErasureScheme>,
    ) -> Result<StripeManifest> {
        self.require_active_primary()?;
        let scheme = scheme.unwrap_or(self.config.erasure);
        let snapshot = self.build_cluster_snapshot()?;
        let exclude = BTreeSet::new();
        self.sealer.seal_file(
            source,
            SealRequest {
                group: self.config.group_id,
                segment,
                scheme,
                targets: &snapshot.targets,
                exclude_replicas: &exclude,
                stores: &snapshot.stores,
                manifests: self.runtime.as_ref(),
            },
        )
    }
}

/// Handle to live Tier 1 / Tier 2 replication services owned by the native daemon.
///
/// Enforces strict two-stage shutdown ordering:
/// 1. [`Self::stop_ingress`]: stop & join `SelfHealer`, then drain the replication
///    transport RPC server before/alongside frontend drain.
/// 2. [`Self::shutdown_coordinator`]: after `ApprovalWorkers` finishes draining any
///    remaining admitted mutations, shut down `QuorumCoordinator` peer threads and
///    drop all `Arc<Runtime>` references prior to `Owner::drain_arc_for_maintenance`.
pub(crate) struct ReplicationHandle {
    address: SocketAddr,
    shared: Option<Arc<SharedCluster>>,
    server: Option<ServerHandle>,
    healer_stop: Arc<(Mutex<bool>, Condvar)>,
    healer_thread: Option<JoinHandle<()>>,
}

impl ReplicationHandle {
    pub(crate) fn start(settings: &Settings, config: &Replication, owner: &Owner) -> Result<Self> {
        let runtime = owner.runtime().cloned().ok_or(Error::InvalidArgument(
            "replication requires a shared-approval Pool runtime",
        ))?;
        let store = owner.raw_store();
        let pool_id_hex = control::hex(&owner.id());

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
            let client = Arc::new(peer_cfg.connect(config)?);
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
                state,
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

        let healer = Arc::new(SelfHealer::with_system_clock(
            store.clone(),
            config.reconcile.clone(),
        )?);
        let sealer = Arc::new(SegmentSealer::new(
            store.clone(),
            config.shard_directory.clone(),
        )?);

        let server_cfg = config.build_server_config(settings, store.clone())?;
        let quorum_service: Arc<dyn QuorumReplica> = applier.clone();
        let shard_service: Arc<dyn ShardStore> = local_shards.clone();
        let server = if let Some(tls) = &config.tls {
            let pem = tls.read_server_pem()?;
            transport::start_replication_tls(
                server_cfg,
                Some(quorum_service),
                Some(shard_service),
                &pem.certificate,
                &pem.key,
                &pem.ca,
            )?
        } else {
            transport::start_replication(server_cfg, Some(quorum_service), Some(shard_service))?
        };
        let address = server.address();

        if config.role == ReplicationRole::Follower
            && let Err(error) = startup_follower_catchup(&applier, &peers)
        {
            let _ = server.shutdown();
            return Err(error);
        }

        let shared = Arc::new(SharedCluster {
            config: config.clone(),
            pool_id_hex,
            runtime,
            local_shards,
            healer,
            sealer,
            coordinator,
            applier,
            peers,
            reconcile_lock: Mutex::new(()),
        });

        let healer_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let healer_thread =
            if config.role == ReplicationRole::Primary && config.reconcile.sweep_interval_ms > 0 {
                let interval = Duration::from_millis(config.reconcile.sweep_interval_ms);
                let worker_shared = shared.clone();
                let worker_stop = healer_stop.clone();
                let lease = match store.reserve_memory(HEALER_STATE_BYTES) {
                    Ok(lease) => lease,
                    Err(error) => {
                        let _ = server.shutdown();
                        if let Some(coord) = &shared.coordinator {
                            coord.shutdown();
                        }
                        return Err(error);
                    }
                };
                match thread::Builder::new()
                    .name("gamja-repl-healer".into())
                    .spawn(move || healer_loop(worker_shared, worker_stop, interval, lease))
                {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        let _ = server.shutdown();
                        if let Some(coord) = &shared.coordinator {
                            coord.shutdown();
                        }
                        return Err(error.into());
                    }
                }
            } else {
                None
            };

        Ok(Self {
            address,
            shared: Some(shared),
            server: Some(server),
            healer_stop,
            healer_thread,
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn is_server_finished(&self) -> bool {
        self.server.as_ref().is_some_and(ServerHandle::is_finished)
    }

    pub(crate) fn controller(&self) -> Result<ReplicationController> {
        let shared = self
            .shared
            .clone()
            .ok_or_else(|| Error::Conflict("replication subsystem is shutting down".into()))?;
        Ok(ReplicationController { shared })
    }

    /// Stage 1 of clean shutdown: stop & join the background `SelfHealer`, then drain
    /// the replication transport RPC server.
    pub(crate) fn stop_ingress(&mut self) -> Result<()> {
        let mut failure = None;
        self.stop_healer(&mut failure);
        if let Some(server) = self.server.take() {
            capture(&mut failure, server.shutdown());
        }
        failure.map_or(Ok(()), Err)
    }

    /// Stage 2 of clean shutdown (after client frontends & `ApprovalWorkers` finish):
    /// shut down `QuorumCoordinator` peer threads and drop all `Arc<Runtime>` handles.
    pub(crate) fn shutdown_coordinator(mut self) -> Result<()> {
        let mut failure = None;
        self.stop_healer(&mut failure);
        if let Some(server) = self.server.take() {
            capture(&mut failure, server.shutdown());
        }
        if let Some(shared) = self.shared.take() {
            if let Some(coord) = &shared.coordinator {
                coord.shutdown();
            }
            drop(shared);
        }
        failure.map_or(Ok(()), Err)
    }

    fn stop_healer(&mut self, failure: &mut Option<Error>) {
        if let Ok(mut stopped) = self.healer_stop.0.lock() {
            *stopped = true;
            self.healer_stop.1.notify_all();
        }
        if let Some(handle) = self.healer_thread.take()
            && handle.join().is_err()
        {
            capture(
                failure,
                Err(Error::ResourceExhausted(
                    "replication self-healer thread panicked".into(),
                )),
            );
        }
    }
}

impl Drop for ReplicationHandle {
    fn drop(&mut self) {
        let mut ignored = None;
        self.stop_healer(&mut ignored);
        if let Some(server) = self.server.take() {
            let _ = server.shutdown();
        }
        if let Some(shared) = self.shared.take() {
            if let Some(coord) = &shared.coordinator {
                coord.shutdown();
            }
            drop(shared);
        }
    }
}

/// Short-lived handle cloned into `spawn_blocking` for control-plane RPC commands.
#[derive(Clone)]
pub(crate) struct ReplicationController {
    shared: Arc<SharedCluster>,
}

impl ReplicationController {
    pub(crate) fn status(&self) -> Result<ReplicationStatus> {
        self.shared.status()
    }

    pub(crate) fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.shared.trigger_reconcile()
    }

    pub(crate) fn seal_segment(
        &self,
        segment: SegmentId,
        source: &Path,
        scheme: Option<ErasureScheme>,
    ) -> Result<StripeManifest> {
        self.shared.seal_segment(segment, source, scheme)
    }
}

fn startup_follower_catchup(applier: &ReplicaApplier, peers: &[PeerEndpoint]) -> Result<()> {
    let initial_order = applier.applied_order();
    let mut pruned_conflict: Option<Error> = None;
    for peer in peers.iter().filter(|peer| peer.config.quorum) {
        match applier.catch_up_from(peer.client.as_ref()) {
            Ok(report) => {
                if report.applied_entries > 0 {
                    eprintln!(
                        "Replication follower caught up from {}: batches={} entries={} order={} term={}",
                        peer.config.node,
                        report.applied_batches,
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
            Err(_) => {
                // Peer may not have started yet during cold cluster boot or has a lower term.
            }
        }
    }
    if let Some(conflict) = pruned_conflict
        && applier.applied_order() == initial_order
    {
        return Err(conflict);
    }
    Ok(())
}

fn healer_loop(
    shared: Arc<SharedCluster>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    interval: Duration,
    _lease: MemoryLease,
) {
    let (lock, cvar) = &*stop;
    loop {
        let guard = match lock.lock() {
            Ok(guard) => guard,
            Err(_) => break,
        };
        if *guard {
            break;
        }
        let (guard, timeout) = match cvar.wait_timeout(guard, interval) {
            Ok(result) => result,
            Err(_) => break,
        };
        if *guard {
            break;
        }
        drop(guard);
        if !timeout.timed_out() {
            continue;
        }
        if shared
            .coordinator
            .as_ref()
            .is_some_and(|coord| coord.is_stepped_down())
        {
            continue;
        }
        if let Err(error) = shared.trigger_reconcile() {
            eprintln!("Replication self-healer sweep skipped: {error}");
        }
    }
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
