mod bootstrap;
mod role;

use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole},
    runtime::ActiveMaintenanceTracker,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::MaintenanceKind,
    replication::{AutoSealStats, OrphanShardGcStats, QuorumReplica, ShardStore},
};
use gateway_kit::ShutdownSignal;
use pool::{
    approval::{Owner, Runtime},
    replication::{
        AutoSealer, CatchupLog, Clock, LocalShardStore, OrphanShardGc, QuorumCoordinator,
        ReplState, ReplicaApplier, SegmentSealer, SelfHealer,
    },
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::ReplicationClient;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct PeerEndpoint {
    pub(super) config: ReplicationPeer,
    pub(super) client: Arc<ReplicationClient>,
}

#[derive(Clone)]
pub(super) struct PeerTls {
    pub(super) ca: Vec<u8>,
    pub(super) cert: Vec<u8>,
    pub(super) key: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct ActiveRoleState {
    pub(super) role: ReplicationRole,
    pub(super) coordinator: Option<Arc<QuorumCoordinator>>,
    pub(super) peers: Vec<PeerEndpoint>,
}

pub struct ReplicationCluster {
    pub(super) config: ReplicationConfig,
    pub(super) ec: EcSettings,
    pub(super) node_id: String,
    pub(super) rack: Option<String>,
    pub(super) pool_id_hex: String,
    pub(super) runtime: Arc<Runtime>,
    pub(super) state: Arc<ReplState>,
    pub(super) catchup: Arc<CatchupLog>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) local_shards: Arc<LocalShardStore>,
    pub(super) healer: Arc<SelfHealer>,
    pub(super) sealer: Arc<SegmentSealer>,
    pub(super) auto_sealer: Arc<AutoSealer>,
    pub(super) orphan_gc: Arc<OrphanShardGc>,
    pub(super) applier: Arc<ReplicaApplier>,
    pub(super) role_state: ArcSwap<ActiveRoleState>,
    pub(super) role_state_lock: Mutex<()>,
    pub(super) retired_coordinators: Mutex<Vec<Arc<QuorumCoordinator>>>,
    pub(super) tls: ArcSwapOption<PeerTls>,
    pub(super) bearer: Option<Zeroizing<String>>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) maintenance: ArcSwapOption<ActiveMaintenanceTracker>,
    pub(super) promote_lock: Mutex<()>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) auto_seal_lock: Mutex<()>,
    pub(super) orphan_gc_lock: Mutex<()>,
}

pub struct ReplicationOpenParams<'a> {
    pub node_id: &'a str,
    pub rack: &'a str,
    pub config: &'a ReplicationConfig,
    pub ec: &'a EcSettings,
    pub owner: &'a Owner,
    pub tls: Option<(&'a [u8], &'a [u8], &'a [u8])>,
    pub bearer: Option<&'a str>,
    pub heartbeat_wake: ShutdownSignal,
}

impl ReplicationCluster {
    pub fn update_tls(&self, ca: &[u8], cert: &[u8], key: &[u8]) {
        self.tls.store(Some(Arc::new(PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        })));
    }

    pub fn set_maintenance_tracker(&self, tracker: Arc<ActiveMaintenanceTracker>) {
        self.maintenance.store(Some(tracker));
    }

    pub(super) fn enter_maintenance(
        &self,
        kind: MaintenanceKind,
    ) -> Option<crate::runtime::MaintenanceGuard> {
        self.maintenance.load().as_ref().map(|m| m.enter(kind))
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub(super) fn wake_heartbeat(&self) {
        self.heartbeat_wake.wake();
    }

    pub fn quorum_service(&self) -> Arc<dyn QuorumReplica> {
        self.applier.clone()
    }

    pub fn shard_service(&self) -> Arc<dyn ShardStore> {
        self.local_shards.clone()
    }

    pub fn role(&self) -> ReplicationRole {
        self.reconcile_deposed();
        self.role_state.load().role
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
}
