use super::cluster::ReplicationCluster;
use super::workers::OrphanGcTickReport;
use contracts::{
    agent::{MaintenanceKind, SealSegmentReport, SealSegmentRequest},
    replication::{
        ErasureScheme, MAX_SEGMENT_BYTES, ReconcileReport, ReplicaId, SegmentId, ShardKey,
        ShardStore, StripeManifest,
    },
};
use model::{Error, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use pool::replication::{AutoSealReport, ClusterSnapshot, RetireStripeReport};
use std::{collections::BTreeMap, sync::Arc, thread};

const PROBE_KEY: ShardKey = ShardKey {
    segment: SegmentId([0xff; 16]),
    shard_index: 0,
};

impl ReplicationCluster {
    pub fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.require_active_primary()?;
        let _maint = self.enter_maintenance(MaintenanceKind::Rebalance);
        let _guard = self
            .reconcile_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("reconcile mutex poisoned".into()))?;
        let snapshot = self.build_cluster_snapshot()?;
        self.healer.sweep(self.runtime.as_ref(), &snapshot)
    }

    pub fn seal_segment(&self, req: SealSegmentRequest) -> Result<SealSegmentReport> {
        req.validate()?;
        self.require_active_primary()?;
        let _maint = (!req.dry_run).then(|| self.enter_maintenance(MaintenanceKind::AutoSealer));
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
        let _maint = self.enter_maintenance(MaintenanceKind::AutoSealer);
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
        let _maint = self.enter_maintenance(MaintenanceKind::AutoSealer);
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

    pub fn shard_store_map(&self) -> BTreeMap<ReplicaId, Arc<dyn ShardStore>> {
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
            zone: None,
            rack: self.rack.clone(),
            backing_devices: self.config.backing_devices.clone(),
            capacity_bytes: local_capacity,
            unavailable_bytes: local_unavailable,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        });
        stores.insert(self.config.replica_id, self.local_shards.clone());

        for (peer, reachable) in peers.iter().zip(reachability) {
            targets.push(ReplicaTarget {
                replica: peer.config.replica_id,
                pool: peer.config.pool_id_hex(),
                node: peer.config.node.clone(),
                zone: None,
                rack: peer.config.rack.clone(),
                backing_devices: peer.config.backing_devices.clone(),
                capacity_bytes: peer.config.capacity_bytes,
                unavailable_bytes: peer.config.unavailable_bytes,
                weight: peer.config.weight,
                media_class: MediaClass::default(),
                tier_role: TierRole::default(),
                labels: BTreeMap::new(),
                primary_affinity: default_primary_affinity(),
                draining: peer.config.draining,
                unhealthy: peer.config.unhealthy || !reachable,
            });
            stores.insert(peer.config.replica_id, peer.client.clone());
        }
        Ok(ClusterSnapshot { targets, stores })
    }
}
