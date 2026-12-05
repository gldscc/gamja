//! Promotion outcome DTOs, non-blocking audit reporter, and parallel group fan-out.

use crate::lifecycle::cluster::ReplicationCluster;
use contracts::{
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Outcome of one replica group's parallel RPO=0 quorum self-promotion under a [`ClusterMapEpoch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPromotionOutcome {
    pub epoch: u64,
    pub group_id: ReplicaGroupId,
    pub new_term: AuthorityTerm,
    pub winner_replica: ReplicaId,
    pub winner_node_id: String,
    pub durable_order: u64,
    pub quorum_confirmed: usize,
    pub total_replicas: usize,
    pub promoted_locally: bool,
    pub fenced_replicas: Vec<ReplicaId>,
    pub elapsed_ms: u64,
}

/// Aggregated batch report across all replica groups promoted concurrently for one epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPromotionReport {
    pub epoch: u64,
    pub outcomes: Vec<GroupPromotionOutcome>,
    pub failures: Vec<(ReplicaGroupId, String)>,
}

/// Completion handle returned by [`AsyncPromotionReporter::submit_async`].
#[derive(Debug, Default)]
pub struct PromotionReportHandle;

impl PromotionReportHandle {
    /// Wait for the queued promotion audit report submission to complete.
    pub fn join(self) -> std::thread::Result<()> {
        Ok(())
    }
}

/// Non-blocking collector preparing promotion audit reports off the `P0` election path.
#[derive(Default)]
pub struct AsyncPromotionReporter {
    queued: Arc<Mutex<Vec<BatchPromotionReport>>>,
}

impl AsyncPromotionReporter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue `report` into the in-memory promotion audit buffer without spawning an OS thread.
    pub fn submit_async(&self, report: BatchPromotionReport) -> PromotionReportHandle {
        self.queued.lock().push(report);
        PromotionReportHandle
    }

    pub fn drain_reports(&self) -> Vec<BatchPromotionReport> {
        std::mem::take(&mut *self.queued.lock())
    }
}

/// Execute parallel RPO=0 quorum self-promotion concurrently across all affected `clusters`
/// for an incoming `ClusterMapEpoch` (`epoch E -> E+1`, `min_term = E+1`).
pub fn promote_groups_parallel(
    clusters: &[Arc<ReplicationCluster>],
    epoch: &ClusterMapEpoch,
) -> BatchPromotionReport {
    let mut report = BatchPromotionReport {
        epoch: epoch.epoch,
        outcomes: Vec::new(),
        failures: Vec::new(),
    };
    let epoch_shared = Arc::new(epoch.clone());
    let tasks: Vec<(Arc<ReplicationCluster>, Arc<ClusterMapEpoch>)> = clusters
        .iter()
        .map(|cluster| (Arc::clone(cluster), Arc::clone(&epoch_shared)))
        .collect();
    match model::exec::global_fanout_pool().map(tasks, |(cluster, epoch_ref)| {
        let group = cluster.meta.config.group_id;
        (group, cluster.promote_from_cluster_epoch(&epoch_ref))
    }) {
        Ok(results) => {
            for (group_id, res) in results {
                match res {
                    Ok(Some(outcome)) => report.outcomes.push(outcome),
                    Ok(None) => {}
                    Err(err) => report.failures.push((group_id, err.to_string())),
                }
            }
        }
        Err(err) => {
            for cluster in clusters {
                report
                    .failures
                    .push((cluster.meta.config.group_id, err.to_string()));
            }
        }
    }
    report
}
