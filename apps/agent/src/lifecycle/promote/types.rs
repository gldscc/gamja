//! Promotion outcome DTOs, non-blocking audit reporter, and parallel group fan-out.

use crate::lifecycle::cluster::ReplicationCluster;
use contracts::{
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    thread,
};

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

/// Non-blocking async collector preparing promotion audit reports off the `P0` election path.
#[derive(Default)]
pub struct AsyncPromotionReporter {
    queued: Arc<Mutex<Vec<BatchPromotionReport>>>,
}

impl AsyncPromotionReporter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Submit `report` asynchronously on a background thread so the `P0` election critical path
    /// never blocks on control-plane audit serialization/I/O.
    pub fn submit_async(&self, report: BatchPromotionReport) -> thread::JoinHandle<()> {
        let queued = self.queued.clone();
        thread::spawn(move || {
            if let Ok(mut guard) = queued.lock() {
                guard.push(report);
            }
        })
    }

    pub fn drain_reports(&self) -> Vec<BatchPromotionReport> {
        self.queued
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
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
    let results: Vec<(ReplicaGroupId, Result<Option<GroupPromotionOutcome>>)> =
        thread::scope(|scope| {
            let handles: Vec<_> = clusters
                .iter()
                .map(|cluster| {
                    let group = cluster.config.group_id;
                    (
                        group,
                        scope.spawn(move || (group, cluster.promote_from_cluster_epoch(epoch))),
                    )
                })
                .collect();
            handles
                .into_iter()
                .map(|(group, h)| match h.join() {
                    Ok(res) => res,
                    Err(_) => (
                        group,
                        Err(Error::OutcomeUnknown(
                            "parallel group promotion worker panicked".into(),
                        )),
                    ),
                })
                .collect()
        });
    for (group_id, res) in results {
        match res {
            Ok(Some(outcome)) => report.outcomes.push(outcome),
            Ok(None) => {}
            Err(err) => report.failures.push((group_id, err.to_string())),
        }
    }
    report
}
