//! Dedicated approval workers and 2-Tier Asymmetric Replication lifecycle for `gamja-agent`.

mod approval;
mod cluster;
mod dataset;
mod ec;
mod ilm_worker;
mod promote;
mod snapshot_worker;
mod workers;
mod worm_guard;

pub use approval::ApprovalWorkers;
pub use cluster::{ReplicationCluster, ReplicationOpenParams};
#[cfg(test)]
pub(crate) use dataset::ResolvedDataset;
pub(crate) use dataset::resolve_target_datasets;
pub use dataset::scheduled_snapshot_id;
pub(crate) use ilm_worker::ilm_worker_loop;
pub use ilm_worker::{AgentIlmRuntime, IlmStats, IlmTickReport};
pub use promote::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};
pub(crate) use snapshot_worker::snapshot_worker_loop;
pub use snapshot_worker::{AgentSnapshotRuntime, SnapshotSchedulerStats, SnapshotTickReport};
pub use workers::{AutoSealWorker, HealerWorker, OrphanGcTickReport, OrphanGcWorker};
#[cfg(test)]
pub(crate) use worm_guard::{collect_active_worm_locks, is_worm_protected};

use model::{Error, Result};

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
