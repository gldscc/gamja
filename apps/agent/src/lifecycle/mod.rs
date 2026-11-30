//! Dedicated approval workers and 2-Tier Asymmetric Replication lifecycle for `gamja-agent`.

mod approval;
mod cluster;
mod ec;
mod promote;
mod workers;

pub use approval::ApprovalWorkers;
pub use cluster::{ReplicationCluster, ReplicationOpenParams};
pub use promote::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};
pub use workers::{AutoSealWorker, HealerWorker, OrphanGcTickReport, OrphanGcWorker};

use model::{Error, Result};

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
