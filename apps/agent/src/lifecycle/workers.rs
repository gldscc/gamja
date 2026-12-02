use super::cluster::ReplicationCluster;
use gateway_kit::{BackgroundWorker, ShutdownSignal, SupervisedWorker};
use model::{Error, Result};
use pool::replication::{ReverseScrubReport, SweepPendingDeletesReport};
use std::{sync::Arc, time::Duration};
use volume::budget::MemoryLease;

const HEALER_STATE_BYTES: usize = 4096;
const AUTO_SEAL_STATE_BYTES: usize = 4096;
const ORPHAN_GC_STATE_BYTES: usize = 4096;

/// Combined summary of one orphan shard GC tick (remote `DeleteShard` sweep + local reverse-scrub).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanGcTickReport {
    pub pending_sweep: Option<SweepPendingDeletesReport>,
    pub reverse_scrub: ReverseScrubReport,
}

struct ClusterPeriodicTask {
    name: &'static str,
    interval: Duration,
    _lease: MemoryLease,
    cluster: Arc<ReplicationCluster>,
    tick: Box<dyn FnMut(&ReplicationCluster) + Send>,
}

impl BackgroundWorker for ClusterPeriodicTask {
    fn name(&self) -> &str {
        self.name
    }

    fn run(mut self: Box<Self>, signal: ShutdownSignal) -> Result<()> {
        while signal.wait_interval(self.interval) {
            (self.tick)(&self.cluster);
        }
        Ok(())
    }
}

fn spawn_cluster_worker(
    name: &'static str,
    cluster: Arc<ReplicationCluster>,
    store: &volume::Store,
    state_bytes: usize,
    interval: Duration,
    tick: impl FnMut(&ReplicationCluster) + Send + 'static,
) -> Result<SupervisedWorker> {
    let lease = store.reserve_memory(state_bytes)?;
    SupervisedWorker::spawn_worker(ClusterPeriodicTask {
        name,
        interval,
        _lease: lease,
        cluster,
        tick: Box::new(tick),
    })
}

pub struct HealerWorker {
    worker: Option<SupervisedWorker>,
}

impl HealerWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let worker = spawn_cluster_worker(
            "gamja-repl-healer",
            cluster,
            store,
            HEALER_STATE_BYTES,
            interval,
            |cluster| {
                if cluster.require_active_primary().is_err() {
                    return;
                }
                if let Err(err) = cluster.trigger_reconcile() {
                    model::log::warn(
                        "gamja-agent",
                        "self-healer sweep skipped",
                        &[model::log::Field::display("error", &err)],
                    );
                }
            },
        )?;
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown();
        }
    }

    pub(crate) fn into_supervised(mut self) -> Result<SupervisedWorker> {
        self.worker
            .take()
            .ok_or_else(|| Error::OutcomeUnknown("healer worker already taken".into()))
    }
}

impl Drop for HealerWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct AutoSealWorker {
    worker: Option<SupervisedWorker>,
}

impl AutoSealWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let cluster_for_stop = cluster.clone();
        let worker = spawn_cluster_worker(
            "gamja-ec-auto-seal",
            cluster,
            store,
            AUTO_SEAL_STATE_BYTES,
            interval,
            |cluster| {
                if let Err(err) = cluster.try_auto_seal_tick() {
                    model::log::warn(
                        "gamja-agent",
                        "tier-2 auto-seal tick skipped",
                        &[model::log::Field::display("error", &err)],
                    );
                }
            },
        )?
        .with_on_shutdown(move || cluster_for_stop.request_auto_seal_stop());
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown();
        }
    }

    pub(crate) fn into_supervised(mut self) -> Result<SupervisedWorker> {
        self.worker
            .take()
            .ok_or_else(|| Error::OutcomeUnknown("auto-seal worker already taken".into()))
    }
}

impl Drop for AutoSealWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct OrphanGcWorker {
    worker: Option<SupervisedWorker>,
}

impl OrphanGcWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        store: &volume::Store,
        interval: Duration,
    ) -> Result<Self> {
        let worker = spawn_cluster_worker(
            "gamja-orphan-gc",
            cluster,
            store,
            ORPHAN_GC_STATE_BYTES,
            interval,
            |cluster| {
                if let Err(err) = cluster.try_orphan_gc_tick() {
                    model::log::warn(
                        "gamja-agent",
                        "orphan shard GC tick skipped",
                        &[model::log::Field::display("error", &err)],
                    );
                }
            },
        )?;
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown();
        }
    }

    pub(crate) fn into_supervised(mut self) -> Result<SupervisedWorker> {
        self.worker
            .take()
            .ok_or_else(|| Error::OutcomeUnknown("orphan-gc worker already taken".into()))
    }
}

impl Drop for OrphanGcWorker {
    fn drop(&mut self) {
        self.stop();
    }
}
