use super::admin::AgentAdminService;
use crate::catalog::Catalog;
use contracts::{
    agent::{AgentAdmin, OnlineGcRequest},
    containers::{Directory, Kind as ContainerKind},
    controller::HeartbeatRequest,
};
use model::DatasetId;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{ControllerClient, ShutdownSignal};

pub(super) fn heartbeat_loop(
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    signal: ShutdownSignal,
    interval: Duration,
) {
    while signal.wait_interval(interval) {
        if let Ok(status) = admin.status() {
            let _ = controller.heartbeat(&HeartbeatRequest { status });
        }
    }
}

pub(super) fn maintenance_loop(
    catalog: Arc<Catalog>,
    root_files: Option<Arc<pool::Files>>,
    signal: ShutdownSignal,
) {
    let mut share_cursors: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut root_cursor: Option<u64> = None;
    let mut idx = 0usize;
    while signal.wait_interval(Duration::from_secs(1)) {
        let _ = catalog.retire_step();
        if let Ok(shares) = catalog.containers(ContainerKind::Share) {
            share_cursors.retain(|slot, _| shares.iter().any(|c| c.slot == *slot));
            let managed: Vec<_> = shares.into_iter().filter(|c| c.slot != 0).collect();
            if !managed.is_empty() {
                let c = &managed[idx % managed.len()];
                idx = idx.wrapping_add(1);
                if let Ok(_lease) = catalog.enter(DatasetId(c.dataset))
                    && let Ok(fs) = catalog.filesystem(c)
                {
                    let cursor = share_cursors.get(&c.slot).copied().flatten();
                    let _ = fs.reconcile();
                    fs.resume_reclamation();
                    if let Ok(next) = fs.reap_orphans(cursor, 32) {
                        share_cursors.insert(c.slot, next);
                    }
                }
            }
        }
        if let Some(root) = &root_files {
            let _ = root.reconcile();
            root.resume_reclamation();
            if let Ok(next) = root.reap_orphans(root_cursor, 32) {
                root_cursor = next;
            }
        }
    }
    catalog.suspend_reclamation();
    if let Some(root) = &root_files {
        root.suspend_reclamation();
    }
}

pub(super) fn online_gc_loop(
    engine: Arc<pool::gc::OnlineGcEngine>,
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
) {
    while signal.wait_interval(interval) {
        if let Err(err) = engine.try_run_once(OnlineGcRequest::default()) {
            eprintln!("gamja-agent: background online GC sweep skipped: {err}");
        }
    }
}
