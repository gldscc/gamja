//! Source-agnostic Event Source Mapping supervisor with multi-replica lease coordination,
//! bounded concurrency, exponential error backoff, and clean shutdown drain.

use super::{
    poller::{EventSourcePoller, PollOutcome},
    record::EventSourceMappingRecord,
};
use crate::ports::{EsmLeaseRequest, EventSourceMappingStore};
use model::time::now_ms;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-function-esm";
const DEFAULT_ESM_CONCURRENCY: usize = 2;
const ENABLED_PAGE_SIZE: usize = 100;

/// Tuning knobs for [`EsmSupervisor`].
#[derive(Clone, Debug)]
pub struct EsmSupervisorConfig {
    /// Unique identifier for this `gw-function` replica (used as `lease_owner`).
    pub owner_id: String,
    /// Interval between metadata reconciliation and lease renewal sweeps.
    pub reconcile_interval: Duration,
    /// Lease duration acquired/renewed on each enabled ESM row.
    pub lease_ttl: Duration,
    /// Node-wide per-ESM concurrency cap (bounded by isolate budget).
    pub node_max_concurrency: usize,
    /// Initial backoff after a poll/invocation/permission error.
    pub initial_backoff: Duration,
    /// Maximum exponential backoff on repeated errors.
    pub max_backoff: Duration,
}

impl EsmSupervisorConfig {
    pub fn from_gateway(owner_id: String, max_isolates: usize) -> Self {
        Self {
            owner_id,
            reconcile_interval: Duration::from_secs(1),
            lease_ttl: Duration::from_secs(15),
            node_max_concurrency: max_isolates.max(1),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

struct ActiveWorker {
    namespace: String,
    uuid: String,
    cancel: CancellationToken,
    config_tx: watch::Sender<EventSourceMappingRecord>,
    handle: JoinHandle<()>,
}

/// Running ESM supervisor task with graceful cancellation and batch drain.
pub struct EsmSupervisor {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl EsmSupervisor {
    pub fn spawn<S>(
        store: Arc<S>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
    ) -> Self
    where
        S: EventSourceMappingStore,
    {
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            supervise_loop(store, pollers, config, loop_cancel).await;
        });
        Self { cancel, handle }
    }

    /// Stop discovering new ESMs, cancel all active pollers, drain in-flight batches, and release leases.
    pub async fn shutdown(mut self, timeout: Duration) {
        self.cancel.cancel();
        if tokio::time::timeout(timeout, &mut self.handle)
            .await
            .is_err()
        {
            self.handle.abort();
            let _ = self.handle.await;
        }
    }
}

async fn supervise_loop<S>(
    store: Arc<S>,
    pollers: Vec<Arc<dyn EventSourcePoller>>,
    config: EsmSupervisorConfig,
    cancel: CancellationToken,
) where
    S: EventSourceMappingStore,
{
    let mut workers: HashMap<(String, String), ActiveWorker> = HashMap::new();
    let lease_ttl_ms = config.lease_ttl.as_millis().max(100) as u64;

    loop {
        reconcile_once(
            &store,
            &pollers,
            &config,
            lease_ttl_ms,
            &cancel,
            &mut workers,
        )
        .await;
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(config.reconcile_interval) => {}
        }
    }

    // Graceful shutdown: cancel every per-ESM worker, wait for active batches to drain, release leases.
    for worker in workers.values() {
        worker.cancel.cancel();
    }
    for (_, worker) in workers {
        let _ = worker.handle.await;
        let _ = store
            .release_esm_lease(&worker.namespace, &worker.uuid, &config.owner_id)
            .await;
    }
}

async fn reconcile_once<S>(
    store: &Arc<S>,
    pollers: &[Arc<dyn EventSourcePoller>],
    config: &EsmSupervisorConfig,
    lease_ttl_ms: u64,
    root_cancel: &CancellationToken,
    workers: &mut HashMap<(String, String), ActiveWorker>,
) where
    S: EventSourceMappingStore,
{
    // Reap any workers that already exited.
    workers.retain(|_, w| !w.handle.is_finished());

    let enabled = match list_all_enabled(store).await {
        Ok(items) => items,
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to list enabled event source mappings",
                &[model::log::Field::str("error", err.detail())],
            );
            return;
        }
    };

    let mut active_keys = HashSet::with_capacity(enabled.len());
    let now = now_ms();

    for leased in enabled {
        if root_cancel.is_cancelled() {
            return;
        }
        let ns = leased.record.namespace.clone();
        let uuid = leased.record.uuid.clone();
        let key = (ns.clone(), uuid.clone());
        active_keys.insert(key.clone());

        let Some(poller) = pollers
            .iter()
            .find(|p| p.supports(&leased.record.event_source_arn))
            .cloned()
        else {
            continue;
        };

        if let Some(worker) = workers.get(&key) {
            // Renew lease and push any config update.
            match store
                .acquire_or_renew_esm_lease(EsmLeaseRequest {
                    namespace: &ns,
                    uuid: &uuid,
                    owner: &config.owner_id,
                    now_ms: now,
                    ttl_ms: lease_ttl_ms,
                })
                .await
            {
                Ok(Some(fresh)) => {
                    let _ = worker.config_tx.send(fresh);
                }
                Ok(None) => {
                    // Lease lost or ESM disabled/deleted; stop worker immediately.
                    if let Some(removed) = workers.remove(&key) {
                        removed.cancel.cancel();
                        let _ = removed.handle.await;
                    }
                }
                Err(err) => {
                    model::log::warn(
                        COMPONENT,
                        "failed to renew ESM lease",
                        &[
                            model::log::Field::str("uuid", &uuid),
                            model::log::Field::str("error", err.detail()),
                        ],
                    );
                }
            }
            continue;
        }

        if !leased.lease.is_available_for(&config.owner_id, now) {
            continue;
        }
        let acquired = match store
            .acquire_or_renew_esm_lease(EsmLeaseRequest {
                namespace: &ns,
                uuid: &uuid,
                owner: &config.owner_id,
                now_ms: now,
                ttl_ms: lease_ttl_ms,
            })
            .await
        {
            Ok(Some(fresh)) => fresh,
            Ok(None) => continue,
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    "failed to acquire ESM lease",
                    &[
                        model::log::Field::str("uuid", &uuid),
                        model::log::Field::str("error", err.detail()),
                    ],
                );
                continue;
            }
        };

        let worker_cancel = root_cancel.child_token();
        let (config_tx, config_rx) = watch::channel(acquired);
        let handle = tokio::spawn(run_esm_worker(
            Arc::clone(store),
            poller,
            config_rx,
            config.clone(),
            worker_cancel.clone(),
        ));
        workers.insert(
            key,
            ActiveWorker {
                namespace: ns,
                uuid,
                cancel: worker_cancel,
                config_tx,
                handle,
            },
        );
    }

    // Stop any worker whose ESM is no longer Enabled (disabled or deleted).
    let stale_keys: Vec<(String, String)> = workers
        .keys()
        .filter(|k| !active_keys.contains(*k))
        .cloned()
        .collect();
    for key in stale_keys {
        if let Some(worker) = workers.remove(&key) {
            worker.cancel.cancel();
            let _ = worker.handle.await;
            let _ = store
                .release_esm_lease(&worker.namespace, &worker.uuid, &config.owner_id)
                .await;
        }
    }
}

async fn list_all_enabled<S: EventSourceMappingStore>(
    store: &Arc<S>,
) -> crate::FunctionResult<Vec<super::record::LeasedEventSourceMapping>> {
    let mut all = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let page = store
            .list_enabled_event_source_mappings(marker.as_deref(), ENABLED_PAGE_SIZE)
            .await?;
        let next = if page.has_more {
            page.items.last().map(|item| item.record.uuid.clone())
        } else {
            None
        };
        all.extend(page.items);
        match next {
            Some(m) => marker = Some(m),
            None => return Ok(all),
        }
    }
}

async fn run_esm_worker<S: EventSourceMappingStore>(
    store: Arc<S>,
    poller: Arc<dyn EventSourcePoller>,
    config_rx: watch::Receiver<EventSourceMappingRecord>,
    supervisor_cfg: EsmSupervisorConfig,
    cancel: CancellationToken,
) {
    let mut in_flight: JoinSet<PollOutcome> = JoinSet::new();
    let mut backoff = Duration::ZERO;
    let mut last_recorded_result = config_rx.borrow().last_processing_result.clone();

    while !cancel.is_cancelled() {
        let mapping = config_rx.borrow().clone();
        let max_conc = effective_concurrency(&mapping, supervisor_cfg.node_max_concurrency);

        // Spawn up to `max_conc` concurrent pollers when not in error backoff.
        if backoff.is_zero() {
            while in_flight.len() < max_conc && !cancel.is_cancelled() {
                let poller = Arc::clone(&poller);
                let mapping = mapping.clone();
                let task_cancel = cancel.clone();
                in_flight.spawn(async move { poller.poll_once(&mapping, &task_cancel).await });
            }
        }

        if !backoff.is_zero() {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Ok(outcome) = res {
                        handle_outcome(
                            &store,
                            &mapping,
                            outcome,
                            &supervisor_cfg,
                            &mut backoff,
                            &mut last_recorded_result,
                        )
                        .await;
                    }
                }
                () = tokio::time::sleep(backoff) => {
                    backoff = Duration::ZERO;
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(res) = in_flight.join_next() => {
                if let Ok(outcome) = res {
                    handle_outcome(
                        &store,
                        &mapping,
                        outcome,
                        &supervisor_cfg,
                        &mut backoff,
                        &mut last_recorded_result,
                    )
                    .await;
                }
            }
        }
    }

    // Drain active batches cleanly before exiting.
    while in_flight.join_next().await.is_some() {}
}

fn effective_concurrency(mapping: &EventSourceMappingRecord, node_cap: usize) -> usize {
    let requested = mapping
        .maximum_concurrency
        .map(|n| n as usize)
        .unwrap_or(DEFAULT_ESM_CONCURRENCY);
    requested.clamp(1, node_cap.max(1))
}

async fn handle_outcome<S: EventSourceMappingStore>(
    store: &Arc<S>,
    mapping: &EventSourceMappingRecord,
    outcome: PollOutcome,
    cfg: &EsmSupervisorConfig,
    backoff: &mut Duration,
    last_recorded_result: &mut String,
) {
    match outcome {
        PollOutcome::Idle => {
            *backoff = Duration::ZERO;
        }
        PollOutcome::Processed { processing_result } => {
            *backoff = Duration::ZERO;
            if *last_recorded_result != processing_result {
                let _ = store
                    .update_esm_processing_result(
                        &mapping.namespace,
                        &mapping.uuid,
                        &processing_result,
                        now_ms(),
                    )
                    .await;
                *last_recorded_result = processing_result;
            }
        }
        PollOutcome::Error { processing_result } => {
            *backoff = if backoff.is_zero() {
                cfg.initial_backoff
            } else {
                (*backoff * 2).min(cfg.max_backoff)
            };
            if *last_recorded_result != processing_result {
                let _ = store
                    .update_esm_processing_result(
                        &mapping.namespace,
                        &mapping.uuid,
                        &processing_result,
                        now_ms(),
                    )
                    .await;
                *last_recorded_result = processing_result;
            }
        }
    }
}
