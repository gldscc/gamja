//! Per-mapping ESM worker loop with lease-expiry fencing, consecutive-failure backoff,
//! and confirmed processing-result persistence.

use super::{
    poller::{EventSourcePoller, PollOutcome},
    record::EventSourceMappingRecord,
    supervisor::EsmSupervisorConfig,
};
use crate::ports::EventSourceMappingStore;
use model::time::now_ms;
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-function-esm";
const DEFAULT_ESM_CONCURRENCY: usize = 2;

#[derive(Clone)]
pub(super) struct WorkerState {
    pub record: EventSourceMappingRecord,
    pub lease_expires_at_ms: u64,
}

struct WorkerOutcomeState {
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
    last_recorded_result: String,
    pending_result: Option<String>,
}

pub(super) async fn run_esm_worker<S: EventSourceMappingStore>(
    store: Arc<S>,
    poller: Arc<dyn EventSourcePoller>,
    mut config_rx: watch::Receiver<WorkerState>,
    supervisor_cfg: EsmSupervisorConfig,
    cancel: CancellationToken,
    force_abort: CancellationToken,
) {
    let mut in_flight: JoinSet<PollOutcome> = JoinSet::new();
    let poll_cancel = cancel.child_token();
    let initial_result = config_rx.borrow().record.last_processing_result.clone();
    let mut state = WorkerOutcomeState {
        consecutive_failures: 0,
        backoff_until: None,
        last_recorded_result: initial_result,
        pending_result: None,
    };
    let result_retry_delay = supervisor_cfg
        .initial_backoff
        .min(Duration::from_millis(200));
    let lease_ttl_ms = supervisor_cfg.lease_ttl.as_millis().max(100) as u64;
    let mut config_open = true;

    while !cancel.is_cancelled() && !force_abort.is_cancelled() {
        let current = config_rx.borrow_and_update().clone();
        let fence_at_ms = lease_fence_deadline_ms(current.lease_expires_at_ms, lease_ttl_ms);
        let now = now_ms();
        if now >= fence_at_ms {
            poll_cancel.cancel();
            break;
        }
        let lease_remaining = Duration::from_millis(fence_at_ms - now);
        let max_conc = if state.consecutive_failures > 0 {
            1
        } else {
            effective_concurrency(&current.record, supervisor_cfg.node_max_concurrency)
        };

        if state.backoff_until.is_none() {
            while in_flight.len() < max_conc && !poll_cancel.is_cancelled() {
                let poller = Arc::clone(&poller);
                let mapping = current.record.clone();
                let task_cancel = poll_cancel.clone();
                in_flight.spawn(async move { poller.poll_once(&mapping, &task_cancel).await });
            }
        }

        let backoff_deadline = state.backoff_until;
        let has_pending_result = state.pending_result.is_some();

        tokio::select! {
            biased;
            () = force_abort.cancelled() => {
                in_flight.shutdown().await;
                return;
            }
            () = cancel.cancelled() => break,
            res = config_rx.changed(), if config_open => {
                if res.is_err() {
                    config_open = false;
                }
            }
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                if let Ok(outcome) = res {
                    handle_outcome(&store, &current.record, outcome, &supervisor_cfg, &mut state).await;
                }
            }
            () = async {
                if let Some(deadline) = backoff_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if backoff_deadline.is_some() => {
                state.backoff_until = None;
                flush_pending_result(&store, &current.record, &mut state).await;
            }
            () = tokio::time::sleep(result_retry_delay), if has_pending_result => {
                flush_pending_result(&store, &current.record, &mut state).await;
            }
            () = tokio::time::sleep(lease_remaining) => {
                let latest_expires = config_rx.borrow_and_update().lease_expires_at_ms;
                if now_ms() >= lease_fence_deadline_ms(latest_expires, lease_ttl_ms) {
                    poll_cancel.cancel();
                    break;
                }
            }
        }
    }

    // Drain active batches while ownership remains valid, or abort-and-join strictly
    // before lease expiry / on forced shutdown so no replacement owner can overlap.
    while !in_flight.is_empty() {
        let lease_expires_at_ms = config_rx.borrow_and_update().lease_expires_at_ms;
        let fence_at_ms = lease_fence_deadline_ms(lease_expires_at_ms, lease_ttl_ms);
        let now = now_ms();
        if now >= fence_at_ms {
            poll_cancel.cancel();
            in_flight.shutdown().await;
            return;
        }
        let fence_remaining = Duration::from_millis(fence_at_ms - now);
        tokio::select! {
            biased;
            () = force_abort.cancelled() => {
                poll_cancel.cancel();
                in_flight.shutdown().await;
                return;
            }
            res = config_rx.changed(), if config_open => {
                if res.is_err() {
                    config_open = false;
                }
            }
            () = tokio::time::sleep(fence_remaining) => {
                let latest_expires = config_rx.borrow_and_update().lease_expires_at_ms;
                if now_ms() >= lease_fence_deadline_ms(latest_expires, lease_ttl_ms) {
                    poll_cancel.cancel();
                    in_flight.shutdown().await;
                    return;
                }
            }
            Some(res) = in_flight.join_next() => {
                if let Ok(outcome) = res {
                    let record = config_rx.borrow().record.clone();
                    handle_outcome(&store, &record, outcome, &supervisor_cfg, &mut state).await;
                }
            }
        }
    }
    if state.pending_result.is_some() && !force_abort.is_cancelled() {
        let record = config_rx.borrow().record.clone();
        flush_pending_result(&store, &record, &mut state).await;
    }
}

fn lease_fence_deadline_ms(lease_expires_at_ms: u64, lease_ttl_ms: u64) -> u64 {
    let margin_ms = (lease_ttl_ms / 5).clamp(15, 200).min(lease_ttl_ms / 2);
    lease_expires_at_ms.saturating_sub(margin_ms)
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
    state: &mut WorkerOutcomeState,
) {
    match outcome {
        PollOutcome::Idle => {
            if state.backoff_until.is_none() {
                state.consecutive_failures = 0;
            }
        }
        PollOutcome::Processed { processing_result } => {
            state.consecutive_failures = 0;
            state.backoff_until = None;
            set_pending_result(state, processing_result);
        }
        PollOutcome::Error { processing_result } => {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let shift = state.consecutive_failures.saturating_sub(1).min(30);
            let delay = cfg
                .initial_backoff
                .saturating_mul(1u32 << shift)
                .min(cfg.max_backoff);
            state.backoff_until = Some(Instant::now() + delay);
            set_pending_result(state, processing_result);
        }
    }
    flush_pending_result(store, mapping, state).await;
}

fn set_pending_result(state: &mut WorkerOutcomeState, processing_result: String) {
    if state.last_recorded_result == processing_result {
        state.pending_result = None;
    } else {
        state.pending_result = Some(processing_result);
    }
}

async fn flush_pending_result<S: EventSourceMappingStore>(
    store: &Arc<S>,
    mapping: &EventSourceMappingRecord,
    state: &mut WorkerOutcomeState,
) {
    let Some(result) = state.pending_result.as_deref() else {
        return;
    };
    if state.last_recorded_result == result {
        state.pending_result = None;
        return;
    }
    match store
        .update_esm_processing_result(&mapping.namespace, &mapping.uuid, result, now_ms())
        .await
    {
        Ok(()) => {
            state.last_recorded_result = result.to_owned();
            state.pending_result = None;
        }
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to persist ESM processing result; will retry",
                &[
                    model::log::Field::str("uuid", &mapping.uuid),
                    model::log::Field::str("error", err.detail()),
                ],
            );
        }
    }
}
