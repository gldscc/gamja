//! Demand-driven active-stripe pollers with baseline-gated activation and
//! lifecycle-bound query admission.
//!
//! A new stripe poller first runs the bounded baseline cycle of its delivery window
//! ([`LookbackCursor`]) and publishes the outcome through a `watch` channel; subscriptions
//! that need the stripe are confirmed only once it is [`Activation::Ready`]. A steady-state
//! [`WindowFault`] resets the stripe: every local subscriber routed through it is
//! disconnected with an explicit reason and the poller exits.
//!
//! Every blocking `_gamja.kvstore.pubsub` query holds a broker-wide [`Semaphore`]
//! permit for its whole lifetime and re-checks the owning stripe's `stopped` flag
//! right before executing. Stopping a stripe therefore cancels queued-but-unstarted
//! queries, and poller replacement can never stack unbounded outstanding queries.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use contracts::table::{TableId, TablePort};
use model::jitter::JitterSchedule;
use model::time::Clock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

use super::broker::PubSubBroker;
use super::cursor::{Admission, LookbackCursor, WindowFault};
use super::ddb_fanout::{DdbPubSubEvent, PUBSUB_QUERY_LIMIT, poll_pubsub_stripe, pubsub_pk};
use super::state::PubSubScope;
use crate::resp::RespValue;

/// Activation state of one stripe poller, observed by subscribing connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activation {
    Priming,
    Ready,
    Failed(ActivationError),
}

/// Maximum baseline scan passes (1 initial pass + up to 3 behind-boundary verification
/// passes) before a paginated activation fails closed.
const MAX_BASELINE_PASSES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivationError {
    WindowOverflow,
    BaselineUnstable,
    QueryFailed,
}

impl ActivationError {
    pub(crate) fn into_resp(self) -> RespValue {
        RespValue::error(match self {
            Self::WindowOverflow => {
                "ERR pubsub stripe window overflow during subscription activation; retry"
            }
            Self::BaselineUnstable => {
                "ERR pubsub stripe baseline did not stabilize during subscription activation; retry"
            }
            Self::QueryFailed => "ERR pubsub subscription activation failed; retry",
        })
    }
}

/// Owned handle to one active-stripe background poller task; stopping (or dropping)
/// it cancels the task and any of its queries that have not started executing.
pub(crate) struct StripePollerHandle {
    stopped: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    activation: watch::Receiver<Activation>,
    task: JoinHandle<()>,
}

impl StripePollerHandle {
    pub(crate) fn stop(self) {
        drop(self);
    }

    pub(crate) fn activation(&self) -> watch::Receiver<Activation> {
        self.activation.clone()
    }

    pub(crate) fn failed(&self) -> bool {
        matches!(*self.activation.borrow(), Activation::Failed(_))
    }
}

impl Drop for StripePollerHandle {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

pub(crate) struct StripePollerSpec {
    pub broker: Weak<PubSubBroker>,
    pub table: Arc<dyn TablePort>,
    pub clock: Arc<dyn Clock>,
    pub table_id: TableId,
    pub scope: PubSubScope,
    pub stripe: u8,
    pub pod_id: String,
    pub poll_interval: Duration,
    pub jitter_bps: u16,
    pub poll_counter: Arc<AtomicU64>,
    pub query_permits: Arc<Semaphore>,
}

enum PageOutcome {
    Page(Vec<DdbPubSubEvent>),
    Failed,
    Stopped,
}

enum PassOutcome {
    Complete {
        /// Last sort key of the last full page in this pass, if the pass paginated.
        last_boundary: Option<String>,
        /// `true` if any row newly inserted into `seen` had `sk <= check_boundary`.
        new_behind_boundary: bool,
    },
    Failed,
    Fault(WindowFault),
    Stopped,
}

enum BaselineOutcome {
    Ready,
    Failed(ActivationError),
    Stopped,
}

enum CycleOutcome {
    Complete,
    Failed,
    Fault(WindowFault),
    Stopped,
}

struct PollerRun {
    spec: StripePollerSpec,
    pk: String,
    stopped: Arc<AtomicBool>,
    stop_rx: watch::Receiver<bool>,
    cursor: LookbackCursor,
}

pub(crate) fn spawn_stripe_poller(spec: StripePollerSpec) -> StripePollerHandle {
    let (stop_tx, stop_rx) = watch::channel(false);
    let (activation_tx, activation) = watch::channel(Activation::Priming);
    let stopped = Arc::new(AtomicBool::new(false));
    let run = PollerRun {
        pk: pubsub_pk(&spec.scope.namespace, &spec.scope.cluster, spec.stripe),
        spec,
        stopped: Arc::clone(&stopped),
        stop_rx,
        cursor: LookbackCursor::new(),
    };
    let task = tokio::spawn(run_poller(run, activation_tx));
    StripePollerHandle {
        stopped,
        stop_tx,
        activation,
        task,
    }
}

async fn run_poller(mut run: PollerRun, activation_tx: watch::Sender<Activation>) {
    match run.baseline().await {
        BaselineOutcome::Ready => {}
        BaselineOutcome::Failed(err) => {
            if let Some(broker) = run.spec.broker.upgrade() {
                broker.record_activation_failure(err);
            }
            let _ = activation_tx.send(Activation::Failed(err));
            return;
        }
        BaselineOutcome::Stopped => return,
    }
    let _ = activation_tx.send(Activation::Ready);

    let mut schedule = JitterSchedule::new_random(run.spec.poll_interval, run.spec.jitter_bps);
    let mut delay = schedule.next_bounded_interval();
    loop {
        tokio::select! {
            biased;
            _ = run.stop_rx.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        match run.cycle().await {
            CycleOutcome::Complete | CycleOutcome::Failed => {}
            CycleOutcome::Stopped => return,
            CycleOutcome::Fault(fault) => {
                if let Some(broker) = run.spec.broker.upgrade() {
                    broker
                        .reset_stripe(&run.spec.scope, run.spec.stripe, fault, &run.stopped)
                        .await;
                }
                return;
            }
        }
        delay = schedule.next_bounded_interval();
    }
}

impl PollerRun {
    /// Establish a bounded activation boundary across pages: a single-page baseline
    /// observes the whole window in one query; a paginated baseline re-verifies from the
    /// observation floor until no newly visible row appears behind the previous pass's
    /// pagination boundary (up to `MAX_BASELINE_PASSES`, failing closed otherwise).
    async fn baseline(&mut self) -> BaselineOutcome {
        let mut prev_boundary: Option<String> = None;
        for pass in 0..MAX_BASELINE_PASSES {
            match self.scan_pass(prev_boundary.as_deref()).await {
                PassOutcome::Complete {
                    last_boundary,
                    new_behind_boundary,
                } => {
                    let converged = match (&prev_boundary, &last_boundary) {
                        (_, None) => true,
                        (None, Some(_)) => false,
                        (Some(_), Some(_)) => !new_behind_boundary,
                    };
                    if converged {
                        self.cursor.end_cycle();
                        return BaselineOutcome::Ready;
                    }
                    if pass + 1 == MAX_BASELINE_PASSES {
                        return BaselineOutcome::Failed(ActivationError::BaselineUnstable);
                    }
                    prev_boundary = last_boundary;
                }
                PassOutcome::Failed => {
                    return BaselineOutcome::Failed(ActivationError::QueryFailed);
                }
                PassOutcome::Fault(_) => {
                    return BaselineOutcome::Failed(ActivationError::WindowOverflow);
                }
                PassOutcome::Stopped => return BaselineOutcome::Stopped,
            }
        }
        BaselineOutcome::Failed(ActivationError::BaselineUnstable)
    }

    /// Read the whole window once (page by page) and act on every row.
    async fn cycle(&mut self) -> CycleOutcome {
        match self.scan_pass(None).await {
            PassOutcome::Complete { .. } => {
                self.cursor.end_cycle();
                CycleOutcome::Complete
            }
            PassOutcome::Failed => CycleOutcome::Failed,
            PassOutcome::Fault(fault) => CycleOutcome::Fault(fault),
            PassOutcome::Stopped => CycleOutcome::Stopped,
        }
    }

    async fn scan_pass(&mut self, check_boundary: Option<&str>) -> PassOutcome {
        let mut after_sk = match self.cursor.begin_cycle(self.spec.clock.now_ms()) {
            Ok(sk) => sk,
            Err(fault) => return PassOutcome::Fault(fault),
        };
        let mut last_boundary = None;
        let mut new_behind_boundary = false;
        loop {
            let events = match query_page(
                &self.spec,
                &self.pk,
                &after_sk,
                &self.stopped,
                &mut self.stop_rx,
            )
            .await
            {
                PageOutcome::Page(events) => events,
                PageOutcome::Failed => return PassOutcome::Failed,
                PageOutcome::Stopped => return PassOutcome::Stopped,
            };
            let full_page = events.len() >= PUBSUB_QUERY_LIMIT;
            if let Some(last) = events.last() {
                after_sk.clone_from(&last.sk);
                if full_page {
                    last_boundary = Some(last.sk.clone());
                }
            }
            let Some(broker) = self.spec.broker.upgrade() else {
                return PassOutcome::Stopped;
            };
            for ev in events {
                let remote = ev.origin_pod != self.spec.pod_id;
                let seen_before = self.cursor.seen_len();
                match self.cursor.admit(&ev) {
                    Err(fault) => return PassOutcome::Fault(fault),
                    Ok(Admission::Deliver) if remote => {
                        broker
                            .deliver_remote(&self.spec.scope, &ev.channel, ev.payload)
                            .await;
                    }
                    Ok(Admission::SkewDropped) if remote => broker.record_skew_drop(),
                    Ok(_) => {}
                }
                if let Some(boundary) = check_boundary
                    && self.cursor.seen_len() > seen_before
                    && ev.sk.as_str() <= boundary
                {
                    new_behind_boundary = true;
                }
            }
            drop(broker);
            if !full_page {
                return PassOutcome::Complete {
                    last_boundary,
                    new_behind_boundary,
                };
            }
            tokio::task::yield_now().await;
        }
    }
}

async fn query_page(
    spec: &StripePollerSpec,
    pk: &str,
    after_sk: &str,
    stopped: &Arc<AtomicBool>,
    stop_rx: &mut watch::Receiver<bool>,
) -> PageOutcome {
    let permit: OwnedSemaphorePermit = tokio::select! {
        biased;
        _ = stop_rx.changed() => return PageOutcome::Stopped,
        permit = Arc::clone(&spec.query_permits).acquire_owned() => match permit {
            Ok(permit) => permit,
            Err(_) => return PageOutcome::Stopped,
        },
    };
    let table = Arc::clone(&spec.table);
    let table_id = spec.table_id;
    let pk = pk.to_owned();
    let after_sk = after_sk.to_owned();
    let stopped = Arc::clone(stopped);
    let counter = Arc::clone(&spec.poll_counter);
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if stopped.load(Ordering::Acquire) {
            return None;
        }
        counter.fetch_add(1, Ordering::Relaxed);
        Some(poll_pubsub_stripe(
            table.as_ref(),
            table_id,
            &pk,
            &after_sk,
            PUBSUB_QUERY_LIMIT,
        ))
    })
    .await;
    match res {
        Ok(Some(Ok(events))) => PageOutcome::Page(events),
        Ok(None) => PageOutcome::Stopped,
        Ok(Some(Err(_))) | Err(_) => PageOutcome::Failed,
    }
}
