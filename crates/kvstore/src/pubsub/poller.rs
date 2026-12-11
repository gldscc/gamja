//! Demand-driven active-stripe pollers with lifecycle-bound query admission.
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
use super::cursor::LookbackCursor;
use super::ddb_fanout::{DdbPubSubEvent, PUBSUB_QUERY_LIMIT, poll_pubsub_stripe, pubsub_pk};
use super::state::PubSubScope;

/// Owned handle to one active-stripe background poller task; stopping (or dropping)
/// it cancels the task and any of its queries that have not started executing.
pub(crate) struct StripePollerHandle {
    stopped: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl StripePollerHandle {
    pub(crate) fn stop(self) {
        drop(self);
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

pub(crate) fn spawn_stripe_poller(spec: StripePollerSpec) -> StripePollerHandle {
    let (stop_tx, stop_rx) = watch::channel(false);
    let stopped = Arc::new(AtomicBool::new(false));
    let cursor = LookbackCursor::new(spec.clock.now_ms());
    let task = tokio::spawn(run_poller(spec, Arc::clone(&stopped), stop_rx, cursor));
    StripePollerHandle {
        stopped,
        stop_tx,
        task,
    }
}

async fn run_poller(
    spec: StripePollerSpec,
    stopped: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
    mut cursor: LookbackCursor,
) {
    let pk = pubsub_pk(&spec.scope.namespace, &spec.scope.cluster, spec.stripe);
    let mut schedule = JitterSchedule::new_random(spec.poll_interval, spec.jitter_bps);
    let initial_delay = schedule.initial_phase();
    if !initial_delay.is_zero() {
        tokio::select! {
            biased;
            _ = stop_rx.changed() => return,
            _ = tokio::time::sleep(initial_delay) => {}
        }
    }

    loop {
        let mut after_sk = cursor.begin_cycle(spec.clock.now_ms());
        loop {
            let events = match query_page(&spec, &pk, &after_sk, &stopped, &mut stop_rx).await {
                PageOutcome::Page(events) => events,
                PageOutcome::Failed => break,
                PageOutcome::Stopped => return,
            };
            let full_page = events.len() >= PUBSUB_QUERY_LIMIT;
            if let Some(last) = events.last() {
                after_sk.clone_from(&last.sk);
            }
            let Some(broker) = spec.broker.upgrade() else {
                return;
            };
            for ev in events {
                if cursor.admit(&ev) && ev.origin_pod != spec.pod_id {
                    broker
                        .deliver_remote(&spec.scope, &ev.channel, ev.payload)
                        .await;
                }
            }
            drop(broker);
            if !full_page {
                cursor.end_cycle();
                break;
            }
            tokio::task::yield_now().await;
        }

        let delay = schedule.next_interval();
        tokio::select! {
            biased;
            _ = stop_rx.changed() => return,
            _ = tokio::time::sleep(delay) => {}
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
