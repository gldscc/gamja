//! Background Event Bus outbox subscriber feeding anomaly CloudEvents into Plane 1 DecisionEngine.

use crate::service::{AutopilotService, alert_from_cloud_event};
use autopilot::{LeaseAcquireOutcome, PlatformTableAutopilotStore, now_ms};
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::ControllerClient;

const OUTBOX_BATCH_LIMIT: usize = 128;
const MAX_TAIL_INIT_PAGES: usize = 64;

/// Returns `true` only for cluster anomaly events (`Warning`/`Critical` or explicit
/// node/disk/quorum fault indicators). Routine `Info` heartbeats are ignored so the
/// EventBus subscriber triggers zero steady-state LLM calls.
pub fn is_anomaly_event(event: &CloudEvent) -> bool {
    if matches!(
        event.severity,
        EventSeverity::Warning | EventSeverity::Critical
    ) || event.event_type == contracts::security_shield::RANSOMWARE_EVENT
    {
        return true;
    }
    let subject_lower = event.subject.to_ascii_lowercase();
    let type_lower = event.event_type.to_ascii_lowercase();
    let is_anomaly_keyword = |s: &str| {
        s.contains("degraded")
            || s.contains("offline")
            || s.contains("io_slow")
            || s.contains("disk_slow")
            || s.contains("quorum")
            || s.contains("failover")
            || s.contains("sub_quorum")
            || s.contains("checksum")
            || s.contains("bit_rot")
            || s.contains("fault")
            || s.contains("gray_failure")
            || s.contains("ransomware")
    };
    let is_infra_subject = subject_lower.contains("node")
        || subject_lower.contains("disk")
        || subject_lower.contains("nvme")
        || subject_lower.contains("quorum")
        || subject_lower.contains("raft")
        || subject_lower.contains("security.ransomware");
    is_anomaly_keyword(&type_lower)
        || (is_infra_subject && is_anomaly_keyword(&subject_lower))
        || (is_infra_subject
            && event
                .data
                .get("summary")
                .and_then(|v| v.as_str())
                .is_some_and(|s| is_anomaly_keyword(&s.to_ascii_lowercase())))
}

/// Handle to the background controller Event Bus subscriber loop.
pub struct EventSubscriberHandle {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl EventSubscriberHandle {
    /// Start the background outbox polling subscriber with a live `ControllerClient` and
    /// mandatory durable `PlatformTableAutopilotStore` (fenced replica lease + durable cursor).
    pub async fn start(
        ctrl: ControllerClient,
        service: Arc<AutopilotService>,
        poll_interval: Duration,
        state_store: Arc<PlatformTableAutopilotStore>,
    ) -> Self {
        let (stop, mut stopping) = watch::channel(false);

        let mut initial_seq: Option<u64> = None;
        let mut was_leader = false;
        let s = Arc::clone(&state_store);
        let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms()))
            .await
            .ok()
            .and_then(std::result::Result::ok);
        if let Some(LeaseAcquireOutcome::Leader { .. }) = outcome {
            was_leader = true;
            let s = Arc::clone(&state_store);
            let saved = tokio::task::spawn_blocking(move || s.load_outbox_cursor())
                .await
                .ok()
                .and_then(std::result::Result::ok)
                .flatten();
            if let Some(saved) = saved {
                initial_seq = Some(saved);
            } else {
                let init_ctrl = ctrl.clone();
                let tail = tokio::task::spawn_blocking(move || {
                    advance_to_outbox_tail(
                        |since, limit| init_ctrl.list_outbox_events(since, limit),
                        MAX_TAIL_INIT_PAGES,
                    )
                })
                .await
                .unwrap_or(0);
                let s = Arc::clone(&state_store);
                let _ =
                    tokio::task::spawn_blocking(move || s.save_outbox_cursor(tail, now_ms())).await;
                initial_seq = Some(tail);
            }
        }

        let interval = poll_interval.max(Duration::from_millis(20));
        let task = tokio::spawn(async move {
            let mut last_seq: u64 = initial_seq.unwrap_or(0);
            let mut initialized_cursor = initial_seq.is_some();
            loop {
                if *stopping.borrow() {
                    break;
                }
                let s = Arc::clone(&state_store);
                let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms()))
                    .await
                    .ok()
                    .and_then(std::result::Result::ok);
                let can_poll = match outcome {
                    Some(LeaseAcquireOutcome::Leader { .. }) => {
                        if !was_leader {
                            was_leader = true;
                            let _ = service.reload_state_snapshot().await;
                            let s = Arc::clone(&state_store);
                            let saved = tokio::task::spawn_blocking(move || s.load_outbox_cursor())
                                .await
                                .ok()
                                .and_then(std::result::Result::ok)
                                .flatten();
                            if let Some(saved) = saved {
                                last_seq = saved;
                                initialized_cursor = true;
                            } else if !initialized_cursor {
                                let init_ctrl = ctrl.clone();
                                last_seq = tokio::task::spawn_blocking(move || {
                                    advance_to_outbox_tail(
                                        |since, limit| init_ctrl.list_outbox_events(since, limit),
                                        MAX_TAIL_INIT_PAGES,
                                    )
                                })
                                .await
                                .unwrap_or(0);
                                let s = Arc::clone(&state_store);
                                let seq = last_seq;
                                let _ = tokio::task::spawn_blocking(move || {
                                    s.save_outbox_cursor(seq, now_ms())
                                })
                                .await;
                                initialized_cursor = true;
                            }
                        }
                        true
                    }
                    _ => {
                        was_leader = false;
                        false
                    }
                };

                if can_poll {
                    let ctrl_clone = ctrl.clone();
                    let since = last_seq;
                    let batch_res = tokio::task::spawn_blocking(move || {
                        ctrl_clone.list_outbox_events(since, OUTBOX_BATCH_LIMIT)
                    })
                    .await;

                    if let Ok(Ok(records)) = batch_res {
                        let ok =
                            process_outbox_batch(&records, &mut last_seq, &service, &state_store)
                                .await;
                        if !ok {
                            was_leader = false;
                        }
                    }
                }

                tokio::select! {
                    _ = stopping.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });

        Self {
            stop,
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Advance `last_seq` to the current controller outbox tail without calling `ingest_alert`.
/// Bounded by `max_pages` so startup terminates cleanly even under continuous event load.
fn advance_to_outbox_tail<F>(mut fetch_batch: F, max_pages: usize) -> u64
where
    F: FnMut(u64, usize) -> model::Result<Vec<OutboxEventRecord>>,
{
    let mut last_seq: u64 = 0;
    for _ in 0..max_pages {
        let Ok(records) = fetch_batch(last_seq, OUTBOX_BATCH_LIMIT) else {
            break;
        };
        let Some(page_max) = records.iter().map(|r| r.seq).max() else {
            break;
        };
        if page_max <= last_seq {
            break;
        }
        last_seq = page_max;
        if records.len() < OUTBOX_BATCH_LIMIT {
            break;
        }
    }
    last_seq
}

async fn process_outbox_batch(
    records: &[OutboxEventRecord],
    last_seq: &mut u64,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
) -> bool {
    for rec in records {
        if rec.seq <= *last_seq {
            continue;
        }
        let s = Arc::clone(state_store);
        let verified = tokio::task::spawn_blocking(move || s.verify_lease_at(now_ms()))
            .await
            .ok()
            .is_some_and(|r| r.is_ok());
        if !verified {
            return false;
        }
        ingest_outbox_record(rec, last_seq, service).await;
        let s = Arc::clone(state_store);
        let seq = *last_seq;
        let saved = tokio::task::spawn_blocking(move || s.save_outbox_cursor(seq, now_ms()))
            .await
            .ok()
            .is_some_and(|r| r.is_ok());
        if !saved {
            return false;
        }
    }
    true
}

async fn ingest_outbox_record(
    rec: &OutboxEventRecord,
    last_seq: &mut u64,
    service: &AutopilotService,
) {
    if is_anomaly_event(&rec.event) {
        let alert = alert_from_cloud_event(&rec.event);
        let _ = service.ingest_alert(alert).await;
    }
    *last_seq = rec.seq;
    service
        .metrics()
        .subscriber_events_total
        .fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_routine_info_and_accepts_anomalies() {
        for (etype, subj, sev, expected) in [
            (
                "io.gamja.node.heartbeat",
                "node-01",
                EventSeverity::Info,
                false,
            ),
            (
                "io.gamja.disk.io_slow",
                "node-01",
                EventSeverity::Warning,
                true,
            ),
            (
                "io.gamja.quorum.degraded",
                "rg-1",
                EventSeverity::Info,
                true,
            ),
            (
                contracts::security_shield::RANSOMWARE_EVENT,
                "security.ransomware/user:mallory",
                EventSeverity::Critical,
                true,
            ),
        ] {
            let e = CloudEvent::new("e", "ctrl", etype, 1, subj, sev, serde_json::json!({}));
            assert_eq!(is_anomaly_event(&e), expected, "{etype}");
        }
    }

    #[tokio::test]
    async fn tail_init_skips_historical_anomalies_and_ingests_only_new_events() {
        let mk_anomaly = |seq: u64, node: &str| OutboxEventRecord {
            seq,
            created_at_ms: seq * 1000,
            event: CloudEvent::new(
                format!("evt-{seq}"),
                "gamja-controller/ctrl-1",
                "io.gamja.disk.io_slow",
                seq * 1000,
                node,
                EventSeverity::Critical,
                serde_json::json!({
                    "cluster": "prod",
                    "zone": "az-a",
                    "summary": format!("historical anomaly {seq}"),
                }),
            ),
        };

        // Pre-existing historical anomalies committed before autopilot startup (multi-page).
        let total_historical = (OUTBOX_BATCH_LIMIT + 5) as u64;
        let mut outbox: Vec<OutboxEventRecord> = (1..=total_historical)
            .map(|seq| mk_anomaly(seq, "node-hist"))
            .collect();

        let service = AutopilotService::new_in_memory_for_test(
            autopilot::AutopilotConfig::default(),
            Arc::new(crate::backend::MockDisconnectedBackend),
        )
        .unwrap();

        let mut last_seq = advance_to_outbox_tail(
            |since, limit| {
                Ok(outbox
                    .iter()
                    .filter(|r| r.seq > since)
                    .take(limit)
                    .cloned()
                    .collect())
            },
            MAX_TAIL_INIT_PAGES,
        );
        assert_eq!(last_seq, total_historical);
        assert_eq!(
            service
                .metrics()
                .subscriber_events_total
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

        // Even if a poll returns overlapping historical records, only seq > initial_tail_seq ingests.
        let new_seq = total_historical + 1;
        outbox.push(mk_anomaly(new_seq, "node-fresh"));
        let overlapping_batch = vec![
            outbox[(total_historical - 1) as usize].clone(),
            outbox[total_historical as usize].clone(),
        ];
        for rec in &overlapping_batch {
            if rec.seq > last_seq {
                ingest_outbox_record(rec, &mut last_seq, &service).await;
            }
        }

        assert_eq!(last_seq, new_seq);
        assert_eq!(
            service
                .metrics()
                .subscriber_events_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);

        // Verify page cap bounds tail-init when a stream produces unbounded pages.
        let capped = advance_to_outbox_tail(
            |since, limit| {
                Ok(((since + 1)..=(since + limit as u64))
                    .map(|seq| mk_anomaly(seq, "node-stream"))
                    .collect())
            },
            3,
        );
        assert_eq!(capped, (OUTBOX_BATCH_LIMIT * 3) as u64);
    }
}
