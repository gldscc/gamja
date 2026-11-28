//! Background Event Bus outbox subscriber feeding anomaly CloudEvents into Plane 1 DecisionEngine.

use crate::service::{AutopilotService, alert_from_cloud_event};
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::ControllerClient;

const OUTBOX_BATCH_LIMIT: usize = 128;

/// Returns `true` only for cluster anomaly events (`Warning`/`Critical` or explicit
/// node/disk/quorum fault indicators). Routine `Info` heartbeats are ignored so the
/// EventBus subscriber triggers zero steady-state LLM calls.
pub fn is_anomaly_event(event: &CloudEvent) -> bool {
    if matches!(
        event.severity,
        EventSeverity::Warning | EventSeverity::Critical
    ) || event.event_type == contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE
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
    /// Start the background outbox polling subscriber when a `ControllerClient` is present.
    /// When `controller` is `None`, zero background network tasks or timers are spawned.
    pub fn start(
        controller: Option<ControllerClient>,
        service: Arc<AutopilotService>,
        poll_interval: Duration,
    ) -> Self {
        let (stop, mut stopping) = watch::channel(false);
        let Some(ctrl) = controller else {
            return Self { stop, task: None };
        };

        let interval = poll_interval.max(Duration::from_millis(20));
        let task = tokio::spawn(async move {
            let mut last_seq: u64 = 0;
            loop {
                if *stopping.borrow() {
                    break;
                }
                let ctrl_clone = ctrl.clone();
                let since = last_seq;
                let batch_res = tokio::task::spawn_blocking(move || {
                    ctrl_clone.list_outbox_events(since, OUTBOX_BATCH_LIMIT)
                })
                .await;

                if let Ok(Ok(records)) = batch_res {
                    process_outbox_batch(&records, &mut last_seq, &service).await;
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

async fn process_outbox_batch(
    records: &[OutboxEventRecord],
    last_seq: &mut u64,
    service: &AutopilotService,
) {
    for rec in records {
        if rec.seq <= *last_seq {
            continue;
        }
        *last_seq = rec.seq;
        service
            .metrics()
            .subscriber_events_total
            .fetch_add(1, Ordering::Relaxed);

        if is_anomaly_event(&rec.event) {
            let alert = alert_from_cloud_event(&rec.event);
            let _ = service.ingest_alert(alert).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_routine_info_and_accepts_anomalies() {
        let info_hb = CloudEvent::new(
            "e1",
            "ctrl",
            "io.gamja.node.heartbeat",
            1,
            "node-01",
            EventSeverity::Info,
            serde_json::json!({ "summary": "routine heartbeat" }),
        );
        assert!(!is_anomaly_event(&info_hb));

        let warn_disk = CloudEvent::new(
            "e2",
            "ctrl",
            "io.gamja.disk.io_slow",
            2,
            "node-01",
            EventSeverity::Warning,
            serde_json::json!({ "summary": "nvme p99 spike" }),
        );
        assert!(is_anomaly_event(&warn_disk));

        let info_quorum = CloudEvent::new(
            "e3",
            "ctrl",
            "io.gamja.quorum.degraded",
            3,
            "rg-1",
            EventSeverity::Info,
            serde_json::json!({ "summary": "sub-quorum detected" }),
        );
        assert!(is_anomaly_event(&info_quorum));

        let ransomware_evt = CloudEvent::new(
            "e4",
            "gw-s3",
            contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE,
            4,
            "security.ransomware/user:mallory",
            EventSeverity::Critical,
            serde_json::json!({ "principal_id": "user:mallory", "bucket": "finance" }),
        );
        assert!(is_anomaly_event(&ransomware_evt));
    }
}
