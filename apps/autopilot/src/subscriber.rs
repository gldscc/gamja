//! Background Event Bus outbox subscriber feeding Warning/Critical CloudEvents into AutopilotEngine.

use crate::service::{AutopilotService, alert_from_cloud_event};
use contracts::events::{EventSeverity, OutboxEventRecord};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::ControllerClient;

const OUTBOX_BATCH_LIMIT: usize = 128;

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

        if matches!(
            rec.event.severity,
            EventSeverity::Warning | EventSeverity::Critical
        ) {
            let alert = alert_from_cloud_event(&rec.event);
            let _ = service.ingest_alert(alert).await;
        }
    }
}
