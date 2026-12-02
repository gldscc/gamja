//! Controller-hosted webhook dispatcher backed by `crates/hooks` and persisted `HOOK_CONFIGS` / `HOOK_DLQ`.

use crate::{
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore},
};
use contracts::events::{
    CloudEvent, EventSeverity, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry,
    OutboxEventRecord,
};
use gateway_kit::{ShutdownSignal, SupervisedWorker};
use hooks::{HookDispatcherConfig, HookEngine, HookError};
use model::{Error, Result};
use pki::unix_now_ms;
use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

/// Thread-safe wrapper synchronizing `crates/hooks::HookEngine` with Raft-persisted hook configs & DLQ.
pub struct ControllerHooks {
    engine: HookEngine,
}

impl ControllerHooks {
    pub fn new() -> Result<Self> {
        let cfg = HookDispatcherConfig {
            max_retries: 2,
            base_backoff_ms: 25,
            max_backoff_ms: 250,
            request_timeout: Duration::from_secs(3),
            ..HookDispatcherConfig::default()
        };
        let engine = HookEngine::new(cfg).map_err(map_hook_error)?;
        Ok(Self { engine })
    }

    pub fn sync_from_store(&self, store: &ControllerStore) -> Result<()> {
        let stored = store.list_hooks_internal()?;
        let mut desired_ids = BTreeSet::new();
        for rec in &stored {
            desired_ids.insert(rec.id.clone());
            let req = rec.to_upsert_request();
            self.engine.upsert_hook(&req).map_err(map_hook_error)?;
        }
        for existing in self.engine.list_hooks() {
            if !desired_ids.contains(&existing.id) {
                let _ = self.engine.remove_hook(&existing.id);
            }
        }
        Ok(())
    }

    pub async fn test_hook(
        &self,
        consensus: &Arc<ConsensusEngine>,
        hook_id: &str,
        custom_event: Option<CloudEvent>,
    ) -> Result<HookDeliveryRecord> {
        self.sync_from_store(consensus.store())?;
        if consensus.store().get_hook_internal(hook_id)?.is_none() {
            return Err(Error::NotFound);
        }
        let now_ms = unix_now_ms();
        let event = match custom_event {
            Some(evt) => {
                evt.validate()?;
                evt
            }
            None => CloudEvent::new(
                format!("hook-test-{hook_id}-{now_ms}"),
                format!("gamja-controller/{}", consensus.config().node_id),
                "io.gamja.hook.test",
                now_ms,
                hook_id,
                EventSeverity::Info,
                serde_json::json!({
                    "hook_id": hook_id,
                    "test": true,
                }),
            ),
        };
        let report = self
            .engine
            .send_test_event(hook_id, &event)
            .await
            .map_err(map_hook_error)?;
        if report.skipped_circuit_open {
            return Err(Error::ResourceExhausted(format!(
                "hook {hook_id} circuit breaker is open"
            )));
        }
        if let Some(dlq_entry) = report.dlq_entry {
            persist_dlq_entry(consensus, dlq_entry).await?;
        }
        report
            .record
            .ok_or_else(|| Error::OutcomeUnknown("missing delivery record from hook test".into()))
    }

    pub async fn replay_dlq(
        &self,
        consensus: &Arc<ConsensusEngine>,
        entry_id: &str,
    ) -> Result<HookDeliveryRecord> {
        self.sync_from_store(consensus.store())?;
        let persisted = consensus
            .store()
            .get_hook_dlq(entry_id)?
            .ok_or(Error::NotFound)?;

        let in_engine = self
            .engine
            .list_dlq()
            .iter()
            .any(|e| e.entry_id == entry_id);
        let record = if in_engine {
            self.engine
                .replay_dlq(entry_id)
                .await
                .map_err(map_hook_error)?
        } else {
            let report = self
                .engine
                .send_test_event(&persisted.hook_id, &persisted.event)
                .await
                .map_err(map_hook_error)?;
            if report.skipped_circuit_open {
                return Err(Error::ResourceExhausted(format!(
                    "hook {} circuit breaker is open during DLQ replay",
                    persisted.hook_id
                )));
            }
            report
                .record
                .ok_or_else(|| Error::OutcomeUnknown("missing DLQ replay delivery record".into()))?
        };

        if record.status == HookDeliveryStatus::Delivered {
            remove_dlq_entry(consensus, entry_id.to_owned()).await?;
        } else if record.status == HookDeliveryStatus::DeadLetter {
            let updated = HookDlqEntry {
                entry_id: persisted.entry_id.clone(),
                hook_id: persisted.hook_id.clone(),
                event: persisted.event.clone(),
                attempts: persisted.attempts.saturating_add(record.attempt),
                last_error: record
                    .error
                    .clone()
                    .unwrap_or_else(|| "delivery failed".to_owned()),
                last_http_status: record.http_status,
                failed_at_ms: record.updated_at_ms,
            };
            persist_dlq_entry(consensus, updated).await?;
        }
        Ok(record)
    }

    pub async fn dispatch_outbox_records<R: std::borrow::Borrow<OutboxEventRecord>>(
        &self,
        consensus: &Arc<ConsensusEngine>,
        records: &[R],
        target_hook_id: Option<&str>,
    ) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.sync_from_store(consensus.store())?;
        if let Some(hook_id) = target_hook_id
            && consensus.store().get_hook_internal(hook_id)?.is_none()
        {
            return Err(Error::NotFound);
        }
        if target_hook_id.is_none() && !self.engine.list_hooks().iter().any(|h| h.enabled) {
            return Ok(());
        }

        for rec in records {
            let rec = rec.borrow();
            if let Some(hook_id) = target_hook_id {
                if let Ok(report) = self.engine.send_test_event(hook_id, &rec.event).await
                    && let Some(entry) = report.dlq_entry
                {
                    let _ = persist_dlq_entry(consensus, entry).await;
                }
            } else if let Ok(reports) = self.engine.dispatch_event(&rec.event).await {
                for report in reports {
                    if let Some(entry) = report.dlq_entry {
                        let _ = persist_dlq_entry(consensus, entry).await;
                    }
                }
            }
        }
        Ok(())
    }
}

async fn run_outbox_dispatch_loop<F, Fut>(
    rx: &mut tokio::sync::broadcast::Receiver<OutboxEventRecord>,
    signal: &ShutdownSignal,
    mut on_record: F,
) where
    F: FnMut(OutboxEventRecord) -> Fut,
    Fut: Future<Output = ()>,
{
    while !signal.is_stopped() {
        tokio::select! {
            biased;
            _ = signal.wait_shutdown_async() => break,
            recv = rx.recv() => match recv {
                Ok(record) => {
                    tokio::select! {
                        biased;
                        _ = signal.wait_shutdown_async() => break,
                        _ = on_record(record) => {}
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

/// Start background leader-only outbox-to-webhook dispatcher worker.
pub fn start_outbox_dispatcher(consensus: Arc<ConsensusEngine>) -> Result<SupervisedWorker> {
    let node_id = consensus.config().node_id.clone();
    let mut rx = consensus.store().subscribe_outbox();
    SupervisedWorker::spawn(format!("gamja-ctrl-hooks-{node_id}"), move |signal| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async move {
            run_outbox_dispatch_loop(&mut rx, &signal, |record| {
                let consensus = consensus.clone();
                async move {
                    if consensus.is_leader() && consensus.has_active_quorum() {
                        let _ = consensus
                            .ephemeral()
                            .hooks()
                            .dispatch_outbox_records(&consensus, &[record], None)
                            .await;
                    }
                }
            })
            .await;
        });
        rt.shutdown_timeout(Duration::from_secs(2));
        Ok(())
    })
}

async fn persist_dlq_entry(consensus: &Arc<ConsensusEngine>, entry: HookDlqEntry) -> Result<()> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus
            .propose(ControllerCommand::UpsertHookDlq { entry })
            .map_err(map_propose_err)?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ persist worker failed".into()))?
}

async fn remove_dlq_entry(consensus: &Arc<ConsensusEngine>, entry_id: String) -> Result<()> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus
            .propose(ControllerCommand::RemoveHookDlq { entry_id })
            .map_err(map_propose_err)?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ remove worker failed".into()))?
}

fn map_propose_err(err: ProposeError) -> Error {
    match err {
        ProposeError::NotLeader(r) => Error::ResourceExhausted(r.message),
        ProposeError::NoQuorum(message) => Error::ResourceExhausted(message),
        ProposeError::Other(e) => e,
    }
}

fn map_hook_error(err: HookError) -> Error {
    match err {
        HookError::InvalidArgument(msg) => Error::Conflict(msg),
        HookError::NotFound(_) => Error::NotFound,
        HookError::CircuitOpen(msg) => Error::ResourceExhausted(msg),
        HookError::Http(msg) => Error::Backend(Box::new(std::io::Error::other(msg))),
        HookError::Internal(msg) => Error::OutcomeUnknown(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outbox_dispatch_loop_exits_immediately_on_shutdown_and_cancels_inflight() {
        // 1. Idle receiver exits immediately on ShutdownSignal without 250ms timeout polling.
        let (_tx, mut rx) = tokio::sync::broadcast::channel::<OutboxEventRecord>(4);
        let signal = ShutdownSignal::new();
        let signal_task = signal.clone();
        let task = tokio::spawn(async move {
            run_outbox_dispatch_loop(&mut rx, &signal_task, |_| async {}).await;
        });
        tokio::task::yield_now().await;
        let t0 = std::time::Instant::now();
        signal.notify_shutdown();
        task.await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(100));

        // 2. Slow in-flight webhook dispatch is cancelled promptly when shutdown arrives.
        let (tx2, mut rx2) = tokio::sync::broadcast::channel::<OutboxEventRecord>(4);
        let signal2 = ShutdownSignal::new();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let mut entered_tx = Some(entered_tx);
        let signal2_task = signal2.clone();
        let task2 = tokio::spawn(async move {
            run_outbox_dispatch_loop(&mut rx2, &signal2_task, move |_| {
                let tx = entered_tx.take();
                async move {
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                }
            })
            .await;
        });
        let event = CloudEvent::new(
            "evt-1",
            "ctrl",
            "io.gamja.test",
            1,
            "subj",
            EventSeverity::Info,
            serde_json::json!({}),
        );
        tx2.send(OutboxEventRecord {
            seq: 1,
            created_at_ms: 1,
            event,
        })
        .unwrap();
        entered_rx.await.unwrap();
        let t1 = std::time::Instant::now();
        signal2.notify_shutdown();
        task2.await.unwrap();
        assert!(t1.elapsed() < Duration::from_millis(100));
    }
}
