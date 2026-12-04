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
use hooks::{HookDispatcherConfig, HookEngine};
use model::{Error, Result};
use pki::now_ms;
use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

/// Thread-safe wrapper synchronizing `crates/hooks::HookEngine` with Raft-persisted hook configs & DLQ.
pub struct ControllerHooks {
    engine: HookEngine,
}

impl ControllerHooks {
    pub fn new() -> Result<Self> {
        Self::new_with_loopback(false)
    }

    pub fn new_with_loopback(allow_loopback: bool) -> Result<Self> {
        let cfg = HookDispatcherConfig {
            max_retries: 2,
            base_backoff_ms: 25,
            max_backoff_ms: 250,
            request_timeout: Duration::from_secs(3),
            allow_loopback,
            ..HookDispatcherConfig::default()
        };
        let engine = HookEngine::new(cfg)?;
        Ok(Self { engine })
    }

    pub fn sync_from_store(&self, store: &ControllerStore) -> Result<()> {
        let stored = store.list_hooks_internal()?;
        let mut desired_ids = BTreeSet::new();
        for rec in &stored {
            desired_ids.insert(rec.id.clone());
            self.engine.upsert_hook(rec)?;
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
        let now_ms = now_ms();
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
        let report = self.engine.send_test_event(hook_id, &event).await?;
        if report.skipped_circuit_open {
            return Err(Error::ResourceExhausted(
                format!("hook {hook_id} circuit breaker is open").into(),
            ));
        }
        if let Some(dlq_entry) = report.dlq_entry {
            persist_dlq_entry(consensus, dlq_entry)
                .await
                .map_err(after_delivery)?;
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
            self.engine.replay_dlq(entry_id).await?
        } else {
            let report = self
                .engine
                .send_test_event(&persisted.hook_id, &persisted.event)
                .await?;
            if report.skipped_circuit_open {
                return Err(Error::ResourceExhausted(
                    format!(
                        "hook {} circuit breaker is open during DLQ replay",
                        persisted.hook_id
                    )
                    .into(),
                ));
            }
            report
                .record
                .ok_or_else(|| Error::OutcomeUnknown("missing DLQ replay delivery record".into()))?
        };

        if record.status == HookDeliveryStatus::Delivered {
            remove_dlq_entry(consensus, entry_id.to_owned())
                .await
                .map_err(after_delivery)?;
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
            persist_dlq_entry(consensus, updated)
                .await
                .map_err(after_delivery)?;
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

/// Start background leader-only outbox-to-webhook dispatcher worker on the injected Tokio runtime.
pub fn start_outbox_dispatcher(
    consensus: Arc<ConsensusEngine>,
    runtime: tokio::runtime::Handle,
) -> Result<SupervisedWorker> {
    let node_id = consensus.config().node_id.clone();
    let mut rx = consensus.store().subscribe_outbox();
    SupervisedWorker::spawn(format!("gamja-ctrl-hooks-{node_id}"), move |signal| {
        runtime.block_on(async move {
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
        Ok(())
    })
}

/// A webhook was already delivered (or dead-lettered) before its DLQ record
/// was written, so a failure to record it must not read as a clean refusal a
/// client would replay: that would deliver the event a second time.
fn after_delivery(err: ProposeError) -> Error {
    err.after_external_effect().into()
}

async fn persist_dlq_entry(
    consensus: &Arc<ConsensusEngine>,
    entry: HookDlqEntry,
) -> std::result::Result<(), ProposeError> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus.propose(ControllerCommand::UpsertHookDlq {
            entry: Box::new(entry),
        })?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ persist worker failed".into()))?
}

async fn remove_dlq_entry(
    consensus: &Arc<ConsensusEngine>,
    entry_id: String,
) -> std::result::Result<(), ProposeError> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus.propose(ControllerCommand::RemoveHookDlq { entry_id })?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ remove worker failed".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DLQ record that cannot be written after the webhook was delivered must
    /// surface as an unknown outcome, never as a refusal the client replays.
    #[test]
    fn dlq_bookkeeping_failure_after_delivery_is_not_replayable() {
        use contracts::{controller::LeaderRedirect, replication::AuthorityTerm};
        for refusal in [
            ProposeError::NotLeader(LeaderRedirect {
                term: AuthorityTerm(2),
                leader_id: None,
                leader_addr: None,
                message: "controller quorum unavailable: no active leader".into(),
            }),
            ProposeError::NoQuorum("controller quorum unavailable".into()),
            ProposeError::Other(Error::ResourceExhausted("busy".into())),
        ] {
            let error = after_delivery(refusal);
            assert!(matches!(error, Error::OutcomeUnknown(_)), "{error:?}");
            let resp = crate::api::error_response(error);
            let reply = transport::http_json::decode_domain_reply(resp.status, &resp.body);
            assert!(reply.typed);
            assert!(matches!(reply.error, Error::OutcomeUnknown(_)));
        }
    }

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
