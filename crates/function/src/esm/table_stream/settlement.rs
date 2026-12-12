//! Ordered settlement of one bounded batch. The pending stack holds only slice indices.
use super::*;
use crate::esm::pull::batch_failures;
use crate::{
    aws::types::{InvocationType, LogType},
    record::{DeadLetterFailure, FailureSource},
    service::{FailureRouteOutcome, InvokeInput, InvokeOutput, TraceFailure},
};
use model::time::now_ms;

#[derive(serde::Serialize)]
struct Event<'a> {
    #[serde(rename = "Records")]
    records: &'a [Value],
}

enum Outcome {
    Complete,
    Partial(usize),
    Failed,
}

struct Discard<'a> {
    shard: &'a str,
    first: u64,
    end: u64,
    attempts: u32,
    started: u64,
    reason: &'static str,
}

impl<C: CodeBundleStore, R: SqsPollerRuntime> Cycle<C, R> {
    pub(super) async fn trim(
        &self,
        shard: &str,
        cp: Option<&Checkpoint>,
        first: u64,
    ) -> FunctionResult<bool> {
        let (_, end) = self
            .iterator(shard, "TRIM_HORIZON", None)
            .await?
            .ok_or_else(invalid)?;
        if end <= first {
            return Err(invalid());
        }
        self.route(Discard {
            shard,
            first,
            end,
            attempts: 0,
            started: now_ms(),
            reason: "TrimmedDataAccessException",
        })
        .await?;
        self.service.metrics().add_trimmed(end - first);
        self.service
            .metadata()
            .commit_position(&self.mapping, &self.config.owner_id, shard, cp, Some(end))
            .await?;
        Ok(true)
    }

    async fn route(&self, discard: Discard<'_>) -> FunctionResult<()> {
        let m = &self.mapping;
        self.service
            .metadata()
            .leased_stream(m, &self.config.owner_id)
            .await?;
        let payload = json!({"DDBStreamBatchInfo":{
            "streamArn":self.arn,"shardId":discard.shard,
            "startSequenceNumber":discard.first.to_string(),
            "endSequenceNumber":(discard.end-1).to_string(),
            "nextSequenceNumber":discard.end.to_string(),
            "batchSize":discard.end-discard.first},
            "condition":discard.reason,"approximateInvokeCount":discard.attempts})
        .to_string();
        let envelope = self
            .service
            .prepare_async_event(
                &m.namespace,
                &mapping_target(m)?,
                crate::new_uuid_v4()?,
                payload,
            )
            .await?;
        let failure = DeadLetterFailure {
            attempts: discard.attempts,
            last_error_type: discard.reason.into(),
            last_error_message: discard.reason.into(),
            first_attempt_ms: discard.started,
            last_attempt_ms: now_ms(),
            source: FailureSource::Esm {
                mapping_id: m.uuid.clone(),
            },
        };
        let send = self.stream.destination.as_ref().map(|dest| {
            || {
                crate::esm::dispatch_sqs_destination(
                    self.service.runtime(),
                    &envelope,
                    &self.role,
                    30,
                    dest,
                    &envelope.payload,
                    Some(discard.shard),
                )
            }
        });
        if matches!(
            self.service
                .route_failed_event(&envelope, failure, send)
                .await,
            FailureRouteOutcome::Dropped
        ) {
            return Err(FunctionError::Service(
                "Failed to deliver discarded stream range".into(),
            ));
        }
        Ok(())
    }

    async fn invoke(&self, records: &[Value]) -> FunctionResult<Outcome> {
        let m = &self.mapping;
        let target = mapping_target(m)?;
        let snapshot = self
            .service
            .resolve_esm_snapshot(&m.namespace, &target)
            .await?;
        self.service
            .metadata()
            .leased_stream(m, &self.config.owner_id)
            .await?;
        let input = InvokeInput {
            request_id: crate::new_uuid_v4()?,
            invocation_type: InvocationType::RequestResponse,
            log_type: LogType::None,
            payload: serde_json::to_vec(&Event { records })
                .map_err(|_| invalid())?
                .into(),
        };
        match self
            .service
            .invoke_snapshot(&m.namespace, &target, snapshot, input)
            .await
        {
            Ok(InvokeOutput::Completed {
                function_error: None,
                payload,
                ..
            }) => {
                if m.reports_batch_item_failures() {
                    let ids = records
                        .iter()
                        .map(|r| r["dynamodb"]["SequenceNumber"].as_str().unwrap_or_default());
                    let Ok(failed) = batch_failures(&payload, ids.clone()) else {
                        return Ok(Outcome::Failed);
                    };
                    if let Some(index) = ids.into_iter().position(|id| failed.contains(id)) {
                        return Ok(Outcome::Partial(index));
                    }
                }
                Ok(Outcome::Complete)
            }
            Err(e @ (FunctionError::ResourceNotFound(_) | FunctionError::TooManyRequests(_))) => {
                Err(e)
            }
            _ => Ok(Outcome::Failed),
        }
    }

    pub(super) async fn settle(
        &self,
        shard: &str,
        records: &[Value],
        cp: &mut Option<Checkpoint>,
    ) -> FunctionResult<bool> {
        let mut pending = vec![(
            0,
            records.len(),
            0u32,
            self.stream.bisect_batch_on_function_error,
        )];
        let started = now_ms();
        while let Some((lo, hi, retries, bisect)) = pending.pop() {
            let batch = &records[lo..hi];
            let first = sequence(&batch[0])?;
            if retries > 0 {
                tokio::time::sleep(self.config.retry_delay(retries)).await;
                if self.stream.maximum_retry_attempts == -1
                    && self
                        .iterator(shard, "AT_SEQUENCE_NUMBER", Some(first))
                        .await?
                        .is_none()
                {
                    self.trim(shard, cp.as_ref(), first).await?;
                    return Ok(false);
                }
            }
            let trace = self
                .service
                .trace_esm_batch(&self.mapping, batch.len() as u32);
            let outcome = self.invoke(batch).await?;
            let can_retry = self.stream.maximum_retry_attempts < 0
                || retries < self.stream.maximum_retry_attempts as u32;
            let (settled, split) = match outcome {
                Outcome::Complete => (hi, false),
                Outcome::Partial(index) => {
                    trace.failed(TraceFailure::BatchFailureResponseError);
                    (lo + index, false)
                }
                Outcome::Failed => {
                    trace.failed(TraceFailure::Unhandled);
                    (lo, bisect && hi - lo > 1)
                }
            };
            if settled > lo {
                self.advance(shard, cp, &records[settled - 1]).await?;
                trace.checkpoint_advanced((settled - lo) as u32);
                trace.settled((settled - lo) as u32);
            }
            if settled == hi {
                continue;
            }
            if !can_retry {
                let end = sequence(&records[hi - 1])?
                    .checked_add(1)
                    .ok_or_else(invalid)?;
                self.route(Discard {
                    shard,
                    first: sequence(&records[settled])?,
                    end,
                    attempts: retries.saturating_add(1),
                    started,
                    reason: "RetryAttemptsExhausted",
                })
                .await?;
                self.advance(shard, cp, &records[hi - 1]).await?;
                trace.checkpoint_advanced((hi - settled) as u32);
                continue;
            }
            let retry = retries.saturating_add(1);
            if split {
                let mid = lo + (hi - lo) / 2;
                pending.push((mid, hi, retry, true));
                pending.push((lo, mid, retry, true));
            } else {
                pending.push((settled, hi, retry, false));
            }
        }
        Ok(true)
    }

    async fn advance(
        &self,
        shard: &str,
        cp: &mut Option<Checkpoint>,
        last: &Value,
    ) -> FunctionResult<()> {
        let next = sequence(last)?.checked_add(1).ok_or_else(invalid)?;
        *cp = self
            .service
            .metadata()
            .commit_position(
                &self.mapping,
                &self.config.owner_id,
                shard,
                cp.as_ref(),
                Some(next),
            )
            .await?;
        Ok(())
    }
}
