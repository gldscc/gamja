//! Scheduled event source mappings run under the existing ESM lease.

mod expression;
#[cfg(test)]
mod tests;

use async_trait::async_trait;
use contracts::authz::parse_arn;
use expression::{MINUTE_MS, ScheduleExpression};
use jiff::tz::TimeZone;
use model::{
    crypto::sha256,
    time::{Clock, SystemClock, format_rfc3339_utc},
};
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

use super::{
    EventSource, EventSourceMappingRecord, EventSourcePoller, PollOutcome, Schedule,
    record::ESM_RESULT_OK,
};
use crate::{
    FunctionError, FunctionResult, FunctionService,
    aws::validation::{MAX_ASYNC_PAYLOAD_BYTES, parse_function_target},
    ports::{CodeBundleStore, FunctionMetadataStore, FunctionRuntime},
};

const MAX_FLEXIBLE_MINUTES: u32 = 15;
const MAX_EXPRESSION_BYTES: usize = 256;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

impl Schedule {
    pub(crate) fn new(
        expression: String,
        timezone: Option<String>,
        input: Option<serde_json::Value>,
        flexible_time_window_minutes: Option<u32>,
        now_ms: u64,
    ) -> FunctionResult<Self> {
        if expression.len() > MAX_EXPRESSION_BYTES {
            return Err(FunctionError::invalid(
                "ScheduleExpression exceeds 256 bytes",
            ));
        }
        ScheduleExpression::parse(&expression).map_err(|error| {
            FunctionError::invalid(format!("Invalid ScheduleExpression: {error}"))
        })?;
        let timezone = timezone.unwrap_or_else(|| "UTC".into());
        TimeZone::get(&timezone).map_err(|_| {
            FunctionError::invalid("ScheduleExpressionTimezone must name an IANA timezone")
        })?;
        let input = input.unwrap_or_else(|| serde_json::json!({}));
        if serde_json::to_vec(&input)
            .map_err(|error| FunctionError::invalid(error.to_string()))?
            .len()
            > MAX_ASYNC_PAYLOAD_BYTES
        {
            return Err(FunctionError::invalid("Input exceeds 256 KiB"));
        }
        let flexible_time_window_minutes = flexible_time_window_minutes.unwrap_or(0);
        if flexible_time_window_minutes > MAX_FLEXIBLE_MINUTES {
            return Err(FunctionError::invalid(
                "FlexibleTimeWindowMinutes must be within 0..=15",
            ));
        }
        Ok(Self {
            expression,
            timezone,
            input,
            flexible_time_window_minutes,
            start_ms: now_ms,
            last_fired_ms: now_ms,
        })
    }

    fn dispatch_delay_ms(&self, mapping_id: &str) -> u64 {
        let max = u64::from(self.flexible_time_window_minutes) * MINUTE_MS;
        if max == 0 {
            return 0;
        }
        let [a, b, c, d, ..] = sha256(mapping_id.as_bytes());
        u64::from(u32::from_be_bytes([a, b, c, d])) % max
    }
}

/// The durable CAS must check the current owner, enabled state, revision and checkpoint.
#[async_trait]
pub trait ScheduleSlotStore: Send + Sync {
    async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        slot_ms: u64,
        now_ms: u64,
    ) -> FunctionResult<bool>;
}

#[async_trait]
trait ScheduleRuntime: Send + Sync + 'static {
    async fn claim(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        slot_ms: u64,
        now_ms: u64,
    ) -> FunctionResult<bool>;

    async fn dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        id: String,
        payload: Vec<u8>,
    ) -> FunctionResult<()>;
}

#[async_trait]
impl<M, C, R> ScheduleRuntime for FunctionService<M, C, R>
where
    M: FunctionMetadataStore + ScheduleSlotStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    async fn claim(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        slot_ms: u64,
        now_ms: u64,
    ) -> FunctionResult<bool> {
        self.metadata()
            .claim_schedule_slot(mapping, owner, slot_ms, now_ms)
            .await
    }

    async fn dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        id: String,
        payload: Vec<u8>,
    ) -> FunctionResult<()> {
        let (_, arn) = mapping.parsed_arns()?;
        let target = parse_function_target(&mapping.function_arn, &arn.region, &mapping.namespace)?;
        self.enqueue_event(&mapping.namespace, &target, id, &payload)
            .await?;
        Ok(())
    }
}

pub struct ScheduleEventSourcePoller {
    runtime: Arc<dyn ScheduleRuntime>,
    owner: String,
    clock: Arc<dyn Clock>,
}

impl ScheduleEventSourcePoller {
    pub fn new<M, C, R>(service: Arc<FunctionService<M, C, R>>, owner: String) -> Self
    where
        M: FunctionMetadataStore + ScheduleSlotStore,
        C: CodeBundleStore,
        R: FunctionRuntime,
    {
        Self::with_clock(service, owner, Arc::new(SystemClock))
    }

    pub fn with_clock<M, C, R>(
        service: Arc<FunctionService<M, C, R>>,
        owner: String,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        M: FunctionMetadataStore + ScheduleSlotStore,
        C: CodeBundleStore,
        R: FunctionRuntime,
    {
        Self {
            runtime: service,
            owner,
            clock,
        }
    }

    async fn fire(
        &self,
        mapping: &EventSourceMappingRecord,
        schedule: &Schedule,
        slot: u64,
    ) -> FunctionResult<bool> {
        let id = format!("{}-{slot}", mapping.uuid);
        let payload = serde_json::to_vec(&ScheduledEvent {
            version: "0",
            id: &id,
            source: "gamja.scheduler",
            detail_type: "Scheduled Event",
            time: format_rfc3339_utc(slot / 1000),
            resources: [&mapping.event_source_arn],
            detail: &schedule.input,
        })
        .map_err(|error| FunctionError::Service(error.to_string()))?;
        if !self
            .runtime
            .claim(mapping, &self.owner, slot, self.clock.now_ms())
            .await?
        {
            return Ok(false);
        }
        self.runtime.dispatch(mapping, id, payload).await?;
        Ok(true)
    }
}

#[derive(Serialize)]
struct ScheduledEvent<'a> {
    version: &'static str,
    id: &'a str,
    source: &'static str,
    #[serde(rename = "detail-type")]
    detail_type: &'static str,
    time: String,
    resources: [&'a str; 1],
    detail: &'a serde_json::Value,
}

#[async_trait]
impl EventSourcePoller for ScheduleEventSourcePoller {
    fn supports(&self, event_source_arn: &str) -> bool {
        parse_arn(event_source_arn).is_ok_and(|arn| {
            arn.partition == contracts::authz::Partition::Gamja && arn.service == "scheduler"
        })
    }

    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        let EventSource::Schedule(schedule) = &mapping.source else {
            return schedule_error("stored schedule configuration is missing");
        };
        let Ok(expression) = ScheduleExpression::parse(&schedule.expression) else {
            return schedule_error("stored ScheduleExpression is invalid");
        };
        let Ok(zone) = TimeZone::get(&schedule.timezone) else {
            return schedule_error("stored ScheduleExpressionTimezone is invalid");
        };
        let evaluated_at = self
            .clock
            .now_ms()
            .saturating_sub(schedule.dispatch_delay_ms(&mapping.uuid));
        if !cancel.is_cancelled()
            && let Some(slot) = expression.latest_slot(
                &zone,
                schedule.start_ms,
                schedule.last_fired_ms,
                evaluated_at,
            )
        {
            match self.fire(mapping, schedule, slot).await {
                Ok(true) => {
                    return PollOutcome::Processed {
                        processing_result: ESM_RESULT_OK.into(),
                    };
                }
                Ok(false) => {}
                Err(error) => return schedule_error(error),
            }
        }
        tokio::select! {
            () = cancel.cancelled() => {}
            () = tokio::time::sleep(POLL_INTERVAL) => {}
        }
        PollOutcome::Idle
    }
}

fn schedule_error(error: impl std::fmt::Display) -> PollOutcome {
    PollOutcome::Error {
        processing_result: format!("PROBLEM: Schedule trigger failed: {error}"),
    }
}
