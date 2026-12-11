use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn ms(value: &str) -> u64 {
    model::time::parse_rfc3339_utc(value).unwrap() * 1000
}

fn latest(expression: &str, zone: &str, after: &str, now: &str) -> Option<u64> {
    ScheduleExpression::parse(expression).unwrap().latest_slot(
        &TimeZone::get(zone).unwrap(),
        0,
        ms(after),
        ms(now),
    )
}

#[test]
fn validates_expression_fields_and_reports_the_invalid_location() {
    for (expression, field) in [
        ("cron(60 0 * * ? *)", "minute"),
        ("cron(0 24 * * ? *)", "hour"),
        ("cron(0 0 32 * ? *)", "day-of-month"),
        ("cron(0 0 0W * ? *)", "day-of-month"),
        ("cron(0 0 * 13 ? *)", "month"),
        ("cron(0 0 ? * 0 *)", "day-of-week"),
        ("cron(0 0 ? * FRI#6 *)", "day-of-week"),
        ("cron(0 0 ? * FRI#2,MON#1 *)", "day-of-week"),
        ("cron(0 0 ? * ? *)", "exactly one field"),
        ("cron(0 0 * * * *)", "exactly one field"),
        ("cron(0 0 * * ? 2200)", "year"),
        ("cron(0/0 0 * * ? *)", "minute"),
        ("cron(0 0 * ? *)", "six fields"),
        ("rate(0 minutes)", "count"),
        ("rate(1 seconds)", "unit"),
        ("rate(1 minutes)", "unit"),
        ("rate(18446744073709551615 days)", "overflows"),
    ] {
        assert!(
            ScheduleExpression::parse(expression)
                .unwrap_err()
                .contains(field),
            "{expression}"
        );
    }
    ScheduleExpression::parse("cron(0,5/15 20-2 ? JAN-MAR MON-FRI 1970-2199)").unwrap();
}

#[test]
fn resolves_last_day_nearest_weekday_and_nth_weekday() {
    for (expression, expected) in [
        ("cron(0 0 L FEB ? 2024)", "2024-02-29T00:00:00Z"),
        ("cron(0 0 1W JUN ? 2024)", "2024-06-03T00:00:00Z"),
        ("cron(0 0 31W MAR ? 2024)", "2024-03-29T00:00:00Z"),
        ("cron(0 0 ? MAY FRI#2 2024)", "2024-05-10T00:00:00Z"),
        ("cron(0 0 ? MAY FRIL 2024)", "2024-05-31T00:00:00Z"),
    ] {
        assert_eq!(
            latest(
                expression,
                "UTC",
                "2024-01-01T00:00:00Z",
                "2024-07-01T00:00:00Z"
            ),
            Some(ms(expected))
        );
    }
}

#[test]
fn skips_spring_gaps_and_uses_the_first_occurrence_in_fall_folds() {
    let expression = "cron(30 2 * * ? 2024)";
    assert_eq!(
        latest(
            expression,
            "America/New_York",
            "2024-03-10T00:00:00Z",
            "2024-03-10T23:00:00Z"
        ),
        None
    );
    assert_eq!(
        latest(
            expression,
            "Europe/Berlin",
            "2024-03-31T00:00:00Z",
            "2024-03-31T21:00:00Z"
        ),
        None
    );
    for (expression, zone, before, first, second) in [
        (
            "cron(30 1 * * ? 2024)",
            "America/New_York",
            "2024-11-03T05:00:00Z",
            "2024-11-03T05:30:00Z",
            "2024-11-03T06:30:00Z",
        ),
        (
            expression,
            "Europe/Berlin",
            "2024-10-27T00:00:00Z",
            "2024-10-27T00:30:00Z",
            "2024-10-27T01:30:00Z",
        ),
    ] {
        assert_eq!(latest(expression, zone, before, second), Some(ms(first)));
        assert_eq!(latest(expression, zone, first, second), None);
    }
}

#[test]
fn rate_starts_after_a_full_interval_and_only_returns_the_latest_due_slot() {
    let expression = ScheduleExpression::parse("rate(1 minute)").unwrap();
    let start = 3_100;
    let latest = |after, now| expression.latest_slot(&TimeZone::UTC, start, after, now);
    assert_eq!(latest(start, start + MINUTE_MS - 1), None);
    assert_eq!(latest(start, start + MINUTE_MS), Some(start + MINUTE_MS));
    let catch_up = start + 120 * MINUTE_MS;
    assert_eq!(latest(start, catch_up + 1_000), Some(catch_up));
    assert_eq!(latest(catch_up, catch_up + 1_000), None);
}

#[test]
fn enforces_input_and_window_inclusive_limits() {
    let build = |len, window| {
        Schedule::new(
            "rate(1 minute)".into(),
            None,
            Some(serde_json::json!("x".repeat(len))),
            Some(window),
            0,
        )
    };
    let schedule = build(MAX_ASYNC_PAYLOAD_BYTES - 2, 15).unwrap();
    assert!(schedule.dispatch_delay_ms("id") < 15 * MINUTE_MS);
    assert!(build(MAX_ASYNC_PAYLOAD_BYTES - 1, 15).is_err());
    assert!(build(0, 16).is_err());
    let default = Schedule::new("rate(1 minute)".into(), None, None, None, 0).unwrap();
    assert_eq!(default.timezone, "UTC");
    assert_eq!(default.input, serde_json::json!({}));
    assert_eq!(default.dispatch_delay_ms("id"), 0);
}

struct LostClaim {
    attempts: AtomicUsize,
}

#[async_trait]
impl ScheduleRuntime for LostClaim {
    async fn claim(
        &self,
        _: &EventSourceMappingRecord,
        _: &str,
        slot: u64,
        _: u64,
    ) -> FunctionResult<bool> {
        assert_eq!(slot, 120 * MINUTE_MS);
        self.attempts.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }

    async fn dispatch(
        &self,
        _: &EventSourceMappingRecord,
        _: String,
        _: Vec<u8>,
    ) -> FunctionResult<()> {
        panic!("an unsuccessful CAS must never enqueue an invocation");
    }
}

#[tokio::test]
async fn lost_claim_skips_the_slot() {
    let mapping: EventSourceMappingRecord = serde_json::from_value(serde_json::json!({
        "uuid": "schedule-id", "namespace": "acme", "function_name": "target",
        "event_source_arn": "arn:gamja:scheduler:us-east-1:acme:schedule/test",
        "function_arn": "arn:gamja:function:us-east-1:acme:function:target",
        "enabled": true, "batch_size": 1, "maximum_batching_window_in_seconds": 0,
        "state": "Enabled", "state_transition_reason": "USER_INITIATED",
        "last_processing_result": "No records processed", "last_modified_ms": 0,
        "revision_id": "revision"
    }))
    .unwrap();
    let schedule = Schedule::new("rate(1 minute)".into(), None, None, None, 0).unwrap();
    let runtime = Arc::new(LostClaim {
        attempts: AtomicUsize::new(0),
    });
    let poller = ScheduleEventSourcePoller {
        runtime: runtime.clone(),
        owner: "node1".into(),
        clock: Arc::new(SystemClock),
    };
    assert!(
        !poller
            .fire(&mapping, &schedule, 120 * MINUTE_MS)
            .await
            .unwrap()
    );
    assert_eq!(runtime.attempts.load(Ordering::Relaxed), 1);
}
