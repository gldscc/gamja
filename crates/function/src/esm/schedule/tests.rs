use super::*;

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
fn enforces_wrapped_payload_and_window_inclusive_limits() {
    let build =
        |input, window| Schedule::new("rate(1 minute)".into(), None, Some(input), Some(window), 0);
    let uuid = "48996045-4b19-4385-81a5-1e870c20e1b1";
    let arn = "arn:gamja:scheduler:us-east-1:acme:schedule/test";
    let slot = u64::MAX;
    let id = format!("{uuid}-{slot}");
    let schedule = build(serde_json::json!("a\\\"💡"), 15).unwrap();
    let limit = schedule.wrapped_event(arn, &id, slot).unwrap().len();
    schedule.validate_payload(uuid, arn, limit).unwrap();
    assert!(matches!(
        schedule.validate_payload(uuid, arn, limit - 1),
        Err(FunctionError::RequestTooLarge(_))
    ));
    assert!(schedule.dispatch_delay_ms(uuid) < 15 * MINUTE_MS);
    assert!(build(serde_json::json!({}), 16).is_err());
    let default = Schedule::new("rate(1 minute)".into(), None, None, None, 0).unwrap();
    assert_eq!(default.timezone, "UTC");
    assert_eq!(default.input, serde_json::json!({}));
    assert_eq!(default.dispatch_delay_ms(uuid), 0);
}
