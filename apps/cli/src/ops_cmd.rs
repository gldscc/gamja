//! Operational DX commands: `top`, `events watch`, `hook`, `placement policy`, and `ask`.

use crate::{
    ArgCursor,
    http_client::{console_login, http_post_json, origin_of, stream_sse},
    output::{OutputFormat, print_json_bytes},
    remote::{ConnectionFlags, RemoteTarget},
    text,
};
use contracts::{
    events::{
        CloudEvent, EventSeverity, HookConfig, HookEventFilter, HookTargetPreset,
        HookUpsertRequest, OutboxReplayRequest,
    },
    ops::RollupWindow,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{env, ffi::OsString, thread, time::Duration};

const HOOK_USAGE: &str = "Usage:
  gamja hook list
  gamja hook add --id <id> --name <name> --url <url> [--preset webhook|slack|discord|teams|pagerduty|opsgenie] [--secret <val>] [--dedup-secs <n>] [--min-severity info|warning|critical] [--event-type <pat>]... [--subject <pat>]... [--disabled]
  gamja hook delete <hook-id>
  gamja hook test <hook-id> [--console <url>]
  gamja hook dlq
  gamja hook replay <entry-id>";

pub fn run_top(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut window = RollupWindow::OneMin;
    let mut once = false;
    let mut interval_ms: u64 = 1000;
    let mut iterations: usize = 1;
    let mut has_iterations = false;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--window" | "-w" => {
                window = cursor.next_parsed("--window requires 1m, 5m, or 1h", parse_window)?;
            }
            "--once" => once = true,
            "--interval-ms" => interval_ms = cursor.next_num("--interval-ms requires ms")?,
            "--iterations" => {
                iterations = cursor.next_num("--iterations requires a count")?;
                has_iterations = true;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: gamja top [--window 1m|5m|1h] [--once] [--interval-ms <ms>] [--iterations <n>]".into(),
                ));
            }
        }
    }

    let max_iters = if once {
        1
    } else if has_iterations {
        iterations.max(1)
    } else {
        10
    };

    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => poll_repeat(max_iters, interval_ms, || {
            format.present(&ctrl.cluster_telemetry(window)?)
        }),
        RemoteTarget::Agent(agent) => {
            use contracts::agent::AgentAdmin;
            poll_repeat(max_iters, interval_ms, || format.present(&agent.status()?))
        }
    }
}

pub fn run_events(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]".into(),
        ));
    };
    if sub != "watch" {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]".into(),
        ));
    }

    let mut since_seq: u64 = 0;
    let mut limit: usize = 64;
    let mut min_severity: Option<EventSeverity> = None;
    let mut type_prefix: Option<String> = None;
    let mut once = false;
    let mut sse_url: Option<String> = None;
    let mut interval_ms: u64 = 1000;
    let mut max_polls: usize = 1;
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--since-seq" => since_seq = cursor.next_num("--since-seq requires a number")?,
            "--limit" => limit = cursor.next_num("--limit requires a number")?,
            "--severity" => {
                min_severity = Some(
                    cursor
                        .next_parsed("--severity requires info|warning|critical", parse_severity)?,
                );
            }
            "--type" => {
                type_prefix = Some(cursor.next_string("--type requires an event prefix")?);
            }
            "--once" => once = true,
            "--interval-ms" => interval_ms = cursor.next_num("--interval-ms requires ms")?,
            "--max-polls" => max_polls = cursor.next_num("--max-polls requires count")?,
            "--sse" => sse_url = Some(cursor.next_string("--sse requires an http:// URL")?),
            _ => return Err(Error::InvalidArgument("unknown events watch flag".into())),
        }
    }

    if let Some(url) = sse_url {
        let max_events = if once { limit.max(1) } else { limit };
        let mut collected = Vec::new();
        stream_sse(&url, &[], Duration::from_secs(5), max_events, |sse| {
            if let Ok(evt) = serde_json::from_str::<CloudEvent>(&sse.data) {
                if event_matches(&evt, min_severity, type_prefix.as_deref()) {
                    collected.push(evt);
                }
            } else if !sse.data.is_empty() {
                collected.push(CloudEvent::new(
                    sse.id.unwrap_or_else(|| "sse".into()),
                    "sse",
                    sse.event.unwrap_or_else(|| "message".into()),
                    0,
                    "",
                    EventSeverity::Info,
                    json!({ "raw": sse.data }),
                ));
            }
            Ok(true)
        })?;
        return format.present(&collected);
    }

    let ctrl = conn.connect_controller()?;
    let polls = if once { 1 } else { max_polls.max(1) };
    let emitted = collect_outbox_events(
        &OutboxQuery {
            polls,
            interval_ms,
            since_seq,
            limit,
            min_severity,
            type_prefix: type_prefix.as_deref(),
        },
        |cursor_seq, batch_limit| ctrl.list_outbox_events(cursor_seq, batch_limit),
    )?;
    format.present(&emitted)
}

struct OutboxQuery<'a> {
    polls: usize,
    interval_ms: u64,
    since_seq: u64,
    limit: usize,
    min_severity: Option<EventSeverity>,
    type_prefix: Option<&'a str>,
}

fn collect_outbox_events(
    query: &OutboxQuery<'_>,
    mut fetch_outbox: impl FnMut(u64, usize) -> Result<Vec<contracts::events::OutboxEventRecord>>,
) -> Result<Vec<contracts::events::OutboxEventRecord>> {
    let mut cursor_seq = query.since_seq;
    let mut emitted = Vec::new();
    poll_repeat(query.polls, query.interval_ms, || {
        let records = fetch_outbox(cursor_seq, query.limit)?;
        for rec in records {
            cursor_seq = cursor_seq.max(rec.seq);
            if event_matches(&rec.event, query.min_severity, query.type_prefix) {
                emitted.push(rec);
            }
        }
        Ok(())
    })?;
    Ok(emitted)
}

pub fn run_hook(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => format.present(&ctrl.list_hooks()?),
        [sub, rest @ ..] if sub == "add" => {
            let req = parse_hook_add_flags(rest)?;
            format.present(&ctrl.upsert_hook(&req)?)
        }
        [sub, id_os] if sub == "delete" => {
            let hook_id = text(id_os)?;
            ctrl.delete_hook(hook_id)?;
            format.present(&json!({ "deleted": true, "hook_id": hook_id }))
        }
        [sub, id_os, rest @ ..] if sub == "test" => {
            let hook_id = text(id_os)?;
            let console_override = parse_optional_console_flag(rest)?;
            let hooks = ctrl.list_hooks()?;
            let found: &HookConfig = hooks
                .iter()
                .find(|h| h.id == hook_id)
                .ok_or(Error::NotFound)?;
            found.validate()?;
            if let Some(base) = console_override.or_else(|| conn.console_url.clone()) {
                let origin = origin_of(&base)?;
                let url = format!("{origin}/console/api/hooks/test");
                let resp = http_post_json(
                    &url,
                    &[("Origin", &origin)],
                    &json!({ "hook_id": hook_id }),
                    Duration::from_secs(5),
                )?;
                if resp.status < 300 {
                    let parsed: Value = serde_json::from_slice(&resp.body)
                        .unwrap_or_else(|_| json!({ "status": resp.status }));
                    return format.present(&parsed);
                }
            }
            format.present(&json!({
                "hook_id": found.id,
                "preset": found.preset,
                "url": found.url,
                "validated": true,
                "test_event_type": "io.gamja.hook.test",
            }))
        }
        [sub] if sub == "dlq" => format.present(&ctrl.list_hook_dlq()?),
        [sub, rest @ ..] if sub == "replay" => {
            if let [entry_os] = rest {
                return format.present(&ctrl.replay_hook_dlq(text(entry_os)?)?);
            }
            let mut req = OutboxReplayRequest::default();
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--from-seq" => req.from_seq = cursor.next_num("--from-seq requires number")?,
                    "--to-seq" => req.to_seq = Some(cursor.next_num("--to-seq requires number")?),
                    "--hook-id" => {
                        req.hook_id = Some(cursor.next_string("--hook-id requires id")?);
                    }
                    "--limit" => req.limit = cursor.next_num("--limit requires count")?,
                    _ => return Err(Error::InvalidArgument(HOOK_USAGE.into())),
                }
            }
            format.present(&ctrl.replay_outbox(&req)?)
        }
        _ => Err(Error::InvalidArgument(HOOK_USAGE.into())),
    }
}

pub fn run_placement(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "policy" && rest.len() <= 1 => {
            let policy_id = rest.first().map(text).transpose()?;
            let ctrl = conn.connect_controller()?;
            let policy = ctrl.get_placement_policy(policy_id)?;
            let erasure = ctrl.get_erasure_status().ok();
            format.present(&json!({
                "policy": policy,
                "erasure_status": erasure,
            }))
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja placement policy [policy-id]".into(),
        )),
    }
}

pub fn run_ask(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut autopilot_url = conn.autopilot_url.clone();
    let mut console_url = conn.console_url.clone();
    let username = env::var(model::env::CONSOLE_USER).ok();
    let password = env::var(model::env::CONSOLE_PASSWORD).ok();
    let mut cookie = env::var(model::env::CONSOLE_COOKIE).ok();
    let mut csrf = env::var(model::env::CONSOLE_CSRF).ok();
    let mut bearer_token = conn
        .token
        .clone()
        .or_else(|| env::var(model::env::AUTOPILOT_API_TOKEN).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut user_arg = username;
    let mut pass_arg = password;
    let mut question_parts = Vec::new();

    let mut cursor = ArgCursor::new(args);
    while let Some(arg) = cursor.next_flag()? {
        match arg {
            "--autopilot-url" => {
                autopilot_url = Some(cursor.next_string("--autopilot-url requires an HTTP URL")?);
            }
            "--console" | "--console-url" => {
                console_url = Some(cursor.next_string("--console requires an HTTP URL")?);
            }
            "--token" => {
                bearer_token = Some(cursor.next_string("--token requires a bearer token")?);
            }
            "--username" => user_arg = Some(cursor.next_string("--username requires a user")?),
            "--password" => {
                pass_arg = Some(cursor.next_string("--password requires a password")?);
            }
            "--cookie" => cookie = Some(cursor.next_string("--cookie requires a header value")?),
            "--csrf" => csrf = Some(cursor.next_string("--csrf requires a token")?),
            other => question_parts.push(other.to_owned()),
        }
    }

    let question = question_parts.join(" ").trim().to_owned();
    if question.is_empty() {
        return Err(Error::InvalidArgument(
            "usage: gamja ask \"<question>\" [--autopilot-url <http://host:8082> | --console <http://host:8080>] [--username <u> --password <p>]".into(),
        ));
    }
    let timeout = Duration::from_secs(30);

    let (ask_url, resp) = if let Some(autopilot) = autopilot_url {
        let origin = origin_of(&autopilot)?;
        let url = format!("{origin}/v1/autopilot/ask");
        let auth_header = bearer_token.map(|tok| format!("Bearer {tok}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("Authorization", auth));
        }
        let resp = http_post_json(&url, &headers, &json!({ "question": question }), timeout)?;
        ("gamja-autopilot", resp)
    } else if let Some(console) = console_url {
        let origin = origin_of(&console)?;
        if cookie.is_none()
            && let (Some(u), Some(p)) = (user_arg.as_deref(), pass_arg.as_deref())
        {
            let sess = console_login(&origin, u, p, timeout)?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        let mut headers: Vec<(&str, &str)> = vec![("Origin", &origin)];
        if let Some(c) = cookie.as_deref() {
            headers.push(("Cookie", c));
        }
        if let Some(t) = csrf.as_deref() {
            headers.push(("X-CSRF-Token", t));
        }
        let url = format!("{origin}/console/api/autopilot/ask");
        let resp = http_post_json(&url, &headers, &json!({ "question": question }), timeout)?;
        ("console autopilot", resp)
    } else {
        return Err(Error::InvalidArgument(
            "gamja ask requires --autopilot-url <http://host:8082>, GAMJA_AUTOPILOT_URL, --console <http://host:8080>, GAMJA_CONSOLE, or context autopilot_url/console".into(),
        ));
    };

    if resp.status == 401 || resp.status == 403 {
        return Err(Error::Unauthorized);
    }
    if resp.status >= 400 {
        let msg = String::from_utf8_lossy(&resp.body).into_owned();
        return Err(Error::backend_message(format!(
            "{ask_url} returned HTTP {}: {}",
            resp.status, msg
        )));
    }

    print_json_bytes(format, &resp.body, "invalid autopilot JSON response")
}

fn poll_repeat(
    max_iters: usize,
    interval_ms: u64,
    mut step: impl FnMut() -> Result<()>,
) -> Result<()> {
    let delay = Duration::from_millis(interval_ms.max(100));
    for iter in 0..max_iters {
        step()?;
        if iter + 1 < max_iters {
            // Synchronous CLI polling interval between repeated ops RPC calls.
            #[allow(clippy::disallowed_methods)]
            thread::sleep(delay);
        }
    }
    Ok(())
}

fn parse_window(raw: &str) -> Result<RollupWindow> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1m" | "one_min" => Ok(RollupWindow::OneMin),
        "5m" | "five_min" => Ok(RollupWindow::FiveMin),
        "1h" | "one_hour" => Ok(RollupWindow::OneHour),
        _ => Err(Error::InvalidArgument(
            "invalid rollup window (expected 1m, 5m, or 1h)".into(),
        )),
    }
}

fn parse_severity(raw: &str) -> Result<EventSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(EventSeverity::Info),
        "warn" | "warning" => Ok(EventSeverity::Warning),
        "crit" | "critical" => Ok(EventSeverity::Critical),
        _ => Err(Error::InvalidArgument(
            "invalid severity (expected info, warning, or critical)".into(),
        )),
    }
}

fn parse_preset(raw: &str) -> Result<HookTargetPreset> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "webhook" => Ok(HookTargetPreset::Webhook),
        "slack" => Ok(HookTargetPreset::Slack),
        "discord" => Ok(HookTargetPreset::Discord),
        "teams" => Ok(HookTargetPreset::Teams),
        "pagerduty" | "pager_duty" => Ok(HookTargetPreset::PagerDuty),
        "opsgenie" => Ok(HookTargetPreset::Opsgenie),
        _ => Err(Error::InvalidArgument(
            "invalid hook preset (expected webhook, slack, discord, teams, pagerduty, or opsgenie)"
                .into(),
        )),
    }
}

fn event_matches(
    event: &CloudEvent,
    min_severity: Option<EventSeverity>,
    type_prefix: Option<&str>,
) -> bool {
    if let Some(min) = min_severity
        && event.severity < min
    {
        return false;
    }
    if let Some(prefix) = type_prefix
        && !event.event_type.starts_with(prefix)
    {
        return false;
    }
    true
}

fn parse_optional_console_flag(args: &[OsString]) -> Result<Option<String>> {
    match args {
        [] => Ok(None),
        [flag, url] if flag == "--console" => Ok(Some(text(url)?.to_owned())),
        _ => Err(Error::InvalidArgument(
            "expected optional --console <url>".into(),
        )),
    }
}

fn parse_hook_add_flags(args: &[OsString]) -> Result<HookUpsertRequest> {
    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut url: Option<String> = None;
    let mut preset = HookTargetPreset::Webhook;
    let mut secret: Option<String> = None;
    let mut enabled = true;
    let mut dedup_window_secs: u64 = 0;
    let mut filter = HookEventFilter::default();

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--id" => id = Some(cursor.next_string("--id requires value")?),
            "--name" => name = Some(cursor.next_string("--name requires value")?),
            "--url" => url = Some(cursor.next_string("--url requires value")?),
            "--preset" => preset = cursor.next_parsed("--preset requires value", parse_preset)?,
            "--secret" => secret = Some(cursor.next_string("--secret requires value")?),
            "--dedup-secs" => {
                dedup_window_secs = cursor.next_num("--dedup-secs requires seconds")?;
            }
            "--min-severity" => {
                filter.min_severity =
                    cursor.next_parsed("--min-severity requires severity", parse_severity)?;
            }
            "--event-type" => {
                filter
                    .event_types
                    .push(cursor.next_string("--event-type requires pattern")?);
            }
            "--subject" => {
                filter
                    .subjects
                    .push(cursor.next_string("--subject requires pattern")?);
            }
            "--disabled" => enabled = false,
            _ => return Err(Error::InvalidArgument(HOOK_USAGE.into())),
        }
    }

    let req = HookUpsertRequest {
        id: id.ok_or(Error::InvalidArgument("hook add requires --id".into()))?,
        name: name.ok_or(Error::InvalidArgument("hook add requires --name".into()))?,
        preset,
        url: url.ok_or(Error::InvalidArgument("hook add requires --url".into()))?,
        secret: secret.map(contracts::SecretString::new),
        enabled,
        dedup_window_secs,
        filter,
    };
    req.validate()?;
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::events::OutboxEventRecord;

    #[test]
    fn collect_outbox_events_propagates_errors_and_advances_cursor() {
        let err = collect_outbox_events(
            &OutboxQuery {
                polls: 1,
                interval_ms: 100,
                since_seq: 10,
                limit: 32,
                min_severity: None,
                type_prefix: None,
            },
            |_, _| Err(Error::Io(std::io::Error::other("outbox unavailable"))),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));

        let mut seen_cursors = Vec::new();
        let records = collect_outbox_events(
            &OutboxQuery {
                polls: 2,
                interval_ms: 100,
                since_seq: 5,
                limit: 16,
                min_severity: Some(EventSeverity::Warning),
                type_prefix: Some("io.gamja.node."),
            },
            |since, _| {
                seen_cursors.push(since);
                if since == 5 {
                    Ok(vec![
                        OutboxEventRecord {
                            seq: 7,
                            created_at_ms: 100,
                            event: CloudEvent::new(
                                "e1",
                                "ctrl",
                                "io.gamja.node.down",
                                100,
                                "n1",
                                EventSeverity::Critical,
                                json!({}),
                            ),
                        },
                        OutboxEventRecord {
                            seq: 9,
                            created_at_ms: 101,
                            event: CloudEvent::new(
                                "e2",
                                "ctrl",
                                "io.gamja.node.up",
                                101,
                                "n1",
                                EventSeverity::Info,
                                json!({}),
                            ),
                        },
                    ])
                } else {
                    Ok(Vec::new())
                }
            },
        )
        .unwrap();
        assert_eq!(seen_cursors, vec![5, 9]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].seq, 7);
    }
}
