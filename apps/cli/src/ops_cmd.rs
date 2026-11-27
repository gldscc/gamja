//! Operational DX commands: `top`, `events watch`, `hook`, `placement policy`, and `ask`.

use crate::{
    http_client::{console_login, http_post_json, origin_of, stream_sse},
    number,
    output::{OutputFormat, print_output},
    remote::ConnectionFlags,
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
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--window" | "-w" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--window requires 1m, 5m, or 1h"))?;
                window = parse_window(text(v)?)?;
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            "--interval-ms" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--interval-ms requires ms"))?;
                interval_ms = number(v)?;
                i += 2;
            }
            "--iterations" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--iterations requires a count"))?;
                iterations = number(v)?;
                has_iterations = true;
                i += 2;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: gamja top [--window 1m|5m|1h] [--once] [--interval-ms <ms>] [--iterations <n>]",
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

    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        for iter in 0..max_iters {
            let summary = ctrl.cluster_telemetry(window)?;
            print_output(format, &summary)?;
            if iter + 1 < max_iters {
                thread::sleep(Duration::from_millis(interval_ms.max(100)));
            }
        }
        return Ok(());
    }
    if conn.has_agent() {
        let agent = conn.connect_agent()?;
        use contracts::agent::AgentAdmin;
        for iter in 0..max_iters {
            let status = agent.status()?;
            print_output(format, &status)?;
            if iter + 1 < max_iters {
                thread::sleep(Duration::from_millis(interval_ms.max(100)));
            }
        }
        return Ok(());
    }
    Err(Error::InvalidArgument(
        "gamja top requires GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
    ))
}

pub fn run_events(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]",
        ));
    };
    if sub != "watch" {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]",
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
    let mut i = 0;
    while i < rest.len() {
        match text(&rest[i])? {
            "--since-seq" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--since-seq requires a number"))?;
                since_seq = number(v)?;
                i += 2;
            }
            "--limit" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--limit requires a number"))?;
                limit = number(v)?;
                i += 2;
            }
            "--severity" => {
                let v = rest.get(i + 1).ok_or(Error::InvalidArgument(
                    "--severity requires info|warning|critical",
                ))?;
                min_severity = Some(parse_severity(text(v)?)?);
                i += 2;
            }
            "--type" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--type requires an event prefix"))?;
                type_prefix = Some(text(v)?.to_owned());
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            "--interval-ms" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--interval-ms requires ms"))?;
                interval_ms = number(v)?;
                i += 2;
            }
            "--max-polls" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--max-polls requires count"))?;
                max_polls = number(v)?;
                i += 2;
            }
            "--sse" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--sse requires an http:// URL"))?;
                sse_url = Some(text(v)?.to_owned());
                i += 2;
            }
            _ => {
                return Err(Error::InvalidArgument("unknown events watch flag"));
            }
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
        return print_output(format, &collected);
    }

    let ctrl = conn.connect_controller()?;
    let polls = if once { 1 } else { max_polls.max(1) };
    let mut cursor = since_seq;
    let mut emitted = Vec::new();
    for poll in 0..polls {
        let records = match ctrl.list_outbox_events(cursor, limit) {
            Ok(recs) => recs,
            Err(_) => {
                // Fallback to ring list if outbox is not mounted on older peers.
                ctrl.list_events()?
                    .into_iter()
                    .enumerate()
                    .map(|(idx, event)| contracts::events::OutboxEventRecord {
                        seq: (idx + 1) as u64,
                        created_at_ms: event.time_ms,
                        event,
                    })
                    .collect()
            }
        };
        for rec in records {
            cursor = cursor.max(rec.seq);
            if event_matches(&rec.event, min_severity, type_prefix.as_deref()) {
                emitted.push(rec);
            }
        }
        if poll + 1 < polls {
            thread::sleep(Duration::from_millis(interval_ms.max(100)));
        }
    }
    print_output(format, &emitted)
}

pub fn run_hook(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => {
            let hooks = ctrl.list_hooks()?;
            print_output(format, &hooks)
        }
        [sub, rest @ ..] if sub == "add" => {
            let req = parse_hook_add_flags(rest)?;
            let saved = ctrl.upsert_hook(&req)?;
            print_output(format, &saved)
        }
        [sub, id_os] if sub == "delete" => {
            let hook_id = text(id_os)?;
            ctrl.delete_hook(hook_id)?;
            print_output(
                format,
                &json!({
                    "deleted": true,
                    "hook_id": hook_id,
                }),
            )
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
            let console_url = console_override.or_else(|| conn.console_url.clone());
            if let Some(base) = console_url {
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
                    return print_output(format, &parsed);
                }
            }
            print_output(
                format,
                &json!({
                    "hook_id": found.id,
                    "preset": found.preset,
                    "url": found.url,
                    "validated": true,
                    "test_event_type": "io.gamja.hook.test",
                }),
            )
        }
        [sub] if sub == "dlq" => {
            let dlq = ctrl.list_hook_dlq()?;
            print_output(format, &dlq)
        }
        [sub, rest @ ..] if sub == "replay" => {
            if let [entry_os] = rest {
                let entry_id = text(entry_os)?;
                let rec = ctrl.replay_hook_dlq(entry_id)?;
                return print_output(format, &rec);
            }
            let mut req = OutboxReplayRequest::default();
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--from-seq" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--from-seq requires number"))?;
                        req.from_seq = number(v)?;
                        i += 2;
                    }
                    "--to-seq" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--to-seq requires number"))?;
                        req.to_seq = Some(number(v)?);
                        i += 2;
                    }
                    "--hook-id" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--hook-id requires id"))?;
                        req.hook_id = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--limit" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--limit requires count"))?;
                        req.limit = number(v)?;
                        i += 2;
                    }
                    _ => return Err(Error::InvalidArgument(HOOK_USAGE)),
                }
            }
            let replayed = ctrl.replay_outbox(&req)?;
            print_output(format, &replayed)
        }
        _ => Err(Error::InvalidArgument(HOOK_USAGE)),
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
            print_output(
                format,
                &json!({
                    "policy": policy,
                    "erasure_status": erasure,
                }),
            )
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja placement policy [policy-id]",
        )),
    }
}

pub fn run_ask(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut console_url = conn.console_url.clone();
    let mut username = env::var("GAMJA_CONSOLE_USER").ok();
    let mut password = env::var("GAMJA_CONSOLE_PASSWORD").ok();
    let mut cookie = env::var("GAMJA_CONSOLE_COOKIE").ok();
    let mut csrf = env::var("GAMJA_CONSOLE_CSRF").ok();
    let mut question_parts = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--console" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--console requires an HTTP URL"))?;
                console_url = Some(text(v)?.to_owned());
                i += 2;
            }
            "--username" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--username requires a user"))?;
                username = Some(text(v)?.to_owned());
                i += 2;
            }
            "--password" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--password requires a password"))?;
                password = Some(text(v)?.to_owned());
                i += 2;
            }
            "--cookie" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--cookie requires a header value"))?;
                cookie = Some(text(v)?.to_owned());
                i += 2;
            }
            "--csrf" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--csrf requires a token"))?;
                csrf = Some(text(v)?.to_owned());
                i += 2;
            }
            other => {
                question_parts.push(other.to_owned());
                i += 1;
            }
        }
    }

    let question = question_parts.join(" ").trim().to_owned();
    if question.is_empty() {
        return Err(Error::InvalidArgument(
            "usage: gamja ask \"<question>\" [--console <http://host:8080>] [--username <u> --password <p>]",
        ));
    }
    let console = console_url.ok_or(Error::InvalidArgument(
        "gamja ask requires --console <http://host:8080>, GAMJA_CONSOLE, or context console URL",
    ))?;
    let origin = origin_of(&console)?;
    let timeout = Duration::from_secs(30);

    if cookie.is_none()
        && let (Some(u), Some(p)) = (username.as_deref(), password.as_deref())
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

    let ask_url = format!("{origin}/console/api/autopilot/ask");
    let resp = http_post_json(
        &ask_url,
        &headers,
        &json!({ "question": question }),
        timeout,
    )?;
    if resp.status == 401 || resp.status == 403 {
        return Err(Error::Unauthorized);
    }
    if resp.status >= 400 {
        let msg = String::from_utf8_lossy(&resp.body).into_owned();
        return Err(Error::Backend(Box::new(std::io::Error::other(format!(
            "console autopilot returned HTTP {}: {}",
            resp.status, msg
        )))));
    }

    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Corruption("invalid autopilot JSON response".into()))?;
    print_output(format, &parsed)
}

fn parse_window(raw: &str) -> Result<RollupWindow> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1m" | "one_min" => Ok(RollupWindow::OneMin),
        "5m" | "five_min" => Ok(RollupWindow::FiveMin),
        "1h" | "one_hour" => Ok(RollupWindow::OneHour),
        _ => Err(Error::InvalidArgument(
            "invalid rollup window (expected 1m, 5m, or 1h)",
        )),
    }
}

fn parse_severity(raw: &str) -> Result<EventSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(EventSeverity::Info),
        "warn" | "warning" => Ok(EventSeverity::Warning),
        "crit" | "critical" => Ok(EventSeverity::Critical),
        _ => Err(Error::InvalidArgument(
            "invalid severity (expected info, warning, or critical)",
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
            "invalid hook preset (expected webhook, slack, discord, teams, pagerduty, or opsgenie)",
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
        _ => Err(Error::InvalidArgument("expected optional --console <url>")),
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

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--id" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--id requires value"))?;
                id = Some(text(v)?.to_owned());
                i += 2;
            }
            "--name" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--name requires value"))?;
                name = Some(text(v)?.to_owned());
                i += 2;
            }
            "--url" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--url requires value"))?;
                url = Some(text(v)?.to_owned());
                i += 2;
            }
            "--preset" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--preset requires value"))?;
                preset = parse_preset(text(v)?)?;
                i += 2;
            }
            "--secret" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--secret requires value"))?;
                secret = Some(text(v)?.to_owned());
                i += 2;
            }
            "--dedup-secs" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--dedup-secs requires seconds"))?;
                dedup_window_secs = number(v)?;
                i += 2;
            }
            "--min-severity" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--min-severity requires severity"))?;
                filter.min_severity = parse_severity(text(v)?)?;
                i += 2;
            }
            "--event-type" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--event-type requires pattern"))?;
                filter.event_types.push(text(v)?.to_owned());
                i += 2;
            }
            "--subject" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--subject requires pattern"))?;
                filter.subjects.push(text(v)?.to_owned());
                i += 2;
            }
            "--disabled" => {
                enabled = false;
                i += 1;
            }
            _ => return Err(Error::InvalidArgument(HOOK_USAGE)),
        }
    }

    let req = HookUpsertRequest {
        id: id.ok_or(Error::InvalidArgument("hook add requires --id"))?,
        name: name.ok_or(Error::InvalidArgument("hook add requires --name"))?,
        preset,
        url: url.ok_or(Error::InvalidArgument("hook add requires --url"))?,
        secret,
        enabled,
        dedup_window_secs,
        filter,
    };
    req.validate()?;
    Ok(req)
}
