//! Webhook management, test dispatch, and DLQ/outbox replay (`gamja hook ...`).

use super::parse_severity;
use crate::{
    ArgCursor,
    http_client::{http_post_json, origin_of},
    output::OutputFormat,
    remote::ConnectionFlags,
    text,
};
use contracts::events::{
    HookConfig, HookEventFilter, HookTargetPreset, HookUpsertRequest, OutboxReplayRequest,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{ffi::OsString, time::Duration};

const HOOK_USAGE: &str = "Usage:
  gamja hook list
  gamja hook add --id <id> --name <name> --url <url> [--preset webhook|slack|discord|teams|pagerduty|opsgenie] [--secret <val>] [--dedup-secs <n>] [--min-severity info|warning|critical] [--event-type <pat>]... [--subject <pat>]... [--disabled]
  gamja hook delete <hook-id>
  gamja hook test <hook-id> [--console <url>]
  gamja hook dlq
  gamja hook replay <entry-id>";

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
