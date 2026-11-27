#![forbid(unsafe_code)]
//! Preset payload formatters for Webhook, Slack, Discord, Teams, PagerDuty, and Opsgenie.

use crate::error::{HookError, Result};
use contracts::events::{CloudEvent, EventSeverity, HookTargetPreset};
use serde_json::{Value, json};

/// Format a [`CloudEvent`] into the target preset's JSON payload.
pub fn format_hook_payload(preset: HookTargetPreset, event: &CloudEvent) -> Result<Value> {
    event
        .validate()
        .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
    match preset {
        HookTargetPreset::Webhook => serde_json::to_value(event).map_err(|e| {
            HookError::InvalidArgument(format!("failed to serialize CloudEvent: {e}"))
        }),
        HookTargetPreset::Slack => Ok(format_slack(event)),
        HookTargetPreset::Discord => Ok(format_discord(event)),
        HookTargetPreset::Teams => Ok(format_teams(event)),
        HookTargetPreset::PagerDuty => Ok(format_pagerduty(event)),
        HookTargetPreset::Opsgenie => Ok(format_opsgenie(event)),
    }
}

fn summary_line(event: &CloudEvent) -> String {
    if event.subject.is_empty() {
        format!("[{}] {}", event.severity, event.event_type)
    } else {
        format!(
            "[{}] {} ({})",
            event.severity, event.event_type, event.subject
        )
    }
}

fn format_slack(event: &CloudEvent) -> Value {
    let headline = summary_line(event);
    let data_pretty = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "text": headline,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": format!("Gamja Alert: {}", event.event_type),
                    "emoji": false
                }
            },
            {
                "type": "section",
                "fields": [
                    { "type": "mrkdwn", "text": format!("*Severity:*\n{}", event.severity) },
                    { "type": "mrkdwn", "text": format!("*Subject:*\n{}", event.subject) },
                    { "type": "mrkdwn", "text": format!("*Source:*\n{}", event.source) },
                    { "type": "mrkdwn", "text": format!("*Event ID:*\n{}", event.id) }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("```{}```", data_pretty)
                }
            }
        ]
    })
}

fn discord_color(severity: EventSeverity) -> u32 {
    match severity {
        EventSeverity::Info => 0x2F80ED,
        EventSeverity::Warning => 0xF2994A,
        EventSeverity::Critical => 0xEB5757,
    }
}

fn format_discord(event: &CloudEvent) -> Value {
    let headline = summary_line(event);
    let data_pretty = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": headline,
        "embeds": [
            {
                "title": event.event_type,
                "description": data_pretty,
                "color": discord_color(event.severity),
                "fields": [
                    { "name": "Severity", "value": event.severity.as_str(), "inline": true },
                    { "name": "Subject", "value": if event.subject.is_empty() { "-" } else { &event.subject }, "inline": true },
                    { "name": "Source", "value": event.source, "inline": true }
                ],
                "footer": { "text": format!("gamja event {} @ {}ms", event.id, event.time_ms) }
            }
        ]
    })
}

fn format_teams(event: &CloudEvent) -> Value {
    let headline = summary_line(event);
    let data_pretty = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": Value::Null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": headline
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                { "title": "Event ID", "value": event.id },
                                { "title": "Severity", "value": event.severity.as_str() },
                                { "title": "Source", "value": event.source },
                                { "title": "Subject", "value": event.subject }
                            ]
                        },
                        {
                            "type": "TextBlock",
                            "wrap": true,
                            "text": data_pretty
                        }
                    ]
                }
            }
        ]
    })
}

fn is_resolve_event(event: &CloudEvent) -> bool {
    if event.data.get("resolved").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    event.event_type.ends_with(".resolved")
        || event.event_type.ends_with(".recovered")
        || event.event_type.ends_with(".cleared")
}

/// Derive a deterministic dedup key so trigger and resolve events correlate cleanly.
pub fn derive_dedup_key(event: &CloudEvent) -> String {
    if let Some(explicit) = event.data.get("dedup_key").and_then(Value::as_str)
        && !explicit.is_empty()
    {
        return explicit.to_owned();
    }
    let base_type = event
        .event_type
        .strip_suffix(".resolved")
        .or_else(|| event.event_type.strip_suffix(".recovered"))
        .or_else(|| event.event_type.strip_suffix(".cleared"))
        .unwrap_or(&event.event_type);
    format!("gamja:{base_type}:{}", event.subject)
}

fn pagerduty_severity(severity: EventSeverity) -> &'static str {
    match severity {
        EventSeverity::Info => "info",
        EventSeverity::Warning => "warning",
        EventSeverity::Critical => "critical",
    }
}

fn format_pagerduty(event: &CloudEvent) -> Value {
    let routing_key = event
        .data
        .get("routing_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("gamja-default-routing-key");
    let action = if is_resolve_event(event) {
        "resolve"
    } else {
        "trigger"
    };
    let dedup_key = derive_dedup_key(event);
    json!({
        "routing_key": routing_key,
        "event_action": action,
        "dedup_key": dedup_key,
        "payload": {
            "summary": summary_line(event),
            "source": event.source,
            "severity": pagerduty_severity(event.severity),
            "component": event.subject,
            "custom_details": event.data
        }
    })
}

fn opsgenie_priority(severity: EventSeverity) -> &'static str {
    match severity {
        EventSeverity::Critical => "P1",
        EventSeverity::Warning => "P3",
        EventSeverity::Info => "P5",
    }
}

fn format_opsgenie(event: &CloudEvent) -> Value {
    let mut message = summary_line(event);
    if message.len() > 130 {
        message.truncate(130);
    }
    let description = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "message": message,
        "alias": derive_dedup_key(event),
        "description": description,
        "priority": opsgenie_priority(event.severity),
        "source": event.source,
        "tags": ["gamja", event.severity.as_str(), event.event_type],
        "details": {
            "event_id": event.id,
            "event_type": event.event_type,
            "subject": event.subject,
            "time_ms": event.time_ms.to_string()
        }
    })
}
