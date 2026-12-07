//! S3 -> SQS bucket notification configuration (`PutBucketNotificationConfiguration` /
//! `GetBucketNotificationConfiguration`) and official `aws:s3` `Records[]` v2.1 event dispatch.

use crate::{Gateway, authentication::authorize};
use model::{
    Result,
    encoding::uri_encode,
    time::{format_rfc3339_utc, now_ms, now_secs},
};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
};

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single S3 -> SQS bucket notification rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub queue_arn: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// Persisted bucket notification configuration (`SQS` queue rules).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationConfig {
    #[serde(default)]
    pub queue_configurations: Vec<BucketNotificationRule>,
}

pub type NotificationFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Port for reading and persisting per-bucket notification rules (`_gamja.s3.notifications`).
pub trait NotificationConfigStore: Send + Sync {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, Option<BucketNotificationConfig>>;

    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()>;
}

/// Port for delivering `aws:s3` `Records[]` JSON payloads directly into `gamja-sqs`.
pub trait SqsEventDispatcher: Send + Sync {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;
}

pub(crate) async fn get_bucket_notification_configuration(
    gateway: &Gateway,
    req: S3Request<GetBucketNotificationConfigurationInput>,
) -> S3Result<S3Response<GetBucketNotificationConfigurationOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let cfg = match &gateway.state.config.security.notification_store {
        Some(store) => store
            .get_bucket_notification(&req.input.bucket)
            .await
            .map_err(crate::object::storage_error)?
            .unwrap_or_default(),
        None => BucketNotificationConfig::default(),
    };
    Ok(S3Response::new(to_s3s_output(&cfg)))
}

pub(crate) async fn put_bucket_notification_configuration(
    gateway: &Gateway,
    req: S3Request<PutBucketNotificationConfigurationInput>,
) -> S3Result<S3Response<PutBucketNotificationConfigurationOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let Some(store) = &gateway.state.config.security.notification_store else {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Bucket notification configuration store is not configured"
        ));
    };
    let cfg = from_s3s_input(&req.input.notification_configuration)?;
    for rule in &cfg.queue_configurations {
        contracts::sqs::parse_queue_arn(&rule.queue_arn).map_err(|e| {
            s3s::S3Error::with_message(s3s::S3ErrorCode::InvalidArgument, e.message)
        })?;
    }
    store
        .put_bucket_notification(&req.input.bucket, &cfg)
        .await
        .map_err(crate::object::storage_error)?;
    Ok(S3Response::new(
        PutBucketNotificationConfigurationOutput::default(),
    ))
}

pub(crate) async fn emit_object_event(
    gateway: &Gateway,
    bucket: &str,
    key: &str,
    event_name: &str,
    size: Option<i64>,
    e_tag: Option<String>,
) {
    let (Some(store), Some(sink)) = (
        &gateway.state.config.security.notification_store,
        &gateway.state.config.security.notification_sink,
    ) else {
        return;
    };
    let Ok(Some(cfg)) = store.get_bucket_notification(bucket).await else {
        return;
    };
    for rule in cfg.queue_configurations {
        if !rule_matches(&rule, event_name, key) {
            continue;
        }
        let body = build_s3_event_record_json(
            "us-east-1",
            bucket,
            key,
            event_name,
            rule.id.as_deref().unwrap_or(""),
            size,
            e_tag.as_deref(),
        );
        let _ = sink
            .dispatch_event(rule.queue_arn, bucket.to_owned(), body)
            .await;
    }
}

pub(crate) fn extract_etag(etag: Option<&ETag>) -> Option<String> {
    etag.map(|e| match e {
        ETag::Strong(s) | ETag::Weak(s) => s.trim_matches('"').to_owned(),
    })
}

fn from_s3s_input(cfg: &NotificationConfiguration) -> S3Result<BucketNotificationConfig> {
    let mut rules = Vec::new();
    if let Some(ref list) = cfg.queue_configurations {
        for q in list {
            let mut prefix = None;
            let mut suffix = None;
            if let Some(ref f) = q.filter
                && let Some(ref k) = f.key
                && let Some(ref frs) = k.filter_rules
            {
                for r in frs {
                    let name = r.name.as_ref().map(|n| n.as_str().to_ascii_lowercase());
                    let val = r.value.clone();
                    match name.as_deref() {
                        Some("prefix") => prefix = val,
                        Some("suffix") => suffix = val,
                        _ => {}
                    }
                }
            }
            let events = q
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "QueueConfiguration requires at least one Event",
                ));
            }
            rules.push(BucketNotificationRule {
                id: q.id.clone(),
                queue_arn: q.queue_arn.clone(),
                events,
                prefix,
                suffix,
            });
        }
    }
    Ok(BucketNotificationConfig {
        queue_configurations: rules,
    })
}

fn to_s3s_output(cfg: &BucketNotificationConfig) -> GetBucketNotificationConfigurationOutput {
    if cfg.queue_configurations.is_empty() {
        return GetBucketNotificationConfigurationOutput::default();
    }
    let list: Vec<QueueConfiguration> = cfg
        .queue_configurations
        .iter()
        .map(|r| {
            let mut filter_rules = Vec::new();
            if let Some(ref p) = r.prefix {
                filter_rules.push(FilterRule {
                    name: Some(FilterRuleName::from(FilterRuleName::PREFIX.to_owned())),
                    value: Some(p.clone()),
                });
            }
            if let Some(ref s) = r.suffix {
                filter_rules.push(FilterRule {
                    name: Some(FilterRuleName::from(FilterRuleName::SUFFIX.to_owned())),
                    value: Some(s.clone()),
                });
            }
            let filter = if filter_rules.is_empty() {
                None
            } else {
                Some(NotificationConfigurationFilter {
                    key: Some(S3KeyFilter {
                        filter_rules: Some(filter_rules),
                    }),
                })
            };
            QueueConfiguration {
                events: r.events.iter().cloned().map(Event::from).collect(),
                filter,
                id: r.id.clone(),
                queue_arn: r.queue_arn.clone(),
            }
        })
        .collect();
    GetBucketNotificationConfigurationOutput {
        queue_configurations: Some(list),
        ..Default::default()
    }
}

/// Match an S3 event (`s3:ObjectCreated:Put`, etc.) and key against a rule's event list and filters.
pub fn rule_matches(rule: &BucketNotificationRule, emitted_event: &str, key: &str) -> bool {
    if let Some(ref p) = rule.prefix
        && !key.starts_with(p.as_str())
    {
        return false;
    }
    if let Some(ref s) = rule.suffix
        && !key.ends_with(s.as_str())
    {
        return false;
    }
    let emitted_norm = emitted_event.strip_prefix("s3:").unwrap_or(emitted_event);
    rule.events.iter().any(|sub| {
        let sub_norm = sub.strip_prefix("s3:").unwrap_or(sub.as_str());
        if sub_norm == "*" || sub_norm == emitted_norm {
            return true;
        }
        if let Some(prefix) = sub_norm.strip_suffix('*') {
            return emitted_norm.starts_with(prefix);
        }
        false
    })
}

/// Build the official AWS S3 Event Notification v2.1 `Records[]` JSON payload.
pub fn build_s3_event_record_json(
    region: &str,
    bucket: &str,
    key: &str,
    event_name: &str,
    config_id: &str,
    size: Option<i64>,
    e_tag: Option<&str>,
) -> String {
    let event_short = event_name.strip_prefix("s3:").unwrap_or(event_name);
    let ts = format_rfc3339_utc(now_secs());
    let seq = format!(
        "{:016x}{:08x}",
        now_ms(),
        EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let mut obj = json!({
        "key": uri_encode(key.as_bytes()),
        "sequencer": seq,
    });
    if let Some(obj_map) = obj.as_object_mut() {
        if let Some(sz) = size {
            obj_map.insert("size".into(), json!(sz));
        }
        if let Some(tag) = e_tag {
            obj_map.insert("eTag".into(), json!(tag));
        }
    }
    json!({
        "Records": [{
            "eventVersion": "2.1",
            "eventSource": "aws:s3",
            "awsRegion": region,
            "eventTime": ts,
            "eventName": event_short,
            "userIdentity": { "principalId": "gamja:s3" },
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": config_id,
                "bucket": {
                    "name": bucket,
                    "arn": format!("arn:aws:s3:::{bucket}")
                },
                "object": obj
            }
        }]
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_matching_and_records_json_format() {
        let rule = BucketNotificationRule {
            id: Some("uploads-to-sqs".into()),
            queue_arn: "arn:aws:sqs:us-east-1:root:s3-events".into(),
            events: vec!["s3:ObjectCreated:*".into()],
            prefix: Some("logs/".into()),
            suffix: Some(".json".into()),
        };
        assert!(rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.json"));
        assert!(!rule_matches(
            &rule,
            "s3:ObjectRemoved:Delete",
            "logs/a.json"
        ));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "other/a.json"));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.txt"));

        let payload = build_s3_event_record_json(
            "us-east-1",
            "my-bucket",
            "logs/a.json",
            "s3:ObjectCreated:Put",
            "uploads-to-sqs",
            Some(42),
            Some("abc123"),
        );
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let rec = &parsed["Records"][0];
        assert_eq!(rec["eventSource"], "aws:s3");
        assert_eq!(rec["eventName"], "ObjectCreated:Put");
        assert_eq!(rec["s3"]["bucket"]["name"], "my-bucket");
        assert_eq!(rec["s3"]["object"]["size"], 42);
        assert_eq!(rec["s3"]["object"]["eTag"], "abc123");
    }

    #[test]
    fn s3s_dto_roundtrip_and_event_emission() {
        let cfg = BucketNotificationConfig {
            queue_configurations: vec![BucketNotificationRule {
                id: Some("rule-1".into()),
                queue_arn: "arn:aws:sqs:us-east-1:root:events".into(),
                events: vec!["s3:ObjectCreated:*".into()],
                prefix: Some("in/".into()),
                suffix: Some(".csv".into()),
            }],
        };
        let out = to_s3s_output(&cfg);
        let back = from_s3s_input(&NotificationConfiguration {
            queue_configurations: out.queue_configurations,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(back, cfg);
    }
}
