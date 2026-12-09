//! S3 -> SQS & Function bucket notification configuration (`PutBucketNotificationConfiguration` /
//! `GetBucketNotificationConfiguration`) and official `aws:s3` `Records[]` v2.1 event dispatch.

use crate::{Gateway, authentication::authorize};
use async_trait::async_trait;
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

/// Single S3 -> Function bucket notification rule (mapped at the AWS S3 wire boundary to/from
/// `LambdaFunctionConfigurations`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub function_arn: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// Persisted bucket notification configuration (`SQS` queue rules and `Function` trigger rules).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationConfig {
    #[serde(default)]
    pub queue_configurations: Vec<BucketNotificationRule>,
    #[serde(default)]
    pub function_configurations: Vec<FunctionNotificationRule>,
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

/// Hexagonal port for asynchronously invoking a Gamja V8 Function on S3 bucket events
/// and validating destination permissions on `PutBucketNotificationConfiguration`.
#[async_trait]
pub trait FunctionEventDispatcher: Send + Sync {
    async fn dispatch_s3_event(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        payload_json: String,
    ) -> std::result::Result<(), String>;

    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> std::result::Result<(), String>;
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
    if !cfg.function_configurations.is_empty() {
        let Some(dispatcher) = &gateway.state.config.security.function_dispatcher else {
            return Err(s3s::S3Error::with_message(
                s3s::S3ErrorCode::InvalidArgument,
                "Unable to validate the following destination configurations",
            ));
        };
        let bucket_arn = format!("arn:aws:s3:::{}", req.input.bucket);
        let source_namespace = resolve_bucket_namespace(gateway, &req.input.bucket).await;
        for rule in &cfg.function_configurations {
            if !rule.function_arn.starts_with("arn:")
                || dispatcher
                    .validate_s3_trigger(&rule.function_arn, &bucket_arn, &source_namespace)
                    .await
                    .is_err()
            {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "Unable to validate the following destination configurations",
                ));
            }
        }
    }
    store
        .put_bucket_notification(&req.input.bucket, &cfg)
        .await
        .map_err(crate::object::storage_error)?;
    Ok(S3Response::new(
        PutBucketNotificationConfigurationOutput::default(),
    ))
}

async fn resolve_bucket_namespace(gateway: &Gateway, bucket: &str) -> String {
    let Some(authz) = &gateway.state.config.security.authorizer else {
        return "root".to_owned();
    };
    let store = std::sync::Arc::clone(authz.store());
    let bucket_owned = bucket.to_owned();
    tokio::task::spawn_blocking(move || store.get_bucket_owner(&bucket_owned))
        .await
        .ok()
        .and_then(|res| res.ok())
        .flatten()
        .map_or_else(|| "root".to_owned(), |rec| rec.owner_namespace)
}

pub(crate) async fn emit_object_event(
    gateway: &Gateway,
    bucket: &str,
    key: &str,
    event_name: &str,
    size: Option<i64>,
    e_tag: Option<String>,
) {
    let Some(store) = &gateway.state.config.security.notification_store else {
        return;
    };
    let sink = &gateway.state.config.security.notification_sink;
    let fn_disp = &gateway.state.config.security.function_dispatcher;
    if sink.is_none() && fn_disp.is_none() {
        return;
    }
    let Ok(Some(cfg)) = store.get_bucket_notification(bucket).await else {
        return;
    };
    if let Some(sink) = sink {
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
    if let Some(fn_disp) = fn_disp
        && !cfg.function_configurations.is_empty()
    {
        let bucket_arn = format!("arn:aws:s3:::{bucket}");
        let source_namespace = resolve_bucket_namespace(gateway, bucket).await;
        for rule in cfg.function_configurations {
            if !function_rule_matches(&rule, event_name, key) {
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
            let _ = fn_disp
                .dispatch_s3_event(&rule.function_arn, &bucket_arn, &source_namespace, body)
                .await;
        }
    }
}

pub(crate) fn extract_etag(etag: Option<&ETag>) -> Option<String> {
    etag.map(|e| match e {
        ETag::Strong(s) | ETag::Weak(s) => s.trim_matches('"').to_owned(),
    })
}

fn extract_key_filter(
    filter: Option<&NotificationConfigurationFilter>,
) -> (Option<String>, Option<String>) {
    let mut prefix = None;
    let mut suffix = None;
    if let Some(f) = filter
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
    (prefix, suffix)
}

fn build_key_filter(
    prefix: Option<&String>,
    suffix: Option<&String>,
) -> Option<NotificationConfigurationFilter> {
    let mut filter_rules = Vec::new();
    if let Some(p) = prefix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::PREFIX.to_owned())),
            value: Some(p.clone()),
        });
    }
    if let Some(s) = suffix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::SUFFIX.to_owned())),
            value: Some(s.clone()),
        });
    }
    if filter_rules.is_empty() {
        None
    } else {
        Some(NotificationConfigurationFilter {
            key: Some(S3KeyFilter {
                filter_rules: Some(filter_rules),
            }),
        })
    }
}

fn from_s3s_input(cfg: &NotificationConfiguration) -> S3Result<BucketNotificationConfig> {
    let mut rules = Vec::new();
    if let Some(ref list) = cfg.queue_configurations {
        for q in list {
            let (prefix, suffix) = extract_key_filter(q.filter.as_ref());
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
    let mut fn_rules = Vec::new();
    if let Some(ref list) = cfg.lambda_function_configurations {
        for f in list {
            let (prefix, suffix) = extract_key_filter(f.filter.as_ref());
            let events = f
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "LambdaFunctionConfiguration requires at least one Event",
                ));
            }
            fn_rules.push(FunctionNotificationRule {
                id: f.id.clone(),
                function_arn: f.lambda_function_arn.clone(),
                events,
                prefix,
                suffix,
            });
        }
    }
    Ok(BucketNotificationConfig {
        queue_configurations: rules,
        function_configurations: fn_rules,
    })
}

fn to_s3s_output(cfg: &BucketNotificationConfig) -> GetBucketNotificationConfigurationOutput {
    let queue_configurations = if cfg.queue_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.queue_configurations
                .iter()
                .map(|r| QueueConfiguration {
                    events: r.events.iter().cloned().map(Event::from).collect(),
                    filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                    id: r.id.clone(),
                    queue_arn: r.queue_arn.clone(),
                })
                .collect(),
        )
    };
    let lambda_function_configurations = if cfg.function_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.function_configurations
                .iter()
                .map(|r| LambdaFunctionConfiguration {
                    events: r.events.iter().cloned().map(Event::from).collect(),
                    filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                    id: r.id.clone(),
                    lambda_function_arn: r.function_arn.clone(),
                })
                .collect(),
        )
    };
    GetBucketNotificationConfigurationOutput {
        queue_configurations,
        lambda_function_configurations,
        ..Default::default()
    }
}

/// Match an S3 event (`s3:ObjectCreated:Put`, etc.) and key against a rule's event list and filters.
pub fn rule_matches(rule: &BucketNotificationRule, emitted_event: &str, key: &str) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

/// Match an S3 event and key against a Function notification rule's event list and filters.
pub fn function_rule_matches(
    rule: &FunctionNotificationRule,
    emitted_event: &str,
    key: &str,
) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

fn matches_event_and_key(
    prefix: Option<&str>,
    suffix: Option<&str>,
    events: &[String],
    emitted_event: &str,
    key: &str,
) -> bool {
    if let Some(p) = prefix
        && !key.starts_with(p)
    {
        return false;
    }
    if let Some(s) = suffix
        && !key.ends_with(s)
    {
        return false;
    }
    let emitted_norm = emitted_event.strip_prefix("s3:").unwrap_or(emitted_event);
    events.iter().any(|sub| {
        let sub_norm = sub.strip_prefix("s3:").unwrap_or(sub.as_str());
        if sub_norm == "*" || sub_norm == emitted_norm {
            return true;
        }
        if let Some(prefix_pat) = sub_norm.strip_suffix('*') {
            return emitted_norm.starts_with(prefix_pat);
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
            function_configurations: vec![FunctionNotificationRule {
                id: Some("fn-rule-1".into()),
                function_arn: "arn:aws:lambda:us-east-1:team-a:function:resize".into(),
                events: vec!["s3:ObjectCreated:Put".into(), "s3:ObjectRemoved:*".into()],
                prefix: Some("uploads/".into()),
                suffix: Some(".jpg".into()),
            }],
        };
        let out = to_s3s_output(&cfg);
        let back = from_s3s_input(&NotificationConfiguration {
            queue_configurations: out.queue_configurations,
            lambda_function_configurations: out.lambda_function_configurations,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(back, cfg);

        let fn_rule = &cfg.function_configurations[0];
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.jpg"
        ));
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectRemoved:Delete",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Copy",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "other/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.png"
        ));
    }
}
