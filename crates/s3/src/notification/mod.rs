//! S3 -> SQS & Function bucket notification configuration (`PutBucketNotificationConfiguration` /
//! `GetBucketNotificationConfiguration`) and official `aws:s3` `Records[]` v2.1 event dispatch.

mod wire;

pub(crate) use wire::extract_etag;
pub use wire::{
    build_function_s3_event_record_json, build_s3_event_record_json, function_rule_matches,
    rule_matches,
};

use crate::{Gateway, authentication::authorize};
use async_trait::async_trait;
use model::{Result, time::now_ms};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static FUNCTION_NOTIFICATION_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Total number of skipped or failed S3 -> Function event notifications after object writes.
pub fn function_notification_failures() -> u64 {
    FUNCTION_NOTIFICATION_FAILURES.load(Ordering::Relaxed)
}

/// Originating S3 request/response metadata propagated into AWS v2.1 Function event payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventRequestContext {
    pub principal_id: String,
    pub source_ip: String,
    pub request_id: String,
    pub host_id: String,
}

impl EventRequestContext {
    pub(crate) fn from_request<T>(req: &S3Request<T>) -> Self {
        let principal_id = crate::authentication::principal_id(req)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "gamja:s3".to_owned());
        let source_ip = req
            .extensions
            .get::<crate::server::ClientTransportMeta>()
            .and_then(|meta| meta.source_ip)
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = now_ms();
        let request_id = req
            .extensions
            .get::<contracts::RequestId>()
            .copied()
            .map(|id| id.to_string())
            .unwrap_or_default();
        Self {
            principal_id,
            source_ip,
            request_id,
            host_id: format!("gamja-s3-{ts:016x}-{seq:08x}"),
        }
    }

    pub(crate) fn with_response_headers<T>(mut self, res: &S3Response<T>) -> Self {
        if let Some(v) = res
            .headers
            .get("x-amz-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            self.request_id = v.to_owned();
        }
        if let Some(v) = res
            .headers
            .get("x-amz-id-2")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            self.host_id = v.to_owned();
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedBucket {
    owner_namespace: String,
    bucket_generation: String,
}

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
    /// Internal bucket instance generation binding (never accepted from or serialized to S3 XML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_generation: Option<String>,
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
    let mut cfg = match &gateway.state.config.security.notification_store {
        Some(store) => store
            .get_bucket_notification(&req.input.bucket)
            .await
            .map_err(crate::object::storage_error)?
            .unwrap_or_default(),
        None => BucketNotificationConfig::default(),
    };
    if !cfg.function_configurations.is_empty() {
        let current_gen = resolve_verified_bucket(gateway, &req.input.bucket)
            .await
            .ok()
            .map(|v| v.bucket_generation);
        cfg.function_configurations
            .retain(|r| r.bucket_generation.is_some() && r.bucket_generation == current_gen);
    }
    Ok(S3Response::new(wire::to_s3s_output(&cfg)?))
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
    // Destination ARNs are canonicalized (or rejected) by `wire::from_s3s_input`.
    let mut cfg = wire::from_s3s_input(&req.input.notification_configuration)?;
    if !cfg.function_configurations.is_empty() {
        let Some(dispatcher) = &gateway.state.config.security.function_dispatcher else {
            return Err(s3s::S3Error::with_message(
                s3s::S3ErrorCode::InvalidArgument,
                "Unable to validate the following destination configurations",
            ));
        };
        let verified = match resolve_verified_bucket(gateway, &req.input.bucket).await {
            Ok(v) => v,
            Err(reason) => {
                model::log::warn(
                    "s3",
                    "rejecting function notification configuration: unverified bucket owner",
                    &[
                        model::log::Field::str("bucket", &req.input.bucket),
                        model::log::Field::str("reason", &reason),
                    ],
                );
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "Unable to validate the following destination configurations",
                ));
            }
        };
        let bucket_arn = contracts::authz::Arn::s3_bucket(&req.input.bucket).to_gamja_arn();
        for rule in &mut cfg.function_configurations {
            if dispatcher
                .validate_s3_trigger(&rule.function_arn, &bucket_arn, &verified.owner_namespace)
                .await
                .is_err()
            {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "Unable to validate the following destination configurations",
                ));
            }
            rule.bucket_generation = Some(verified.bucket_generation.clone());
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

async fn resolve_verified_bucket(
    gateway: &Gateway,
    bucket: &str,
) -> std::result::Result<VerifiedBucket, String> {
    let dir = std::sync::Arc::clone(&gateway.state.config.security.bucket_directory);
    let authorizer = gateway.state.config.security.authorizer.clone();
    let bucket_owned = bucket.to_owned();
    tokio::task::spawn_blocking(move || {
        let containers = dir
            .containers(contracts::containers::Kind::Bucket)
            .map_err(|e| format!("bucket directory lookup failed: {e}"))?;
        let live = containers
            .into_iter()
            .find(|c| c.name == bucket_owned)
            .ok_or_else(|| format!("live bucket '{bucket_owned}' not found"))?;
        let live_id = format!("{}:{}", live.dataset, live.revision);
        let Some(authz) = authorizer else {
            return Ok(VerifiedBucket {
                owner_namespace: "root".to_owned(),
                bucket_generation: live_id,
            });
        };
        let rec = authz
            .store()
            .get_bucket_owner(&bucket_owned)
            .map_err(|e| format!("bucket ownership lookup failed: {e}"))?
            .ok_or_else(|| format!("bucket '{bucket_owned}' has no active owner record"))?;
        if rec.bucket_id.as_deref() != Some(live_id.as_str()) {
            return Err(format!(
                "bucket '{bucket_owned}' owner record does not match live instance '{live_id}'"
            ));
        }
        Ok(VerifiedBucket {
            owner_namespace: rec.owner_namespace,
            bucket_generation: format!("{live_id}:{}", rec.generation),
        })
    })
    .await
    .map_err(|e| format!("bucket ownership verification task failed: {e}"))?
}

pub(crate) async fn emit_object_event(
    gateway: &Gateway,
    bucket: &str,
    key: &str,
    event_name: &str,
    size: Option<i64>,
    e_tag: Option<String>,
    ctx: &EventRequestContext,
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
        let verified = match resolve_verified_bucket(gateway, bucket).await {
            Ok(v) => v,
            Err(reason) => {
                FUNCTION_NOTIFICATION_FAILURES.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "s3",
                    "skipping function notification: unverified bucket owner",
                    &[
                        model::log::Field::str("bucket", bucket),
                        model::log::Field::str("key", key),
                        model::log::Field::str("reason", &reason),
                    ],
                );
                return;
            }
        };
        let bucket_arn = contracts::authz::Arn::s3_bucket(bucket).to_gamja_arn();
        for rule in cfg.function_configurations {
            if rule.bucket_generation.as_deref() != Some(verified.bucket_generation.as_str()) {
                continue;
            }
            if !function_rule_matches(&rule, event_name, key) {
                continue;
            }
            let body = build_function_s3_event_record_json(
                "us-east-1",
                bucket,
                key,
                event_name,
                rule.id.as_deref().unwrap_or(""),
                (size, e_tag.as_deref()),
                (&verified.owner_namespace, ctx),
            );
            let digest = contracts::events::payload_digest_sha256(body.as_bytes());
            match fn_disp
                .dispatch_s3_event(
                    &rule.function_arn,
                    &bucket_arn,
                    &verified.owner_namespace,
                    body,
                )
                .await
            {
                Ok(()) => {
                    if let Some(publisher) = &gateway.state.config.security.trace_event_publisher {
                        publish_s3_dispatched_event(
                            publisher.as_ref(),
                            &verified.owner_namespace,
                            bucket,
                            event_name,
                            &rule.function_arn,
                            &ctx.request_id,
                            digest,
                        );
                    }
                }
                Err(err) => {
                    FUNCTION_NOTIFICATION_FAILURES.fetch_add(1, Ordering::Relaxed);
                    model::log::warn(
                        "s3",
                        "function notification dispatch failed",
                        &[
                            model::log::Field::str("bucket", bucket),
                            model::log::Field::str("function_arn", &rule.function_arn),
                            model::log::Field::str("error", &err),
                        ],
                    );
                }
            }
        }
    }
}

fn publish_s3_dispatched_event(
    publisher: &dyn contracts::events::TraceEventPublisher,
    owner_namespace: &str,
    bucket: &str,
    s3_event_name: &str,
    function_arn: &str,
    request_id: &str,
    payload_digest: String,
) {
    let (region, function_name, canonical_arn) = match contracts::authz::parse_arn(function_arn) {
        Ok(arn) => {
            let fn_name = arn
                .resource
                .strip_prefix("function:")
                .unwrap_or(&arn.resource)
                .split(':')
                .next()
                .unwrap_or_default()
                .to_owned();
            (arn.region.clone(), fn_name, arn.to_gamja_arn())
        }
        Err(_) => return,
    };
    if function_name.is_empty() {
        return;
    }
    let mut data = contracts::events::TraceEventData::for_function(
        owner_namespace,
        owner_namespace,
        &function_name,
        contracts::events::TraceEventType::S3EventDispatched.default_status(),
    );
    data.region = Some(region);
    data.function_arn = Some(canonical_arn);
    data.bucket = Some(bucket.to_owned());
    data.s3_event_name = Some(s3_event_name.to_owned());
    if !request_id.is_empty() {
        data.invocation_id = Some(request_id.to_owned());
    }
    data.payload_digest = Some(payload_digest);
    let subject = format!("{owner_namespace}/function/{function_name}");
    publisher.publish(contracts::events::TraceCloudEvent::new(
        "/gamja/s3/events",
        contracts::events::TraceEventType::S3EventDispatched,
        subject,
        data,
    ));
}

#[cfg(test)]
mod trace_event_tests {
    use super::*;
    use contracts::events::{
        TraceCloudEvent, TraceEventPublisher, TraceEventType, payload_digest_sha256,
    };
    use parking_lot::Mutex;

    struct Capture(Mutex<Vec<TraceCloudEvent>>);
    impl TraceEventPublisher for Capture {
        fn publish(&self, event: TraceCloudEvent) {
            self.0.lock().push(event);
        }
    }

    #[test]
    fn s3_dispatched_event_omits_object_bytes_and_secrets() {
        let cap = Capture(Mutex::new(Vec::new()));
        let digest = payload_digest_sha256(b"secret-object-body");
        publish_s3_dispatched_event(
            &cap,
            "acct-a",
            "photos",
            "s3:ObjectCreated:Put",
            "arn:aws:lambda:us-east-1:acct-a:function:thumb:v1",
            "req-1",
            digest.clone(),
        );
        let events = cap.0.lock();
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        ev.validate().expect("valid cloudevent");
        assert_eq!(ev.event_type, TraceEventType::S3EventDispatched);
        assert_eq!(ev.data.account, "acct-a");
        assert_eq!(ev.data.namespace, "acct-a");
        assert_eq!(ev.data.function_name, "thumb");
        assert_eq!(ev.data.bucket.as_deref(), Some("photos"));
        assert_eq!(
            ev.data.s3_event_name.as_deref(),
            Some("s3:ObjectCreated:Put")
        );
        assert_eq!(ev.data.payload_digest.as_deref(), Some(digest.as_str()));
        let raw = serde_json::to_string(ev).expect("json");
        assert!(!raw.contains("secret-object-body"));
    }
}
