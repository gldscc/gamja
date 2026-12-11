//! Ports implemented by the metadata store, code bundle store, function runtime, and internal
//! platform bridge.

use crate::{
    aws::{
        error::FunctionResult,
        types::{LogType, SupportedRuntime},
        validation::MIN_MEMORY_MB,
    },
    dlq::DeadLetterQueue,
    esm::record::{EventSourceMappingRecord, LeasedEventSourceMapping},
    invocations::InvocationRecordStore,
    record::{
        AliasRecord, AsyncInvocationEnvelope, CodeUpdate, ConfigurationUpdate,
        EventInvokeConfigRecord, FunctionPolicyRecord, FunctionRecord, FunctionVersionRecord,
        VersionPublish, VersionRef,
    },
};
use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use std::{
    collections::BTreeMap,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, Instant},
};

/// One page of records in ascending key order. The next marker is the last item's key.
#[derive(Clone, Debug)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Whether more records follow the last item. Never `true` for an empty page.
    pub has_more: bool,
}

/// Durable intent to reclaim bundles and deleted function invocation rows.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CleanupIntent {
    pub id: String,
    pub namespace: String,
    pub function_name: String,
    pub deleted_blob_keys: Vec<String>,
    pub versions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_invocation_partition: Option<String>,
}

/// Durable function, version, alias, and tag metadata.
///
/// Contract shared by every method:
/// - Each mutation is one atomic, linearizable commit built from the transitions in
///   [`crate::record`].
/// - A missing parent function, version, or alias is `ResourceNotFound`; `get_*` return `None`.
/// - `expected_revision_id` is always compared; a mismatch is `PreconditionFailed` and changes
///   nothing. [`crate::FunctionService`] owns the read-and-retry loop.
/// - An ambiguous commit must be `FunctionError::Service`. Any other error promises that nothing was
///   written, and the service then deletes the bundle it uploaded for that commit.
/// - Markers are exclusive lower bounds. `max_items` is at least 1.
#[async_trait]
pub trait FunctionMetadataStore:
    EventSourceMappingStore + FunctionPolicyStore + InvocationRecordStore + Send + Sync + 'static
{
    /// Insert a new function; `ResourceConflict` if `(namespace, name)` exists.
    async fn create_function(&self, record: FunctionRecord) -> FunctionResult<()>;

    async fn get_function(
        &self,
        namespace: &str,
        name: &str,
    ) -> FunctionResult<Option<FunctionRecord>>;

    async fn list_functions(
        &self,
        namespace: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionRecord>>;

    async fn update_function_code(
        &self,
        namespace: &str,
        name: &str,
        update: CodeUpdate,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionRecord>;

    async fn update_function_configuration(
        &self,
        namespace: &str,
        name: &str,
        update: ConfigurationUpdate,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionRecord>;

    /// Atomically write the updated function and its new version record.
    async fn publish_version(
        &self,
        namespace: &str,
        name: &str,
        publish: VersionPublish,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionVersionRecord>;

    async fn get_version(
        &self,
        namespace: &str,
        name: &str,
        version: u64,
    ) -> FunctionResult<Option<FunctionVersionRecord>>;

    /// List published versions in ascending numeric (not lexicographic) order, without `$LATEST`.
    async fn list_versions(
        &self,
        namespace: &str,
        name: &str,
        marker: Option<u64>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionVersionRecord>>;

    /// Insert an alias; `ResourceConflict` if it exists, `ResourceNotFound` if its function or
    /// target version does not.
    async fn create_alias(&self, record: AliasRecord) -> FunctionResult<()>;

    async fn get_alias(
        &self,
        namespace: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<Option<AliasRecord>>;

    /// List aliases by name, optionally only those pointing at `target`.
    async fn list_aliases(
        &self,
        namespace: &str,
        function_name: &str,
        target: Option<VersionRef>,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<AliasRecord>>;

    /// Replace an alias; `ResourceNotFound` if its target version does not exist.
    async fn update_alias(
        &self,
        record: AliasRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<()>;

    /// Delete an alias. Succeeds if the function exists and the alias does not.
    async fn delete_alias(
        &self,
        namespace: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<()>;

    /// Merge tags. Must not change `revision_id`, and must not be lost to a concurrent update.
    async fn tag_resource(
        &self,
        namespace: &str,
        name: &str,
        tags: BTreeMap<String, String>,
    ) -> FunctionResult<()>;

    /// Remove tags; absent keys are ignored. Same concurrency rules as [`Self::tag_resource`].
    async fn untag_resource(
        &self,
        namespace: &str,
        name: &str,
        tag_keys: &[String],
    ) -> FunctionResult<()>;

    async fn list_tags(
        &self,
        namespace: &str,
        name: &str,
    ) -> FunctionResult<BTreeMap<String, String>>;

    /// With `version: None`, delete the function with all its versions and aliases, leaving no
    /// rows behind. With `Some`, delete that version only; `ResourceConflict` if an alias points
    /// at it. Returns the blob key of every deleted function and version record.
    async fn delete_function(
        &self,
        namespace: &str,
        name: &str,
        version: Option<u64>,
    ) -> FunctionResult<CleanupIntent>;

    async fn list_pending_cleanups(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<CleanupIntent>>;

    /// Check whether any of the targeted rows still references an intent's code.
    async fn cleanup_ready(&self, intent: &CleanupIntent) -> FunctionResult<bool>;

    /// Acknowledge an intent only after successful idempotent object and invocation deletion.
    async fn ack_cleanup(&self, id: &str) -> FunctionResult<()>;

    /// Delete one bounded pass of invocation rows belonging to a deleted function's
    /// `deleted_invocation_partition`. Returns `Ok(true)` if additional rows remain to be purged.
    async fn purge_invocation_partition(&self, _partition: &str) -> FunctionResult<bool> {
        Ok(false)
    }

    /// Upsert an async event invoke config for `(namespace, function_name, qualifier)`.
    /// Returns `ResourceNotFound` if the target function or qualifier does not exist.
    async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord>;

    async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>>;

    /// Optimistically update an existing event invoke config using CAS on `expected_revision_id`.
    async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord>;

    /// Delete an existing event invoke config. Returns `ResourceNotFound` if absent.
    async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()>;

    /// List event invoke configs for a function in ascending qualifier order.
    async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>>;
}

/// Durable Function resource-based IAM policy persistence (`_gamja.function.policies`).
#[async_trait]
pub trait FunctionPolicyStore: Send + Sync + 'static {
    async fn get_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<FunctionPolicyRecord>>;

    /// Atomically create or update a function resource policy with optional `RevisionId` CAS.
    /// Returns `PreconditionFailed` on revision mismatch and `ResourceNotFound` if the function
    /// or qualifier does not exist.
    async fn put_function_policy(
        &self,
        record: FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord>;

    /// Atomically delete a function resource policy when its last statement is removed,
    /// guarded by `expected_revision_id` CAS.
    async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()>;
}

/// Durable Event Source Mapping (ESM) metadata and multi-replica lease persistence.
#[async_trait]
pub trait EventSourceMappingStore: Send + Sync + 'static {
    /// Insert a new Event Source Mapping; `ResourceConflict` if an active mapping for the same
    /// `(namespace, event_source_arn, function_arn)` already exists.
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord>;

    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>>;

    /// Optimistically update an ESM using CAS on `expected_revision_id`.
    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord>;

    /// Delete an ESM and return its last persisted record, or `ResourceNotFound` if absent.
    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord>;

    /// List ESMs in a namespace matching the optional source/function filters.
    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>>;

    /// List all `Enabled` ESMs across namespaces using the `by_poll_state` GSI (never `ScanReq`).
    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>>;

    /// Acquire or renew a multi-replica poll lease on an `Enabled` ESM row via CAS.
    /// Returns `Ok(Some(updated_record))` when leased by `req.owner`, or `Ok(None)` when another
    /// replica holds an unexpired lease, or the ESM is disabled/deleted.
    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>>;

    /// Release a lease owned by `owner` on graceful shutdown or disable.
    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()>;

    /// Record `last_processing_result` on an ESM row without altering user-configured fields.
    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()>;
}

/// Filter and pagination parameters for [`FunctionMetadataStore::list_event_source_mappings`].
#[derive(Clone, Copy, Debug)]
pub struct EsmListQuery<'a> {
    pub namespace: &'a str,
    pub event_source_arn: Option<&'a str>,
    pub function_arn: Option<&'a str>,
    pub function_name: Option<&'a str>,
    pub marker: Option<&'a str>,
    pub max_items: usize,
}

/// Parameters for [`FunctionMetadataStore::acquire_or_renew_esm_lease`].
#[derive(Clone, Copy, Debug)]
pub struct EsmLeaseRequest<'a> {
    pub namespace: &'a str,
    pub uuid: &'a str,
    pub owner: &'a str,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

/// One polled asynchronous invocation delivery from [`AsyncInvocationQueue`].
#[derive(Clone, Debug)]
pub struct AsyncInvocationDelivery {
    pub receipt_handle: String,
    pub envelope: AsyncInvocationEnvelope,
}

/// Durable internal queue backing `InvocationType=Event` asynchronous invocations.
#[async_trait]
pub trait AsyncInvocationQueue: DeadLetterQueue + Send + Sync + 'static {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()>;

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>>;

    async fn ack(&self, receipt_handle: &str) -> FunctionResult<()>;

    async fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()>;
}

/// Digest and size of a stored bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBundleMeta {
    /// Standard base64 SHA-256 of the bundle, as reported in `CodeSha256`.
    pub sha256_base64: String,
    pub code_size: u64,
}

/// Immutable code bundle blobs. A key is written once and never reused, so reads may be cached.
#[async_trait]
pub trait CodeBundleStore: Send + Sync + 'static {
    /// Durably store a bundle before returning.
    async fn put_bundle(&self, blob_key: &str, bytes: Bytes) -> FunctionResult<StoredBundleMeta>;

    /// Read a bundle; `ResourceNotFound` if the key is absent.
    async fn get_bundle(&self, blob_key: &str) -> FunctionResult<Bytes>;

    /// Delete bundles. Idempotent: absent keys succeed.
    async fn delete_bundles(&self, blob_keys: &[String]) -> FunctionResult<()>;
}

/// Fetches deployment ZIP packages from Gamja's S3 gateway on behalf of an authorized caller.
#[async_trait]
pub trait S3CodeFetcher: Send + Sync + 'static {
    /// Fetch an S3 object up to `max_bytes`, aborting early if the response exceeds `max_bytes`.
    async fn fetch_zip(
        &self,
        namespace: &str,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> FunctionResult<Bytes>;
}

/// One synchronous invocation. Deliberately not `Debug`: it carries payload and environment
/// secrets.
#[derive(Clone)]
pub struct InvocationRequest {
    pub request_id: String,
    pub namespace: String,
    /// ARN as invoked, including the request qualifier.
    pub function_arn: String,
    pub function_name: String,
    /// `$LATEST` or the resolved version number.
    pub executed_version: String,
    pub role_arn: String,
    /// Validated handler; split it with [`crate::aws::validation::parse_handler`].
    pub handler: String,
    pub runtime: SupportedRuntime,
    pub memory_mb: u32,
    pub timeout_secs: u32,
    pub environment: BTreeMap<String, String>,
    /// ZIP bundle.
    pub code_bytes: Bytes,
    /// Base64 SHA-256 of `code_bytes`, usable as a compiled-code cache key.
    pub code_sha256: String,
    /// Valid JSON event.
    pub payload: Bytes,
    pub log_type: LogType,
    /// Instant at which execution must be terminated.
    pub deadline: Instant,
}

/// `X-Amz-Function-Error` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionErrorKind {
    Unhandled,
}

impl FunctionErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unhandled => "Unhandled",
        }
    }
}

/// Completed invocation, whether the function returned or failed.
#[derive(Clone)]
pub struct InvocationOutcome {
    /// JSON result, or the JSON error object when `function_error` is set.
    pub payload: Bytes,
    pub function_error: Option<FunctionErrorKind>,
    /// Raw log text when [`LogType::Tail`] was requested; the service trims and encodes it.
    pub log_tail: Option<String>,
    pub executed_version: String,
}

/// Executes function bundles.
#[async_trait]
pub trait FunctionRuntime: Send + Sync + 'static {
    type Slot: Send;

    fn acquire_slot(&self) -> FunctionResult<Self::Slot>;

    async fn invoke_with_slot(
        &self,
        slot: Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome>;
    /// Run one invocation. Faults caused by the function (throw, timeout, out of memory, bad
    /// bundle) are an `Ok` outcome with `function_error`; `Err` is for platform faults, with
    /// `TooManyRequests` when no isolate is available.
    async fn invoke(&self, req: InvocationRequest) -> FunctionResult<InvocationOutcome> {
        self.invoke_with_slot(self.acquire_slot()?, req).await
    }

    /// Evict cached execution-role STS credentials for `(namespace, function_name)`.
    async fn invalidate_credentials(&self, _namespace: &str, _function_name: &str) {}
}

/// Gamja gateways reachable from functions. A closed set: callers never supply a host or URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InternalService {
    S3,
    Sqs,
    Table,
}

impl InternalService {
    /// SigV4 service name the target gateway verifies.
    pub const fn signing_name(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::Table => "dynamodb",
        }
    }
}

/// Call to an internal gateway, signed by the bridge with the execution role's credentials.
#[derive(Clone)]
pub struct InternalCallRequest {
    pub service: InternalService,
    pub method: Method,
    /// Percent-encoded absolute path, starting with `/` and without a query.
    pub path: String,
    /// Percent-encoded query without the leading `?`; may be empty.
    pub query: String,
    /// Function-supplied headers. The bridge owns `Host`, `Authorization`, and SigV4 `X-Amz-*`
    /// headers and must overwrite any supplied here.
    pub headers: HeaderMap,
    pub body: Bytes,
    pub credentials: Arc<TemporaryCredentials>,
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct InternalCallResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Function access to Gamja's own gateways, separate from public `fetch()` egress.
#[async_trait]
pub trait InternalPlatformBridge: Send + Sync + 'static {
    /// Send one call. Any HTTP response is `Ok`; `Err` means no response was received.
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse>;
}

/// Runtime and request bounds from `gw-function.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePolicyConfig {
    /// `[runtime] max_isolates`
    pub max_isolates: usize,
    /// `[runtime] max_memory_mb`
    pub max_memory_mb: u32,
    /// `[runtime] max_timeout_seconds`
    pub max_timeout_seconds: u64,
    /// `[runtime] code_cache_bytes`
    pub code_cache_bytes: u64,
    /// `[egress] enabled`
    pub egress_enabled: bool,
    /// `max_payload_bytes`: invoke request and response payload cap
    pub max_payload_bytes: usize,
    /// `max_body_bytes`: HTTP request body cap
    pub max_body_bytes: usize,
}

impl Default for RuntimePolicyConfig {
    fn default() -> Self {
        Self {
            max_isolates: 4,
            max_memory_mb: 256,
            max_timeout_seconds: 60,
            code_cache_bytes: 64 * 1024 * 1024,
            egress_enabled: false,
            max_payload_bytes: 6 * 1024 * 1024,
            max_body_bytes: 70 * 1024 * 1024,
        }
    }
}

impl RuntimePolicyConfig {
    /// Check the bounds published in the Helm values schema.
    pub fn validate(&self) -> model::Result<()> {
        fn check<T: PartialOrd + std::fmt::Display>(
            name: &'static str,
            value: T,
            bounds: RangeInclusive<T>,
        ) -> model::Result<()> {
            if bounds.contains(&value) {
                return Ok(());
            }
            let msg = format!(
                "{name} must be between {} and {}",
                bounds.start(),
                bounds.end()
            );
            Err(model::Error::InvalidArgument(msg.into()))
        }
        check("max_isolates", self.max_isolates, 1..=256)?;
        check("max_memory_mb", self.max_memory_mb, MIN_MEMORY_MB..=10_240)?;
        check("max_timeout_seconds", self.max_timeout_seconds, 1..=598)?;
        check("code_cache_bytes", self.code_cache_bytes, 1 << 20..=1 << 34)?;
        check(
            "max_payload_bytes",
            self.max_payload_bytes,
            1 << 10..=1 << 26,
        )?;
        check("max_body_bytes", self.max_body_bytes, 1 << 12..=1 << 27)
    }
}
