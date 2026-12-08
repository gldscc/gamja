//! AWS Lambda identifier, limit, and ARN validation.

use super::{
    error::{FunctionError, FunctionResult},
    types::SupportedRuntime,
};
use crate::{ports::RuntimePolicyConfig, record::VersionRef};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    authz::{canonical_role_key, normalize_account_to_namespace, parse_arn},
    validation::{validate_bucket_name, validate_object_key},
};
use std::{collections::BTreeMap, fmt};

/// Maximum decoded ZIP bundle accepted by direct upload.
pub const MAX_ZIP_BYTES: usize = 50 * 1024 * 1024;
/// Maximum payload bytes for asynchronous (`InvocationType=Event`) invocations (256 KiB).
pub const MAX_ASYNC_PAYLOAD_BYTES: usize = 262_144;
/// Maximum `X-Amz-Log-Result` tail before base64 encoding.
pub const MAX_LOG_TAIL_BYTES: usize = 4 * 1024;
/// Maximum combined environment variable key and value bytes.
pub const MAX_ENVIRONMENT_BYTES: usize = 4 * 1024;
/// Maximum tags per function.
pub const MAX_TAGS: usize = 50;
/// Maximum records returned in one list page, whatever `MaxItems` asks for.
pub const MAX_PAGE_ITEMS: usize = 50;
pub const MIN_MEMORY_MB: u32 = 128;
pub const DEFAULT_MEMORY_MB: u32 = 128;
pub const DEFAULT_TIMEOUT_SECS: u32 = 3;

const MAX_FUNCTION_NAME_LEN: usize = 64;
const MAX_ALIAS_NAME_LEN: usize = 128;
const MAX_HANDLER_LEN: usize = 128;
const MAX_DESCRIPTION_CHARS: usize = 256;
const MAX_LIST_MAX_ITEMS: usize = 10_000;
const ZIP_LOCAL_HEADER: &[u8] = b"PK\x03\x04";

/// Environment keys Lambda owns; functions cannot override them.
const RESERVED_ENVIRONMENT_KEYS: &[&str] = &[
    "_HANDLER",
    "_X_AMZN_TRACE_ID",
    "AWS_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_DEFAULT_REGION",
    "AWS_EXECUTION_ENV",
    "AWS_LAMBDA_FUNCTION_MEMORY_SIZE",
    "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_FUNCTION_VERSION",
    "AWS_LAMBDA_INITIALIZATION_TYPE",
    "AWS_LAMBDA_LOG_GROUP_NAME",
    "AWS_LAMBDA_LOG_STREAM_NAME",
    "AWS_LAMBDA_RUNTIME_API",
    "AWS_REGION",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "LAMBDA_RUNTIME_DIR",
    "LAMBDA_TASK_ROOT",
];

/// Version or alias selector from `?Qualifier=` or a qualified function name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Qualifier {
    Version(VersionRef),
    Alias(String),
}

impl Qualifier {
    pub fn parse(raw: &str) -> FunctionResult<Self> {
        if raw.starts_with('$') || raw.bytes().all(|b| b.is_ascii_digit()) {
            return raw.parse().map(Self::Version);
        }
        validate_alias_name(raw)?;
        Ok(Self::Alias(raw.to_owned()))
    }
}

impl fmt::Display for Qualifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => version.fmt(f),
            Self::Alias(alias) => f.write_str(alias),
        }
    }
}

/// Function addressed by a request, within the caller's region and namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionTarget {
    pub name: String,
    pub qualifier: Option<Qualifier>,
}

/// `module.export` handler split into its bundle module path and exported binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerRef<'a> {
    /// Bundle-relative module path without extension, e.g. `src/index`.
    pub module: &'a str,
    /// Exported binding, possibly nested, e.g. `handler` or `api.handler`.
    pub export: &'a str,
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

pub fn validate_function_name(name: &str) -> FunctionResult<()> {
    if name.is_empty() || name.len() > MAX_FUNCTION_NAME_LEN || !name.bytes().all(is_name_byte) {
        return Err(FunctionError::invalid(
            "Value at 'functionName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]{1,64}",
        ));
    }
    Ok(())
}

pub fn validate_alias_name(name: &str) -> FunctionResult<()> {
    if name.is_empty()
        || name.len() > MAX_ALIAS_NAME_LEN
        || !name.bytes().all(is_name_byte)
        || name.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(FunctionError::invalid(
            "Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: (?!^[0-9]+$)([a-zA-Z0-9-_]{1,128})",
        ));
    }
    Ok(())
}

/// Format `arn:aws:lambda:{region}:{namespace}:function:{name}[:{qualifier}]`.
pub fn function_arn(
    region: &str,
    namespace: &str,
    name: &str,
    qualifier: Option<&dyn fmt::Display>,
) -> String {
    match qualifier {
        Some(q) => format!("arn:aws:lambda:{region}:{namespace}:function:{name}:{q}"),
        None => format!("arn:aws:lambda:{region}:{namespace}:function:{name}"),
    }
}

/// Parse a `FunctionName` parameter: `name`, `account:function:name`, or a full ARN, each with an
/// optional `:qualifier`. References outside the caller's region or namespace are rejected.
pub fn parse_function_target(
    raw: &str,
    region: &str,
    namespace: &str,
) -> FunctionResult<FunctionTarget> {
    let tail = if raw.starts_with("arn:") {
        let arn = parse_arn(raw)?;
        if arn.service != "lambda" {
            return Err(FunctionError::invalid("Expected a Lambda function ARN"));
        }
        if arn.region != region {
            return Err(FunctionError::ResourceNotFound(format!(
                "Functions from '{}' are not reachable in this region ('{region}')",
                arn.region
            )));
        }
        require_namespace(&arn.namespace, namespace)?;
        arn.resource
            .strip_prefix("function:")
            .unwrap_or_default()
            .to_owned()
    } else if let Some((account, tail)) = raw.split_once(":function:") {
        require_namespace(normalize_account_to_namespace(account), namespace)?;
        tail.to_owned()
    } else {
        raw.to_owned()
    };
    let (name, qualifier) = match tail.split_once(':') {
        Some((name, qualifier)) => (name, Some(Qualifier::parse(qualifier)?)),
        None => (tail.as_str(), None),
    };
    validate_function_name(name)?;
    Ok(FunctionTarget {
        name: name.to_owned(),
        qualifier,
    })
}

fn require_namespace(actual: &str, expected: &str) -> FunctionResult<()> {
    if actual != expected {
        return Err(FunctionError::AccessDenied(
            "Cross-account function access is not allowed".into(),
        ));
    }
    Ok(())
}

/// Validate an execution role ARN. Only roles in the caller's namespace can be passed.
pub fn validate_role_arn(role_arn: &str, namespace: &str) -> FunctionResult<()> {
    let (role_namespace, _) = canonical_role_key(role_arn)?;
    if role_namespace != namespace {
        return Err(FunctionError::AccessDenied(
            "Cross-account pass role is not allowed".into(),
        ));
    }
    Ok(())
}

/// Parse `module.export`. The module path is bundle-relative and cannot traverse upward.
pub fn parse_handler(handler: &str) -> FunctionResult<HandlerRef<'_>> {
    let invalid = || {
        FunctionError::invalid(
            "Value at 'handler' failed to satisfy constraint: Member must be '<module>.<export>'",
        )
    };
    if handler.len() > MAX_HANDLER_LEN {
        return Err(invalid());
    }
    let file_start = handler.rfind('/').map_or(0, |slash| slash + 1);
    let dot = handler[file_start..].find('.').ok_or_else(invalid)? + file_start;
    let (module, export) = (&handler[..dot], &handler[dot + 1..]);
    let module_ok = module
        .split('/')
        .all(|seg| !seg.is_empty() && seg.bytes().all(is_name_byte));
    let export_ok = export.split('.').all(|seg| {
        !seg.is_empty()
            && !seg.as_bytes()[0].is_ascii_digit()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
    });
    if !module_ok || !export_ok {
        return Err(invalid());
    }
    Ok(HandlerRef { module, export })
}

pub fn validate_memory(memory_mb: u32, policy: &RuntimePolicyConfig) -> FunctionResult<()> {
    if !(MIN_MEMORY_MB..=policy.max_memory_mb).contains(&memory_mb) {
        return Err(FunctionError::invalid(format!(
            "'MemorySize' value failed to satisfy constraint: Member must be between {MIN_MEMORY_MB} and {}",
            policy.max_memory_mb
        )));
    }
    Ok(())
}

pub fn validate_timeout(timeout_secs: u32, policy: &RuntimePolicyConfig) -> FunctionResult<()> {
    if timeout_secs == 0 || u64::from(timeout_secs) > policy.max_timeout_seconds {
        return Err(FunctionError::invalid(format!(
            "'Timeout' value failed to satisfy constraint: Member must be between 1 and {}",
            policy.max_timeout_seconds
        )));
    }
    Ok(())
}

pub fn validate_description(description: &str) -> FunctionResult<()> {
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(FunctionError::invalid(
            "Value at 'description' failed to satisfy constraint: Member must have length less than or equal to 256",
        ));
    }
    Ok(())
}

pub fn parse_runtime(raw: &str) -> FunctionResult<SupportedRuntime> {
    SupportedRuntime::parse(raw).ok_or_else(|| {
        FunctionError::invalid(format!(
            "Value at 'runtime' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
            SupportedRuntime::ALL.map(SupportedRuntime::as_str).join(", ")
        ))
    })
}

pub fn validate_environment(variables: &BTreeMap<String, String>) -> FunctionResult<()> {
    let mut total = 0usize;
    for (key, value) in variables {
        if RESERVED_ENVIRONMENT_KEYS.contains(&key.as_str()) {
            return Err(FunctionError::invalid(format!(
                "Lambda was unable to configure your environment variables because the environment variables you have provided contains reserved keys that are currently not supported for modification. Reserved keys used in this request: {key}"
            )));
        }
        let bytes = key.as_bytes();
        if bytes.len() < 2
            || !bytes[0].is_ascii_alphabetic()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return Err(FunctionError::invalid(
                "Value at 'environment.variables' failed to satisfy constraint: Map keys must satisfy regular expression pattern: [a-zA-Z]([a-zA-Z0-9_])+",
            ));
        }
        if value.contains('\0') {
            return Err(FunctionError::invalid(
                "Environment variable values cannot contain NUL",
            ));
        }
        total = total.saturating_add(key.len() + value.len());
    }
    if total > MAX_ENVIRONMENT_BYTES {
        return Err(FunctionError::invalid(format!(
            "Lambda was unable to configure your environment variables because the environment variables you have provided exceeded the {MAX_ENVIRONMENT_BYTES} byte limit"
        )));
    }
    Ok(())
}

/// Validate tag keys and values. The per-function count is enforced when tags are merged.
pub fn validate_tags(tags: &BTreeMap<String, String>) -> FunctionResult<()> {
    for (key, value) in tags {
        let key_chars = key.chars().count();
        if key_chars == 0
            || key_chars > 128
            || value.chars().count() > 256
            || key.chars().chain(value.chars()).any(char::is_control)
            || key
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aws:"))
        {
            return Err(FunctionError::invalid(
                "Tag keys must be 1-128 characters without the reserved 'aws:' prefix, and tag values at most 256 characters",
            ));
        }
    }
    Ok(())
}

/// Validated deployment code source from `CreateFunction` or `UpdateFunctionCode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeSource {
    ZipFile(String),
    S3Object { bucket: String, key: String },
}

/// Validate mutual exclusivity and constraints for `ZipFile` vs. `S3Bucket` + `S3Key`.
pub fn validate_code_source(
    zip_file: Option<String>,
    s3_bucket: Option<String>,
    s3_key: Option<String>,
    s3_object_version: Option<String>,
) -> FunctionResult<CodeSource> {
    if let Some(version) = s3_object_version.as_deref()
        && version != "null"
    {
        return Err(FunctionError::invalid(
            "S3ObjectVersion is not supported because S3 object versioning is not enabled",
        ));
    }
    let has_s3_field = s3_bucket.is_some() || s3_key.is_some() || s3_object_version.is_some();
    match (zip_file, s3_bucket, s3_key) {
        (Some(zip), None, None) if !has_s3_field => Ok(CodeSource::ZipFile(zip)),
        (Some(_), _, _) => Err(FunctionError::invalid(
            "Provide either 'ZipFile' or both 'S3Bucket' and 'S3Key', not both",
        )),
        (None, Some(bucket), Some(key)) => {
            validate_bucket_name(&bucket).map_err(|_| {
                FunctionError::invalid(
                    "Value at 's3Bucket' failed to satisfy constraint: Invalid S3 bucket name",
                )
            })?;
            if key.starts_with('/') || validate_object_key(&key).is_err() {
                return Err(FunctionError::invalid(
                    "Value at 's3Key' failed to satisfy constraint: Invalid S3 object key",
                ));
            }
            Ok(CodeSource::S3Object { bucket, key })
        }
        (None, Some(_), None) | (None, None, Some(_)) => Err(FunctionError::invalid(
            "Both 'S3Bucket' and 'S3Key' must be provided when loading code from S3",
        )),
        (None, None, None) => Err(FunctionError::invalid(
            "Provide either 'ZipFile' or both 'S3Bucket' and 'S3Key'",
        )),
    }
}

/// Validate raw ZIP bundle bytes against [`MAX_ZIP_BYTES`] and the ZIP local header signature.
pub fn validate_zip_bytes(bytes: Bytes) -> FunctionResult<Bytes> {
    if bytes.len() > MAX_ZIP_BYTES {
        return Err(FunctionError::RequestTooLarge(format!(
            "Zipped size must be smaller than {MAX_ZIP_BYTES} bytes"
        )));
    }
    if !bytes.starts_with(ZIP_LOCAL_HEADER) {
        return Err(FunctionError::invalid(
            "Could not unzip uploaded file. Please check your file, then try to upload again.",
        ));
    }
    Ok(bytes)
}

/// Decode a base64 `ZipFile`, rejecting oversized input before it is decoded.
pub fn decode_zip_file(encoded: &str) -> FunctionResult<Bytes> {
    if encoded.len() > MAX_ZIP_BYTES.div_ceil(3) * 4 {
        return Err(FunctionError::RequestTooLarge(format!(
            "Zipped size must be smaller than {MAX_ZIP_BYTES} bytes"
        )));
    }
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| FunctionError::invalid("'ZipFile' must be base64-encoded"))?;
    validate_zip_bytes(decoded.into())
}

/// Parse `MaxItems`, clamping valid values to [`MAX_PAGE_ITEMS`].
pub fn parse_max_items(raw: Option<&str>) -> FunctionResult<usize> {
    let Some(raw) = raw else {
        return Ok(MAX_PAGE_ITEMS);
    };
    raw.parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_LIST_MAX_ITEMS).contains(n))
        .map(|n| n.min(MAX_PAGE_ITEMS))
        .ok_or_else(|| {
            FunctionError::invalid(format!(
                "Value at 'maxItems' failed to satisfy constraint: Member must be between 1 and {MAX_LIST_MAX_ITEMS}"
            ))
        })
}

pub fn validate_event_invoke_bounds(
    max_retry_attempts: u32,
    max_event_age_secs: u32,
) -> FunctionResult<()> {
    use crate::record::{MAX_EVENT_AGE_SECS, MAX_RETRY_ATTEMPTS, MIN_EVENT_AGE_SECS};
    if max_retry_attempts > MAX_RETRY_ATTEMPTS {
        return Err(FunctionError::invalid(format!(
            "Value at 'maximumRetryAttempts' failed to satisfy constraint: Member must be between 0 and {MAX_RETRY_ATTEMPTS}"
        )));
    }
    if !(MIN_EVENT_AGE_SECS..=MAX_EVENT_AGE_SECS).contains(&max_event_age_secs) {
        return Err(FunctionError::invalid(format!(
            "Value at 'maximumEventAgeInSeconds' failed to satisfy constraint: Member must be between {MIN_EVENT_AGE_SECS} and {MAX_EVENT_AGE_SECS}"
        )));
    }
    Ok(())
}

/// Validate and normalize an async `DestinationConfig`, accepting only Gamja/AWS SQS queue ARNs
/// in the caller's region and namespace (rejecting SNS/EventBridge/Lambda/system queues).
pub fn validate_destination_config(
    config: &crate::record::DestinationConfig,
    region: &str,
    namespace: &str,
) -> FunctionResult<crate::record::DestinationConfig> {
    Ok(crate::record::DestinationConfig {
        on_success: validate_destination_target(config.on_success.as_ref(), region, namespace)?,
        on_failure: validate_destination_target(config.on_failure.as_ref(), region, namespace)?,
    })
}

fn validate_destination_target(
    target: Option<&crate::record::DestinationTarget>,
    region: &str,
    namespace: &str,
) -> FunctionResult<Option<crate::record::DestinationTarget>> {
    let Some(target) = target else {
        return Ok(None);
    };
    let dest = target.destination.trim();
    if dest.is_empty() {
        return Ok(None);
    }
    let (arn_region, arn_ns, queue_name) = contracts::sqs::parse_queue_arn(dest).map_err(|_| {
        FunctionError::invalid(format!(
            "Unsupported or invalid destination ARN '{dest}'; only SQS queue ARNs are supported"
        ))
    })?;
    if contracts::sqs::is_system_queue_name(&queue_name) {
        return Err(FunctionError::invalid(
            "Internal system SQS queues cannot be used as async invocation destinations",
        ));
    }
    if arn_region != region || arn_ns != namespace {
        return Err(FunctionError::invalid(format!(
            "Destination SQS queue '{dest}' must belong to region '{region}' and namespace '{namespace}'"
        )));
    }
    Ok(Some(crate::record::DestinationTarget {
        destination: dest.to_owned(),
    }))
}
