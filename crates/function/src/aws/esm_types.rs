//! AWS Lambda Event Source Mapping (ESM) REST-JSON DTOs and validation.

use super::error::{FunctionError, FunctionResult};
use crate::esm::record::{
    EventSourceMappingRecord, FunctionResponseType, MAX_ESM_BATCH_SIZE,
    MAX_ESM_BATCHING_WINDOW_SECS, MAX_ESM_MAX_CONCURRENCY, MIN_ESM_BATCH_SIZE,
    MIN_ESM_MAX_CONCURRENCY,
};
use contracts::{
    authz::{Arn, parse_arn},
    sqs::{is_system_queue, parse_queue_arn, queue_gamja_arn, wire_queue_arn},
};
use serde::{Deserialize, Serialize};

/// Scaling configuration for an Event Source Mapping.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ScalingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_concurrency: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct CreateEventSourceMappingRequest {
    pub event_source_arn: String,
    pub function_name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub batch_size: Option<u32>,
    #[serde(default)]
    pub maximum_batching_window_in_seconds: Option<u32>,
    #[serde(default)]
    pub function_response_types: Option<Vec<FunctionResponseType>>,
    #[serde(default)]
    pub scaling_config: Option<ScalingConfig>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct UpdateEventSourceMappingRequest {
    #[serde(default)]
    pub function_name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub batch_size: Option<u32>,
    #[serde(default)]
    pub maximum_batching_window_in_seconds: Option<u32>,
    #[serde(default)]
    pub function_response_types: Option<Vec<FunctionResponseType>>,
    #[serde(default)]
    pub scaling_config: Option<ScalingConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct EventSourceMappingConfiguration {
    #[serde(rename = "UUID")]
    pub uuid: String,
    pub event_source_arn: String,
    pub function_arn: String,
    pub batch_size: u32,
    pub maximum_batching_window_in_seconds: u32,
    pub state: String,
    pub state_transition_reason: String,
    pub last_processing_result: String,
    pub last_modified: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_response_types: Vec<FunctionResponseType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scaling_config: Option<ScalingConfig>,
    pub event_source_mapping_arn: String,
}

impl EventSourceMappingConfiguration {
    /// Render a stored ESM record on the AWS Lambda wire.
    ///
    /// Stored ARNs are canonical `arn:gamja:` (records written before #634 carry `arn:aws:`);
    /// both are read only through `parse_arn`/`wire_queue_arn`, and an unparseable stored ARN
    /// fails closed instead of being echoed.
    pub fn from_record(region: &str, record: EventSourceMappingRecord) -> FunctionResult<Self> {
        let arn = Arn::function_event_source_mapping(region, &record.namespace, &record.uuid)
            .to_aws_arn();
        let event_source_arn = wire_queue_arn(&record.event_source_arn)
            .map_err(|_| FunctionError::Service("corrupt stored EventSourceArn".into()))?;
        let function_arn = parse_arn(&record.function_arn)
            .ok()
            .filter(|parsed| parsed.canonical_service() == "function")
            .ok_or_else(|| FunctionError::Service("corrupt stored FunctionArn".into()))?
            .to_aws_arn();
        Ok(Self {
            uuid: record.uuid,
            event_source_arn,
            function_arn,
            batch_size: record.batch_size,
            maximum_batching_window_in_seconds: record.maximum_batching_window_in_seconds,
            state: record.state.as_str().to_owned(),
            state_transition_reason: record.state_transition_reason,
            last_processing_result: record.last_processing_result,
            last_modified: record.last_modified_ms as f64 / 1000.0,
            function_response_types: record.function_response_types,
            scaling_config: record.maximum_concurrency.map(|n| ScalingConfig {
                maximum_concurrency: Some(n),
            }),
            event_source_mapping_arn: arn,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ListEventSourceMappingsResponse {
    pub event_source_mappings: Vec<EventSourceMappingConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_marker: Option<String>,
}

/// Validate an ESM UUID path/marker identifier.
pub fn validate_esm_uuid(uuid: &str) -> FunctionResult<()> {
    if uuid.is_empty()
        || uuid.len() > 128
        || !uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FunctionError::invalid(
            "Value at 'UUID' failed to satisfy constraint: must be a valid event source mapping UUID",
        ));
    }
    Ok(())
}

/// Validate that `event_source_arn` is a canonical Gamja SQS queue ARN belonging to
/// `(region, namespace)` and not an internal system queue.
pub fn validate_sqs_event_source_arn(
    raw: &str,
    region: &str,
    namespace: &str,
) -> FunctionResult<String> {
    let (arn_region, arn_ns, queue_name) = parse_queue_arn(raw).map_err(|_| {
        FunctionError::invalid(
            "Invalid EventSourceArn: only Gamja SQS queue ARNs (arn:{aws,gamja}:sqs:{region}:{account}:{queue}) are supported",
        )
    })?;
    if arn_region != region || arn_ns != namespace {
        return Err(FunctionError::invalid(
            "EventSourceArn must belong to the caller's region and namespace",
        ));
    }
    if is_system_queue(&arn_ns, &queue_name) {
        return Err(FunctionError::invalid(
            "EventSourceArn cannot reference an internal Gamja system queue",
        ));
    }
    // Stored and compared canonically; rendered with `wire_queue_arn` at the response edge.
    Ok(queue_gamja_arn(&arn_region, &arn_ns, &queue_name))
}

/// Validate `BatchSize`, `MaximumBatchingWindowInSeconds`, and `ScalingConfig.MaximumConcurrency`.
pub fn validate_esm_bounds(
    batch_size: u32,
    batching_window_secs: u32,
    maximum_concurrency: Option<u32>,
) -> FunctionResult<()> {
    if !(MIN_ESM_BATCH_SIZE..=MAX_ESM_BATCH_SIZE).contains(&batch_size) {
        return Err(FunctionError::invalid(format!(
            "BatchSize must be between {MIN_ESM_BATCH_SIZE} and {MAX_ESM_BATCH_SIZE}"
        )));
    }
    if batching_window_secs > MAX_ESM_BATCHING_WINDOW_SECS {
        return Err(FunctionError::invalid(format!(
            "MaximumBatchingWindowInSeconds must be between 0 and {MAX_ESM_BATCHING_WINDOW_SECS}"
        )));
    }
    if let Some(max_conc) = maximum_concurrency
        && !(MIN_ESM_MAX_CONCURRENCY..=MAX_ESM_MAX_CONCURRENCY).contains(&max_conc)
    {
        return Err(FunctionError::invalid(format!(
            "ScalingConfig.MaximumConcurrency must be between {MIN_ESM_MAX_CONCURRENCY} and {MAX_ESM_MAX_CONCURRENCY}"
        )));
    }
    Ok(())
}

/// Deduplicate `FunctionResponseTypes` while preserving order.
pub fn normalize_response_types(
    types: Option<Vec<FunctionResponseType>>,
) -> Vec<FunctionResponseType> {
    let mut out = Vec::new();
    for item in types.unwrap_or_default() {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}
