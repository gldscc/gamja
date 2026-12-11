//! AWS DynamoDB Streams (`DynamoDBStreams_20120810`) read API handlers for `gamja-gw-table`.
//!
//! Supports `ListStreams`, `DescribeStream`, `GetShardIterator`, and `GetRecords` over
//! the retained, multi-consumer `/cdc/` feed (#490) using non-mandatory read cursors.

pub(crate) mod authz;
mod projection;
mod records;
pub(crate) mod token;

#[cfg(test)]
mod tests;

pub use projection::MAX_GET_RECORDS_BYTES;
pub use records::{handle_get_records, handle_get_shard_iterator};
pub use token::{
    STREAM_ITERATOR_DOMAIN, StreamIteratorToken, decode_iterator_token, encode_iterator_token,
};

use self::projection::format_sequence_number;
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::TableControlPlane,
};
use contracts::{
    authz::{Arn, parse_arn},
    table::{
        PartitionId, PollCdcReq, StreamSpecification, TableName, TableSchema,
        is_platform_table_name,
    },
};
use serde_json::{Map, Value, json};
use transport::ListTablesRequest;

const MAX_LIST_STREAMS_LIMIT: usize = 100;
const MAX_DESCRIBE_STREAM_LIMIT: usize = 100;
const TABLE_LIST_PAGE_SIZE: usize = 100;
const SHARD_ID_PREFIX: &str = "shardId-";

/// Per-request context passed to DynamoDB Streams handlers.
pub struct StreamDispatchContext<'a> {
    pub caller_namespace: &'a str,
    pub token_key: &'a [u8; 32],
    pub now_ms: u64,
}

/// Parsed AWS DynamoDB Stream ARN (`arn:aws:dynamodb:{region}:{account}:table/{table}/stream/{label}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStreamArn {
    pub region: String,
    pub namespace: String,
    pub table_name: String,
    pub label: String,
    pub canonical_arn: String,
}

/// Format external AWS wire Stream ARN: `arn:aws:dynamodb:{region}:{account}:table/{table}/stream/{label}`.
pub fn format_stream_arn(region: &str, namespace: &str, table_name: &str, label: &str) -> String {
    let table_arn = Arn::table(region, namespace, table_name).to_aws_arn();
    format!("{table_arn}/stream/{label}")
}

/// Format canonical Gamja Stream ARN for `Authorizer`: `arn:gamja:table:{region}:{ns}:table/{table}/stream/{label}`.
pub fn format_canonical_stream_arn(
    region: &str,
    namespace: &str,
    table_name: &str,
    label: &str,
) -> String {
    let table_arn = Arn::table(region, namespace, table_name).to_gamja_arn();
    format!("{table_arn}/stream/{label}")
}

/// Format canonical partition shard ID (`shardId-{partition:020}-{label}`).
pub fn format_shard_id(partition: PartitionId, label: &str) -> String {
    format!("{SHARD_ID_PREFIX}{:020}-{label}", partition.0)
}

/// Parse and validate a DynamoDB Stream ARN.
pub fn parse_stream_arn(raw: &str) -> Result<ParsedStreamArn, DynamoError> {
    let arn = parse_arn(raw)
        .map_err(|e| DynamoError::validation(format!("invalid StreamArn '{raw}': {e}")))?;
    if arn.canonical_service() != "table" || arn.region.is_empty() {
        return Err(DynamoError::validation(format!(
            "invalid DynamoDB StreamArn '{raw}'"
        )));
    }
    let Some(tail) = arn.resource.strip_prefix("table/") else {
        return Err(DynamoError::validation(format!(
            "invalid DynamoDB StreamArn '{raw}'"
        )));
    };
    let mut parts = tail.split('/');
    let (Some(table_name), Some("stream"), Some(label), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DynamoError::validation(format!(
            "invalid DynamoDB StreamArn '{raw}'"
        )));
    };
    TableName::validate_str(table_name)
        .map_err(|e| DynamoError::validation(format!("invalid table name in StreamArn: {e}")))?;
    if label.is_empty() {
        return Err(DynamoError::validation("StreamArn label must not be empty"));
    }
    let canonical_arn = format_canonical_stream_arn(&arn.region, &arn.namespace, table_name, label);
    Ok(ParsedStreamArn {
        region: arn.region,
        namespace: arn.namespace,
        table_name: table_name.to_owned(),
        label: label.to_owned(),
        canonical_arn,
    })
}

/// Parse a shard ID (`shardId-{partition:020}-{label}`) and confirm it matches `expected_label`.
pub fn parse_shard_id(raw: &str, expected_label: &str) -> Result<PartitionId, DynamoError> {
    let Some(rest) = raw.strip_prefix(SHARD_ID_PREFIX) else {
        return Err(DynamoError::validation(format!("invalid ShardId '{raw}'")));
    };
    if rest.len() < 22 || !rest.as_bytes()[20].eq(&b'-') {
        return Err(DynamoError::validation(format!("invalid ShardId '{raw}'")));
    }
    let part_digits = &rest[..20];
    let label = &rest[21..];
    if !part_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DynamoError::validation(format!("invalid ShardId '{raw}'")));
    }
    let part_id: u64 = part_digits
        .parse()
        .map_err(|_| DynamoError::validation(format!("invalid partition in ShardId '{raw}'")))?;
    if part_id == 0 {
        return Err(DynamoError::validation("partition ID must be nonzero"));
    }
    if label != expected_label {
        return Err(DynamoError::not_found(format!(
            "shard '{raw}' does not exist in stream"
        )));
    }
    Ok(PartitionId(part_id))
}

fn require_str_field<'a>(body: &'a Value, field: &str) -> Result<&'a str, DynamoError> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DynamoError::validation(format!("missing required string field '{field}'")))
}

fn parse_optional_limit(body: &Value, default: usize, max: usize) -> Result<usize, DynamoError> {
    let Some(raw) = body.get("Limit") else {
        return Ok(default);
    };
    let n = raw
        .as_u64()
        .ok_or_else(|| DynamoError::validation(format!("Limit must be an integer in 1..={max}")))?;
    if n == 0 || n as usize > max {
        return Err(DynamoError::validation(format!(
            "Limit must be within 1..={max}"
        )));
    }
    Ok(n as usize)
}

fn require_stream_spec<'a>(
    schema: &'a TableSchema,
    expected_label: &str,
) -> Result<&'a StreamSpecification, DynamoError> {
    let Some(spec) = schema.stream_specification.as_ref() else {
        return Err(DynamoError::not_found(format!(
            "table '{}' does not have a stream",
            schema.name
        )));
    };
    if spec.label_ms == 0 || spec.label() != expected_label {
        return Err(DynamoError::not_found(format!(
            "stream '{expected_label}' not found for table '{}'",
            schema.name
        )));
    }
    Ok(spec)
}

/// Handle `DynamoDBStreams_20120810.ListStreams`.
pub fn handle_list_streams(
    body: &Value,
    control: &dyn TableControlPlane,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let limit = parse_optional_limit(body, MAX_LIST_STREAMS_LIMIT, MAX_LIST_STREAMS_LIMIT)?;
    let table_filter = match body.get("TableName") {
        Some(v) => {
            let name = v
                .as_str()
                .ok_or_else(|| DynamoError::validation("TableName must be a string"))?;
            TableName::validate_str(name)
                .map_err(|e| DynamoError::validation(format!("invalid TableName: {e}")))?;
            if is_platform_table_name(name) {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{name}' is forbidden"
                )));
            }
            Some(name)
        }
        None => None,
    };
    let exclusive_start =
        match body.get("ExclusiveStartStreamArn") {
            Some(v) => Some(v.as_str().ok_or_else(|| {
                DynamoError::validation("ExclusiveStartStreamArn must be a string")
            })?),
            None => None,
        };

    let mut schemas = Vec::new();
    if let Some(table_name) = table_filter {
        match control.describe_table(table_name) {
            Ok(reply) if !reply.schema.is_platform_managed() => schemas.push(reply.schema),
            Ok(_) => {}
            Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => {}
            Err(err) => return Err(err),
        }
    } else {
        let mut cursor: Option<String> = None;
        loop {
            let reply = control.list_tables(&ListTablesRequest {
                exclusive_start_table_name: cursor.clone(),
                limit: TABLE_LIST_PAGE_SIZE,
                scope: transport::ListTablesScope::UserOnly,
            })?;
            for schema in reply.tables {
                if !schema.is_platform_managed() {
                    schemas.push(schema);
                }
            }
            match reply.last_evaluated_table_name {
                Some(next) if Some(next.as_str()) != cursor.as_deref() => cursor = Some(next),
                _ => break,
            }
        }
    }

    let region = control.region();
    let mut entries: Vec<(String, String, String)> = Vec::new();
    for schema in schemas {
        let Some(spec) = schema.stream_specification.as_ref() else {
            continue;
        };
        if spec.label_ms == 0 {
            continue;
        }
        let table_ns = control.stream_namespace(&schema.name);
        if table_ns != streams_ctx.caller_namespace {
            continue;
        }
        let label = spec.label();
        let arn = format_stream_arn(region, table_ns, &schema.name, &label);
        entries.push((arn, schema.name, label));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let filtered: Vec<_> = match exclusive_start {
        Some(start) => entries
            .into_iter()
            .filter(|(arn, _, _)| arn.as_str() > start)
            .collect(),
        None => entries,
    };
    let has_more = filtered.len() > limit;
    let page: Vec<_> = filtered.into_iter().take(limit).collect();
    let last_arn = if has_more {
        page.last().map(|(arn, _, _)| arn.clone())
    } else {
        None
    };

    let streams_json: Vec<Value> = page
        .into_iter()
        .map(|(arn, table_name, label)| {
            json!({
                "StreamArn": arn,
                "TableName": table_name,
                "StreamLabel": label,
            })
        })
        .collect();

    let mut resp = Map::new();
    resp.insert("Streams".to_owned(), Value::Array(streams_json));
    if let Some(last) = last_arn {
        resp.insert("LastEvaluatedStreamArn".to_owned(), Value::String(last));
    }
    Ok(Value::Object(resp))
}

/// Handle `DynamoDBStreams_20120810.DescribeStream`.
pub fn handle_describe_stream(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let stream_arn_raw = require_str_field(body, "StreamArn")?;
    let parsed = parse_stream_arn(stream_arn_raw)?;
    if parsed.namespace != streams_ctx.caller_namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    let limit = parse_optional_limit(body, MAX_DESCRIBE_STREAM_LIMIT, MAX_DESCRIBE_STREAM_LIMIT)?;
    let exclusive_start = match body.get("ExclusiveStartShardId") {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| DynamoError::validation("ExclusiveStartShardId must be a string"))?,
        ),
        None => None,
    };

    let reply = control.describe_table(&parsed.table_name)?;
    let schema = &reply.schema;
    if control.stream_namespace(&schema.name) != parsed.namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    let spec = require_stream_spec(schema, &parsed.label)?;

    let mut partitions: Vec<PartitionId> =
        reply.directory.partitions.iter().map(|p| p.id).collect();
    if partitions.is_empty() {
        partitions.push(PartitionId(1));
    }
    partitions.sort_unstable();
    partitions.dedup();

    let mut all_shards: Vec<(String, PartitionId)> = partitions
        .into_iter()
        .map(|pid| (format_shard_id(pid, &parsed.label), pid))
        .collect();
    if let Some(start_shard) = exclusive_start {
        all_shards.retain(|(sid, _)| sid.as_str() > start_shard);
    }

    let has_more = all_shards.len() > limit;
    let page: Vec<_> = all_shards.into_iter().take(limit).collect();
    let last_shard = if has_more {
        page.last().map(|(sid, _)| sid.clone())
    } else {
        None
    };

    let mut shards_json = Vec::with_capacity(page.len());
    for (shard_id, partition_id) in page {
        let port = executor.stream_port_for_partition(schema.id, partition_id)?;
        let bounds = port
            .poll_cdc(&PollCdcReq {
                table_id: schema.id,
                partition_id,
                after_sequence: 0,
                limit: 1,
            })
            .map_err(DynamoErrorMapper::from_model_error)?;

        let oldest_retained = bounds.records.first().map(|r| r.sequence);
        let starting_seq = match oldest_retained {
            Some(min_seq) => min_seq,
            None => bounds.high_watermark.saturating_add(1),
        };
        let mut seq_range = Map::new();
        seq_range.insert(
            "StartingSequenceNumber".to_owned(),
            Value::String(format_sequence_number(starting_seq)),
        );
        if !spec.enabled && bounds.high_watermark > 0 {
            seq_range.insert(
                "EndingSequenceNumber".to_owned(),
                Value::String(format_sequence_number(bounds.high_watermark)),
            );
        }
        shards_json.push(json!({
            "ShardId": shard_id,
            "SequenceNumberRange": Value::Object(seq_range),
        }));
    }

    let mut key_schema = vec![json!({
        "AttributeName": schema.key_schema.partition_key.name,
        "KeyType": "HASH",
    })];
    if let Some(sk) = &schema.key_schema.sort_key {
        key_schema.push(json!({
            "AttributeName": sk.name,
            "KeyType": "RANGE",
        }));
    }

    let wire_arn = format_stream_arn(
        control.region(),
        &parsed.namespace,
        &schema.name,
        &parsed.label,
    );
    let mut desc = Map::new();
    desc.insert("StreamArn".to_owned(), Value::String(wire_arn));
    desc.insert("StreamLabel".to_owned(), Value::String(parsed.label));
    desc.insert(
        "StreamStatus".to_owned(),
        Value::String(if spec.enabled { "ENABLED" } else { "DISABLED" }.to_owned()),
    );
    if let Some(vt) = spec.view_type {
        desc.insert(
            "StreamViewType".to_owned(),
            serde_json::to_value(vt).map_err(|e| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    format!("failed to encode StreamViewType: {e}"),
                )
            })?,
        );
    }
    desc.insert(
        "CreationRequestDateTime".to_owned(),
        json!(spec.label_ms as f64 / 1000.0),
    );
    desc.insert("TableName".to_owned(), Value::String(schema.name.clone()));
    desc.insert("KeySchema".to_owned(), Value::Array(key_schema));
    desc.insert("Shards".to_owned(), Value::Array(shards_json));
    if let Some(last) = last_shard {
        desc.insert("LastEvaluatedShardId".to_owned(), Value::String(last));
    }

    Ok(json!({ "StreamDescription": Value::Object(desc) }))
}
