//! `GetShardIterator` and `GetRecords` handlers for `DynamoDBStreams_20120810`.

use super::{
    MAX_GET_RECORDS_BYTES, StreamDispatchContext, StreamIteratorToken, decode_iterator_token,
    encode_iterator_token, parse_optional_limit, parse_shard_id, parse_stream_arn,
    projection::project_stream_record, require_str_field, require_stream_spec,
};
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::TableControlPlane,
};
use contracts::table::{PartitionId, PollCdcReq, StreamViewType};
use serde_json::{Map, Value, json};

const MAX_GET_RECORDS_LIMIT: usize = 1000;

/// Handle `DynamoDBStreams_20120810.GetShardIterator`.
pub fn handle_get_shard_iterator(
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
    let shard_id_raw = require_str_field(body, "ShardId")?;
    let partition_id = parse_shard_id(shard_id_raw, &parsed.label)?;
    let iter_type = require_str_field(body, "ShardIteratorType")?;
    let seq_num_opt = match body.get("SequenceNumber") {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| DynamoError::validation("SequenceNumber must be a string"))?,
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
    let _spec = require_stream_spec(schema, &parsed.label)?;

    let partition_exists = if reply.directory.partitions.is_empty() {
        partition_id == PartitionId(1)
    } else {
        reply
            .directory
            .partitions
            .iter()
            .any(|p| p.id == partition_id)
    };
    if !partition_exists {
        return Err(DynamoError::not_found(format!(
            "shard '{shard_id_raw}' not found"
        )));
    }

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
    let high_watermark = bounds.high_watermark;

    let next_seq = match iter_type {
        "TRIM_HORIZON" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for TRIM_HORIZON",
                ));
            }
            oldest_retained.unwrap_or_else(|| high_watermark.saturating_add(1))
        }
        "LATEST" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for LATEST",
                ));
            }
            high_watermark.saturating_add(1)
        }
        "AT_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            check_not_trimmed(seq, oldest_retained, high_watermark)?;
            seq
        }
        "AFTER_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            let next = seq
                .checked_add(1)
                .ok_or_else(|| DynamoError::validation("SequenceNumber overflow"))?;
            check_not_trimmed(next, oldest_retained, high_watermark)?;
            next
        }
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported ShardIteratorType '{other}'"
            )));
        }
    };

    let token = StreamIteratorToken {
        table_id: schema.id,
        partition: partition_id,
        label: parsed.label,
        next_seq,
        issued_ms: streams_ctx.now_ms,
        table_name: schema.name.clone(),
        namespace: parsed.namespace,
    };
    let encoded = encode_iterator_token(streams_ctx.token_key, &token)?;
    Ok(json!({ "ShardIterator": encoded }))
}

/// Handle `DynamoDBStreams_20120810.GetRecords`.
pub fn handle_get_records(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let raw_iter = require_str_field(body, "ShardIterator")?;
    let limit = parse_optional_limit(body, MAX_GET_RECORDS_LIMIT, MAX_GET_RECORDS_LIMIT)?;
    let token = decode_iterator_token(streams_ctx.token_key, raw_iter)?;
    if token.namespace != streams_ctx.caller_namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    token.check_expiry(streams_ctx.now_ms)?;

    let schema = executor.resolve_schema_by_id(token.table_id)?;
    if schema.is_platform_managed() || schema.name != token.table_name {
        return Err(DynamoError::not_found("stream table no longer exists"));
    }
    if control.stream_namespace(&schema.name) != token.namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    let spec = require_stream_spec(&schema, &token.label)?;
    let view_type = spec.view_type.unwrap_or(StreamViewType::KeysOnly);

    let after_sequence = token.next_seq.saturating_sub(1);
    let port = executor.stream_port_for_partition(token.table_id, token.partition)?;
    let polled = port
        .poll_cdc(&PollCdcReq {
            table_id: token.table_id,
            partition_id: token.partition,
            after_sequence,
            limit,
        })
        .map_err(DynamoErrorMapper::from_model_error)?;

    // Detect retention trimming between iterator issuance and GetRecords.
    if let Some(first) = polled.records.first() {
        if first.sequence > token.next_seq {
            return Err(DynamoError::new(
                DynamoErrorCode::TrimmedDataAccessException,
                format!(
                    "requested sequence {} has been trimmed (oldest retained: {})",
                    token.next_seq, first.sequence
                ),
            ));
        }
    } else if polled.high_watermark >= token.next_seq {
        return Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {} has been trimmed (high watermark: {})",
                token.next_seq, polled.high_watermark
            ),
        ));
    }

    let region = control.region();
    let mut records_json = Vec::with_capacity(polled.records.len());
    let mut total_bytes: usize = 0;
    let mut next_seq = token.next_seq;

    for record in &polled.records {
        let (projected, wire_bytes) = project_stream_record(record, &schema, view_type, region)?;
        if !records_json.is_empty()
            && total_bytes.saturating_add(wire_bytes) > MAX_GET_RECORDS_BYTES
        {
            break;
        }
        total_bytes = total_bytes.saturating_add(wire_bytes);
        next_seq = record.sequence.saturating_add(1);
        records_json.push(projected);
    }

    let mut resp = Map::new();
    resp.insert("Records".to_owned(), Value::Array(records_json));
    if spec.enabled || next_seq <= polled.high_watermark {
        let next_token = StreamIteratorToken {
            table_id: token.table_id,
            partition: token.partition,
            label: token.label,
            next_seq,
            issued_ms: streams_ctx.now_ms,
            table_name: token.table_name,
            namespace: token.namespace,
        };
        let encoded = encode_iterator_token(streams_ctx.token_key, &next_token)?;
        resp.insert("NextShardIterator".to_owned(), Value::String(encoded));
    }
    Ok(Value::Object(resp))
}

fn parse_sequence_number(raw: Option<&str>) -> Result<u64, DynamoError> {
    let s = raw.ok_or_else(|| {
        DynamoError::validation("SequenceNumber is required for this ShardIteratorType")
    })?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DynamoError::validation(format!(
            "invalid SequenceNumber '{s}'"
        )));
    }
    let seq: u64 = s
        .parse()
        .map_err(|_| DynamoError::validation(format!("invalid SequenceNumber '{s}'")))?;
    if seq == 0 {
        return Err(DynamoError::validation(
            "SequenceNumber must be a positive integer",
        ));
    }
    Ok(seq)
}

fn check_not_trimmed(
    requested_next_seq: u64,
    oldest_retained: Option<u64>,
    high_watermark: u64,
) -> Result<(), DynamoError> {
    match oldest_retained {
        Some(min_seq) if requested_next_seq < min_seq => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {requested_next_seq} is older than retained horizon {min_seq}"
            ),
        )),
        None if high_watermark > 0 && requested_next_seq <= high_watermark => {
            Err(DynamoError::new(
                DynamoErrorCode::TrimmedDataAccessException,
                format!(
                    "requested sequence {requested_next_seq} has been trimmed (high watermark: {high_watermark})"
                ),
            ))
        }
        _ => Ok(()),
    }
}
