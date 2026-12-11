//! `GetShardIterator` and `GetRecords` handlers for `DynamoDBStreams_20120810`.

use super::{
    MAX_GET_RECORDS_BYTES, StreamDispatchContext, StreamIteratorToken, effective_generation_hwm,
    encode_iterator_token, parse_optional_limit, parse_shard_id, projection::project_stream_record,
    require_str_field, resolve_generation, resolve_iterator_token, resolve_stream_arn,
};
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::TableControlPlane,
};
use contracts::table::{PartitionId, PollCdcReq, StreamConsumerPort};
use serde_json::{Map, Value, json};

const MAX_GET_RECORDS_LIMIT: usize = 1000;
/// Maximum CDC records requested per backend `poll_cdc` RPC.
///
/// Even for maximal 400 KiB `MODIFY` records (~820 KiB on wire), 8 records remain strictly
/// below the 8 MiB `MAX_WIRE_FRAME_BYTES` Table RPC frame ceiling (`8 * 820 KiB < 6.6 MiB`).
const MAX_CDC_POLL_CHUNK: usize = 8;

/// Handle `DynamoDBStreams_20120810.GetShardIterator`.
pub fn handle_get_shard_iterator(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let stream_arn_raw = require_str_field(body, "StreamArn")?;
    let parsed = resolve_stream_arn(stream_arn_raw, control.region())?;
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
    let meta = port
        .poll_cdc(&PollCdcReq {
            table_id: schema.id,
            partition_id,
            after_sequence: u64::MAX,
            limit: 1,
        })
        .map_err(DynamoErrorMapper::from_model_error)?;
    let generation = resolve_generation(schema, &parsed.label, &meta.stream_generations)?;
    let effective_hwm = effective_generation_hwm(&generation, meta.high_watermark);
    let oldest_in_gen = if effective_hwm >= generation.activation_seq {
        let first = port
            .poll_cdc(&PollCdcReq {
                table_id: schema.id,
                partition_id,
                after_sequence: generation.activation_seq.saturating_sub(1),
                limit: 1,
            })
            .map_err(DynamoErrorMapper::from_model_error)?;
        first
            .records
            .first()
            .map(|r| r.sequence)
            .filter(|&seq| seq >= generation.activation_seq && seq <= effective_hwm)
    } else {
        None
    };

    let next_seq = match iter_type {
        "TRIM_HORIZON" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for TRIM_HORIZON",
                ));
            }
            oldest_in_gen.unwrap_or_else(|| {
                effective_hwm
                    .max(generation.activation_seq.saturating_sub(1))
                    .saturating_add(1)
            })
        }
        "LATEST" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for LATEST",
                ));
            }
            effective_hwm
                .max(generation.activation_seq.saturating_sub(1))
                .saturating_add(1)
        }
        "AT_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            check_in_generation_bounds(seq, &generation)?;
            if seq <= effective_hwm {
                check_not_trimmed(seq, oldest_in_gen, effective_hwm)?;
                verify_sequence_retained(port.as_ref(), schema.id, partition_id, seq)?;
            }
            seq
        }
        "AFTER_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            check_in_generation_bounds(seq, &generation)?;
            let next = seq
                .checked_add(1)
                .ok_or_else(|| DynamoError::validation("SequenceNumber overflow"))?;
            if next <= effective_hwm {
                check_not_trimmed(next, oldest_in_gen, effective_hwm)?;
                verify_sequence_retained(port.as_ref(), schema.id, partition_id, next)?;
            }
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
        region: parsed.region,
    };
    let encoded = encode_iterator_token(streams_ctx.token_key, &token)?;
    Ok(json!({ "ShardIterator": encoded }))
}

/// Handle `DynamoDBStreams_20120810.GetRecords`.
///
/// Enforces the exact 1 MiB (`MAX_GET_RECORDS_BYTES`) wire budget on the full serialized JSON
/// response (envelope, `NextShardIterator`, array commas, and Base64-encoded binary images) with
/// no first-record exemption. When a single record plus response envelope exceeds 1 MiB, earlier
/// records in the page are returned first; when it is the first record of the page, `GetRecords`
/// fails closed with `LimitExceededException` naming the sequence number so the caller can advance
/// past it via `GetShardIterator(AFTER_SEQUENCE_NUMBER)`.
pub fn handle_get_records(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let raw_iter = require_str_field(body, "ShardIterator")?;
    let limit = parse_optional_limit(body, MAX_GET_RECORDS_LIMIT, MAX_GET_RECORDS_LIMIT)?;
    let region = control.region();
    let token = resolve_iterator_token(streams_ctx.token_key, raw_iter, region)?;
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

    let port = executor.stream_port_for_partition(token.table_id, token.partition)?;
    let first_poll = port
        .poll_cdc(&PollCdcReq {
            table_id: token.table_id,
            partition_id: token.partition,
            after_sequence: token.next_seq.saturating_sub(1),
            limit: limit.min(MAX_CDC_POLL_CHUNK),
        })
        .map_err(DynamoErrorMapper::from_model_error)?;
    let generation = resolve_generation(&schema, &token.label, &first_poll.stream_generations)?;
    if token.next_seq < generation.activation_seq {
        return Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {} precedes stream generation start {}",
                token.next_seq, generation.activation_seq
            ),
        ));
    }
    if generation
        .closure_seq
        .is_some_and(|closure| token.next_seq > closure)
    {
        return Ok(json!({ "Records": [] }));
    }

    let (env_with_iter_bytes, env_without_iter_bytes) =
        measure_response_envelopes(streams_ctx.token_key, &token, streams_ctx.now_ms)?;

    let mut records_json = Vec::new();
    let mut records_payload_bytes = 0usize;
    let mut cursor_seq = token.next_seq;
    let mut pending_poll = Some(first_poll);

    'poll: while records_json.len() < limit {
        if generation
            .closure_seq
            .is_some_and(|closure| cursor_seq > closure)
        {
            break;
        }
        let chunk_limit = (limit - records_json.len()).min(MAX_CDC_POLL_CHUNK);
        let polled = match pending_poll.take() {
            Some(batch) => batch,
            None => port
                .poll_cdc(&PollCdcReq {
                    table_id: token.table_id,
                    partition_id: token.partition,
                    after_sequence: cursor_seq.saturating_sub(1),
                    limit: chunk_limit,
                })
                .map_err(DynamoErrorMapper::from_model_error)?,
        };
        let effective_hwm = effective_generation_hwm(&generation, polled.high_watermark);
        let in_gen_first = polled
            .records
            .first()
            .filter(|r| r.sequence <= effective_hwm);
        if in_gen_first.is_none() {
            if effective_hwm >= cursor_seq {
                if records_json.is_empty() {
                    return Err(DynamoError::new(
                        DynamoErrorCode::TrimmedDataAccessException,
                        format!(
                            "requested sequence {cursor_seq} has been trimmed (high watermark: {effective_hwm})"
                        ),
                    ));
                }
                break;
            }
            break;
        }

        let prev_cursor = cursor_seq;
        for record in &polled.records {
            if record.sequence > effective_hwm {
                break 'poll;
            }
            if record.sequence > cursor_seq {
                if records_json.is_empty() {
                    return Err(DynamoError::new(
                        DynamoErrorCode::TrimmedDataAccessException,
                        format!(
                            "requested sequence {cursor_seq} has been trimmed (next retained: {})",
                            record.sequence
                        ),
                    ));
                }
                break 'poll;
            }
            let (projected, wire_bytes) =
                project_stream_record(record, &schema, generation.view_type, region)?;
            let next_after = record.sequence.saturating_add(1);
            let will_emit_iter =
                generation.enabled || generation.closure_seq.is_some_and(|c| next_after <= c);
            let envelope_bytes = if will_emit_iter {
                env_with_iter_bytes
            } else {
                env_without_iter_bytes
            };
            let comma_bytes = usize::from(!records_json.is_empty());
            let candidate_total = envelope_bytes
                .saturating_add(records_payload_bytes)
                .saturating_add(comma_bytes)
                .saturating_add(wire_bytes);
            if candidate_total > MAX_GET_RECORDS_BYTES {
                if records_json.is_empty() {
                    return Err(DynamoError::new(
                        DynamoErrorCode::LimitExceededException,
                        format!(
                            "stream record at sequence {} serializes to {wire_bytes} bytes \
                             (total {candidate_total} bytes with envelope), exceeding the \
                             {MAX_GET_RECORDS_BYTES}-byte GetRecords wire limit; advance past \
                             this sequence using GetShardIterator(AFTER_SEQUENCE_NUMBER)",
                            record.sequence
                        ),
                    ));
                }
                break 'poll;
            }
            records_payload_bytes = records_payload_bytes
                .saturating_add(comma_bytes)
                .saturating_add(wire_bytes);
            cursor_seq = next_after;
            records_json.push(projected);
            if records_json.len() >= limit {
                break 'poll;
            }
        }
        if cursor_seq <= prev_cursor || cursor_seq > effective_hwm {
            break;
        }
    }

    let mut resp = Map::new();
    resp.insert("Records".to_owned(), Value::Array(records_json));
    let emit_next_iter =
        generation.enabled || generation.closure_seq.is_some_and(|c| cursor_seq <= c);
    if emit_next_iter {
        let next_token = StreamIteratorToken {
            table_id: token.table_id,
            partition: token.partition,
            label: token.label,
            next_seq: cursor_seq,
            issued_ms: streams_ctx.now_ms,
            table_name: token.table_name,
            namespace: token.namespace,
            region: token.region,
        };
        let encoded = encode_iterator_token(streams_ctx.token_key, &next_token)?;
        resp.insert("NextShardIterator".to_owned(), Value::String(encoded));
    }
    Ok(Value::Object(resp))
}

fn measure_response_envelopes(
    token_key: &[u8; 32],
    token: &StreamIteratorToken,
    now_ms: u64,
) -> Result<(usize, usize), DynamoError> {
    let sample_token = StreamIteratorToken {
        issued_ms: now_ms,
        ..token.clone()
    };
    let sample_encoded = encode_iterator_token(token_key, &sample_token)?;
    let with_iter = serde_json::to_vec(&json!({
        "Records": [],
        "NextShardIterator": sample_encoded,
    }))
    .map_err(|e| {
        DynamoError::new(
            DynamoErrorCode::InternalServerError,
            format!("failed to size GetRecords envelope: {e}"),
        )
    })?
    .len();
    let without_iter = serde_json::to_vec(&json!({ "Records": [] }))
        .map_err(|e| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                format!("failed to size GetRecords envelope: {e}"),
            )
        })?
        .len();
    Ok((with_iter, without_iter))
}

fn check_in_generation_bounds(
    seq: u64,
    generation: &contracts::table::StreamGeneration,
) -> Result<(), DynamoError> {
    if seq < generation.activation_seq {
        return Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {seq} precedes stream generation start {}",
                generation.activation_seq
            ),
        ));
    }
    if let Some(closure) = generation.closure_seq
        && seq > closure
    {
        return Err(DynamoError::validation(format!(
            "SequenceNumber {seq} exceeds closed shard ending sequence {closure}"
        )));
    }
    Ok(())
}

fn verify_sequence_retained(
    port: &dyn StreamConsumerPort,
    table_id: contracts::table::TableId,
    partition_id: PartitionId,
    expected_seq: u64,
) -> Result<(), DynamoError> {
    let probe = port
        .poll_cdc(&PollCdcReq {
            table_id,
            partition_id,
            after_sequence: expected_seq.saturating_sub(1),
            limit: 1,
        })
        .map_err(DynamoErrorMapper::from_model_error)?;
    match probe.records.first() {
        Some(rec) if rec.sequence == expected_seq => Ok(()),
        Some(rec) => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {expected_seq} has been trimmed (next retained: {})",
                rec.sequence
            ),
        )),
        None => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!("requested sequence {expected_seq} has been trimmed"),
        )),
    }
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
