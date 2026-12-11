//! AWS DynamoDB Streams record projection per [`StreamViewType`] and 1 MB response cap.

use crate::{
    dynamo::{encode_item, encode_key, estimate_item_bytes},
    error::{DynamoError, DynamoErrorCode},
};
use contracts::table::{CdcEventKind, StreamViewType, TableSchema, TableStreamRecord};
use serde_json::{Map, Value, json};

/// AWS DynamoDB Streams `GetRecords` response payload ceiling (1 MiB).
pub const MAX_GET_RECORDS_BYTES: usize = 1024 * 1024;

/// Format a CDC sequence number as a canonical 21-digit zero-padded AWS Streams sequence string.
pub fn format_sequence_number(seq: u64) -> String {
    format!("{seq:021}")
}

/// Project one [`TableStreamRecord`] into an AWS DynamoDB Streams JSON 1.0 `Record` object
/// according to `view_type`, returning `(record_json, wire_bytes)`.
pub fn project_stream_record(
    record: &TableStreamRecord,
    schema: &TableSchema,
    view_type: StreamViewType,
    region: &str,
) -> Result<(Value, usize), DynamoError> {
    let event_name = match record.kind {
        CdcEventKind::Insert => "INSERT",
        CdcEventKind::Modify => "MODIFY",
        CdcEventKind::Remove => "REMOVE",
    };

    let keys_map = encode_key(&record.key, &schema.key_schema);
    let mut size_bytes = estimate_key_bytes(&record.key, &schema.key_schema);

    let include_new = matches!(
        view_type,
        StreamViewType::NewImage | StreamViewType::NewAndOldImages
    );
    let include_old = matches!(
        view_type,
        StreamViewType::OldImage | StreamViewType::NewAndOldImages
    );

    let mut ddb = Map::new();
    ddb.insert(
        "ApproximateCreationDateTime".to_owned(),
        json!(record.timestamp_ms as f64 / 1000.0),
    );
    ddb.insert("Keys".to_owned(), Value::Object(keys_map));

    if include_new && let Some(new_img) = &record.new_image {
        size_bytes = size_bytes.saturating_add(estimate_item_bytes(new_img));
        ddb.insert("NewImage".to_owned(), Value::Object(encode_item(new_img)?));
    }
    if include_old && let Some(old_img) = &record.old_image {
        size_bytes = size_bytes.saturating_add(estimate_item_bytes(old_img));
        ddb.insert("OldImage".to_owned(), Value::Object(encode_item(old_img)?));
    }

    ddb.insert(
        "SequenceNumber".to_owned(),
        Value::String(format_sequence_number(record.sequence)),
    );
    ddb.insert("SizeBytes".to_owned(), json!(size_bytes));
    ddb.insert(
        "StreamViewType".to_owned(),
        serde_json::to_value(view_type).map_err(|e| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                format!("failed to encode StreamViewType: {e}"),
            )
        })?,
    );

    let event_id = format!(
        "{}:{}:{}",
        record.table_id.0, record.partition_id.0, record.sequence
    );
    let value = json!({
        "eventID": event_id,
        "eventName": event_name,
        "eventVersion": "1.1",
        "eventSource": "aws:dynamodb",
        "awsRegion": region,
        "dynamodb": Value::Object(ddb),
    });

    let wire_bytes = serde_json::to_vec(&value)
        .map_err(|e| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                format!("failed to serialize stream record: {e}"),
            )
        })?
        .len();

    Ok((value, wire_bytes))
}

fn estimate_key_bytes(key: &contracts::table::TableKey, ks: &contracts::table::KeySchema) -> usize {
    let mut total = ks.partition_key.name.len() + scalar_bytes(&key.pk);
    if let (Some(sk_attr), Some(sk_val)) = (&ks.sort_key, &key.sk) {
        total = total.saturating_add(sk_attr.name.len() + scalar_bytes(sk_val));
    }
    total
}

fn scalar_bytes(scalar: &contracts::table::KeyScalar) -> usize {
    match scalar {
        contracts::table::KeyScalar::String(s) | contracts::table::KeyScalar::Number(s) => s.len(),
        contracts::table::KeyScalar::Binary(b) => b.len(),
    }
}
