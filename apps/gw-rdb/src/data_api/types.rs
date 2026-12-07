//! Official AWS `RDSDataService` REST JSON request/response payloads and `Field` codec.

use super::error::DataApiError;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbRow, RdbValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

/// Official AWS RDS Data API `Field` tagged JSON value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwsField {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_null: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boolean_value: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_value: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub double_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub array_value: Option<AwsArrayValue>,
}

/// Official AWS RDS Data API `ArrayValue` union.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwsArrayValue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boolean_values: Option<Vec<bool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_values: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub double_values: Option<Vec<f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_values: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub array_values: Option<Vec<AwsArrayValue>>,
}

/// Official AWS RDS Data API `SqlParameter`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlParameter {
    pub name: String,
    #[serde(default)]
    pub value: AwsField,
    #[serde(default)]
    pub type_hint: Option<String>,
}

/// `POST /Execute` (`ExecuteStatement`) request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub parameters: Vec<SqlParameter>,
    #[serde(default)]
    pub transaction_id: Option<String>,
    #[serde(default = "default_true")]
    pub include_result_metadata: bool,
    #[serde(default)]
    pub continue_after_timeout: bool,
    #[serde(default)]
    pub format_records_as: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Official AWS `ColumnMetadata` entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnMetadata {
    pub name: String,
    pub label: String,
    pub type_name: String,
    #[serde(rename = "type")]
    pub jdbc_type: i32,
    pub nullable: i32,
    pub array_base_column_type: i32,
    pub is_auto_increment: bool,
    pub is_case_sensitive: bool,
    pub is_currency: bool,
    pub is_signed: bool,
    pub precision: i32,
    pub scale: i32,
    pub schema_name: String,
    pub table_name: String,
}

/// `POST /Execute` (`ExecuteStatement`) response payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteStatementResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_metadata: Option<Vec<ColumnMetadata>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<Vec<AwsField>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_records: Option<String>,
    pub number_of_records_updated: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_fields: Option<Vec<AwsField>>,
}

/// `POST /BatchExecute` (`BatchExecuteStatement`) request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub parameter_sets: Vec<Vec<SqlParameter>>,
    #[serde(default)]
    pub transaction_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResult {
    pub generated_fields: Vec<AwsField>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchExecuteStatementResponse {
    pub update_results: Vec<UpdateResult>,
}

/// `POST /BeginTransaction` request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginTransactionRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginTransactionResponse {
    pub transaction_id: String,
}

/// `POST /CommitTransaction` request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub transaction_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionResponse {
    pub transaction_status: String,
}

/// `POST /RollbackTransaction` request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackTransactionRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub transaction_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackTransactionResponse {
    pub transaction_status: String,
}

impl AwsField {
    /// Convert an [`RdbValue`] into an official AWS `RDSDataService` [`AwsField`].
    pub fn from_rdb(val: &RdbValue) -> Self {
        match val {
            RdbValue::Null => Self {
                is_null: Some(true),
                ..Default::default()
            },
            RdbValue::Bool(b) => Self {
                boolean_value: Some(*b),
                ..Default::default()
            },
            RdbValue::Int2(v) => Self {
                long_value: Some(i64::from(*v)),
                ..Default::default()
            },
            RdbValue::Int4(v) => Self {
                long_value: Some(i64::from(*v)),
                ..Default::default()
            },
            RdbValue::Int8(v) => Self {
                long_value: Some(*v),
                ..Default::default()
            },
            RdbValue::Float4(v) => Self {
                double_value: Some(f64::from(*v)),
                ..Default::default()
            },
            RdbValue::Float8(v) => Self {
                double_value: Some(*v),
                ..Default::default()
            },
            RdbValue::Bytea(b) => Self {
                blob_value: Some(B64.encode(b)),
                ..Default::default()
            },
            RdbValue::Array(elems) => Self {
                array_value: Some(array_from_rdb(elems)),
                ..Default::default()
            },
            other => Self {
                string_value: other.to_pg_text(),
                ..Default::default()
            },
        }
    }

    /// Decode an incoming AWS [`AwsField`] into an [`RdbValue`].
    pub fn to_rdb(&self, type_hint: Option<&str>) -> Result<RdbValue, DataApiError> {
        if self.is_null == Some(true) {
            return Ok(RdbValue::Null);
        }
        if let Some(b) = self.boolean_value {
            return Ok(RdbValue::Bool(b));
        }
        if let Some(n) = self.long_value {
            return Ok(RdbValue::Int8(n));
        }
        if let Some(f) = self.double_value {
            return Ok(RdbValue::Float8(f));
        }
        if let Some(ref b64) = self.blob_value {
            let decoded = B64
                .decode(b64)
                .map_err(|_| DataApiError::bad_request("invalid base64 blobValue"))?;
            return Ok(RdbValue::Bytea(decoded));
        }
        if let Some(ref arr) = self.array_value {
            return Ok(RdbValue::Array(array_to_rdb(arr)?));
        }
        if let Some(ref s) = self.string_value {
            return Ok(match type_hint.map(str::to_ascii_uppercase).as_deref() {
                Some("JSON") => RdbValue::Jsonb(s.clone()),
                Some("DECIMAL") => RdbValue::Numeric(s.clone()),
                _ => RdbValue::Text(s.clone()),
            });
        }
        Ok(RdbValue::Null)
    }
}

fn array_from_rdb(elems: &[RdbValue]) -> AwsArrayValue {
    if elems.iter().all(|e| matches!(e, RdbValue::Bool(_))) && !elems.is_empty() {
        return AwsArrayValue {
            boolean_values: Some(
                elems
                    .iter()
                    .filter_map(|e| match e {
                        RdbValue::Bool(b) => Some(*b),
                        _ => None,
                    })
                    .collect(),
            ),
            ..Default::default()
        };
    }
    if elems
        .iter()
        .all(|e| matches!(e, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_)))
        && !elems.is_empty()
    {
        return AwsArrayValue {
            long_values: Some(
                elems
                    .iter()
                    .filter_map(|e| match e {
                        RdbValue::Int2(v) => Some(i64::from(*v)),
                        RdbValue::Int4(v) => Some(i64::from(*v)),
                        RdbValue::Int8(v) => Some(*v),
                        _ => None,
                    })
                    .collect(),
            ),
            ..Default::default()
        };
    }
    if elems
        .iter()
        .all(|e| matches!(e, RdbValue::Float4(_) | RdbValue::Float8(_)))
        && !elems.is_empty()
    {
        return AwsArrayValue {
            double_values: Some(
                elems
                    .iter()
                    .filter_map(|e| match e {
                        RdbValue::Float4(v) => Some(f64::from(*v)),
                        RdbValue::Float8(v) => Some(*v),
                        _ => None,
                    })
                    .collect(),
            ),
            ..Default::default()
        };
    }
    AwsArrayValue {
        string_values: Some(
            elems
                .iter()
                .map(|e| e.to_pg_text().unwrap_or_default())
                .collect(),
        ),
        ..Default::default()
    }
}

fn array_to_rdb(arr: &AwsArrayValue) -> Result<Vec<RdbValue>, DataApiError> {
    if let Some(ref v) = arr.boolean_values {
        return Ok(v.iter().copied().map(RdbValue::Bool).collect());
    }
    if let Some(ref v) = arr.long_values {
        return Ok(v.iter().copied().map(RdbValue::Int8).collect());
    }
    if let Some(ref v) = arr.double_values {
        return Ok(v.iter().copied().map(RdbValue::Float8).collect());
    }
    if let Some(ref v) = arr.string_values {
        return Ok(v.iter().cloned().map(RdbValue::Text).collect());
    }
    if let Some(ref nested) = arr.array_values {
        let mut out = Vec::with_capacity(nested.len());
        for sub in nested {
            out.push(RdbValue::Array(array_to_rdb(sub)?));
        }
        return Ok(out);
    }
    Ok(Vec::new())
}

/// Convert [`RdbColumnMeta`] into official AWS [`ColumnMetadata`].
pub fn column_metadata_from_rdb(col: &RdbColumnMeta, schema: &str) -> ColumnMetadata {
    let (jdbc_type, is_signed) = match col.col_type {
        RdbColumnType::Bool => (-7, false),
        RdbColumnType::Int2 => (5, true),
        RdbColumnType::Int4 => (4, true),
        RdbColumnType::Int8 => (-5, true),
        RdbColumnType::Float4 => (7, true),
        RdbColumnType::Float8 => (8, true),
        RdbColumnType::Numeric => (2, true),
        RdbColumnType::Bytea => (-2, false),
        RdbColumnType::Timestamp => (93, false),
        RdbColumnType::Timestamptz => (93, false),
        RdbColumnType::Array(_) => (2003, false),
        _ => (12, false), // VARCHAR / OTHER
    };
    ColumnMetadata {
        name: col.name.clone(),
        label: col.name.clone(),
        type_name: col.col_type.pg_type_name(),
        jdbc_type,
        nullable: i32::from(col.nullable),
        array_base_column_type: 0,
        is_auto_increment: false,
        is_case_sensitive: matches!(col.col_type, RdbColumnType::Text | RdbColumnType::Jsonb),
        is_currency: false,
        is_signed,
        precision: 0,
        scale: 0,
        schema_name: schema.to_owned(),
        table_name: String::new(),
    }
}

/// Format query rows as an AWS `formatRecordsAs: "JSON"` string (`[{"col": val}, ...]`).
pub fn format_records_as_json(
    columns: &[RdbColumnMeta],
    rows: &[RdbRow],
) -> Result<String, DataApiError> {
    let mut json_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = JsonMap::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let val = row.values.get(idx).unwrap_or(&RdbValue::Null);
            obj.insert(col.name.clone(), rdb_value_to_json(val));
        }
        json_rows.push(JsonValue::Object(obj));
    }
    serde_json::to_string(&json_rows)
        .map_err(|e| DataApiError::bad_request(format!("failed to serialize JSON records: {e}")))
}

fn rdb_value_to_json(val: &RdbValue) -> JsonValue {
    match val {
        RdbValue::Null => JsonValue::Null,
        RdbValue::Bool(b) => JsonValue::Bool(*b),
        RdbValue::Int2(v) => JsonValue::from(*v),
        RdbValue::Int4(v) => JsonValue::from(*v),
        RdbValue::Int8(v) => JsonValue::from(*v),
        RdbValue::Float4(v) => JsonValue::from(*v),
        RdbValue::Float8(v) => JsonValue::from(*v),
        RdbValue::Bytea(b) => JsonValue::String(B64.encode(b)),
        RdbValue::Jsonb(s) => {
            serde_json::from_str(s).unwrap_or_else(|_| JsonValue::String(s.clone()))
        }
        RdbValue::Array(elems) => JsonValue::Array(elems.iter().map(rdb_value_to_json).collect()),
        other => JsonValue::String(other.to_pg_text().unwrap_or_default()),
    }
}
