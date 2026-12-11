//! Typed SQL/wire DTOs for `gamja-rdb` execution, transactions, branching, and outbox.

use super::error::{RdbError, RdbResult};
use crate::branch::AsOfPoint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic distributed SQL transaction identifier.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RdbTxId(pub u64);

impl RdbTxId {
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// PostgreSQL / SQL standard transaction isolation level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdbIsolationLevel {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl RdbIsolationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadCommitted => "read committed",
            Self::RepeatableRead => "repeatable read",
            Self::Serializable => "serializable",
        }
    }
}

/// Typed SQL column schema type with PostgreSQL OID mapping.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdbColumnType {
    Bool,
    Int2,
    Int4,
    Int8,
    Float4,
    Float8,
    Numeric,
    Text,
    Bytea,
    Jsonb,
    Uuid,
    Timestamp,
    Timestamptz,
    Vector(Option<u32>),
    Array(Box<RdbColumnType>),
}

impl RdbColumnType {
    /// Canonical PostgreSQL `pg_type.oid` identifier.
    pub fn pg_type_oid(&self) -> u32 {
        match self {
            Self::Bool => 16,
            Self::Bytea => 17,
            Self::Int8 => 20,
            Self::Int2 => 21,
            Self::Int4 => 23,
            Self::Text => 25,
            Self::Float4 => 700,
            Self::Float8 => 701,
            Self::Timestamp => 1114,
            Self::Timestamptz => 1184,
            Self::Numeric => 1700,
            Self::Uuid => 2950,
            Self::Jsonb => 3802,
            Self::Vector(_) => 16385,
            Self::Array(inner) => match inner.as_ref() {
                Self::Bool => 1000,
                Self::Int2 => 1005,
                Self::Int4 => 1007,
                Self::Text => 1009,
                Self::Int8 => 1016,
                Self::Float4 => 1021,
                Self::Float8 => 1022,
                _ => 2277, // anyarray
            },
        }
    }

    /// Canonical PostgreSQL type display name.
    pub fn pg_type_name(&self) -> String {
        match self {
            Self::Bool => "bool".into(),
            Self::Int2 => "int2".into(),
            Self::Int4 => "int4".into(),
            Self::Int8 => "int8".into(),
            Self::Float4 => "float4".into(),
            Self::Float8 => "float8".into(),
            Self::Numeric => "numeric".into(),
            Self::Text => "text".into(),
            Self::Bytea => "bytea".into(),
            Self::Jsonb => "jsonb".into(),
            Self::Uuid => "uuid".into(),
            Self::Timestamp => "timestamp".into(),
            Self::Timestamptz => "timestamptz".into(),
            Self::Vector(Some(dim)) => format!("vector({dim})"),
            Self::Vector(None) => "vector".into(),
            Self::Array(inner) => format!("{}[]", inner.pg_type_name()),
        }
    }
}

/// Typed SQL runtime/wire value covering scalar, JSONB, UUID, temporal, pgvector, and arrays.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RdbValue {
    Null,
    Bool(bool),
    Int2(i16),
    Int4(i32),
    Int8(i64),
    Float4(f32),
    Float8(f64),
    Numeric(String),
    Text(String),
    Bytea(Vec<u8>),
    Jsonb(String),
    Uuid([u8; 16]),
    /// Microseconds since Unix epoch (`1970-01-01T00:00:00Z`).
    Timestamp(i64),
    /// Microseconds since Unix epoch with UTC timezone semantics.
    Timestamptz(i64),
    Vector(Vec<f32>),
    Array(Vec<RdbValue>),
}

impl PartialEq for RdbValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int2(a), Self::Int2(b)) => a == b,
            (Self::Int4(a), Self::Int4(b)) => a == b,
            (Self::Int8(a), Self::Int8(b)) => a == b,
            (Self::Float4(a), Self::Float4(b)) => a.to_bits() == b.to_bits(),
            (Self::Float8(a), Self::Float8(b)) => a.to_bits() == b.to_bits(),
            (Self::Numeric(a), Self::Numeric(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytea(a), Self::Bytea(b)) => a == b,
            (Self::Jsonb(a), Self::Jsonb(b)) => a == b,
            (Self::Uuid(a), Self::Uuid(b)) => a == b,
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Timestamptz(a), Self::Timestamptz(b)) => a == b,
            (Self::Vector(a), Self::Vector(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| x.to_bits() == y.to_bits())
            }
            (Self::Array(a), Self::Array(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for RdbValue {}

impl RdbValue {
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn inferred_type(&self) -> RdbColumnType {
        match self {
            Self::Null | Self::Text(_) => RdbColumnType::Text,
            Self::Bool(_) => RdbColumnType::Bool,
            Self::Int2(_) => RdbColumnType::Int2,
            Self::Int4(_) => RdbColumnType::Int4,
            Self::Int8(_) => RdbColumnType::Int8,
            Self::Float4(_) => RdbColumnType::Float4,
            Self::Float8(_) => RdbColumnType::Float8,
            Self::Numeric(_) => RdbColumnType::Numeric,
            Self::Bytea(_) => RdbColumnType::Bytea,
            Self::Jsonb(_) => RdbColumnType::Jsonb,
            Self::Uuid(_) => RdbColumnType::Uuid,
            Self::Timestamp(_) => RdbColumnType::Timestamp,
            Self::Timestamptz(_) => RdbColumnType::Timestamptz,
            Self::Vector(v) => RdbColumnType::Vector(Some(v.len() as u32)),
            Self::Array(elems) => {
                let inner = elems
                    .iter()
                    .find(|v| !v.is_null())
                    .map_or(RdbColumnType::Text, Self::inferred_type);
                RdbColumnType::Array(Box::new(inner))
            }
        }
    }

    /// Format this value in PostgreSQL text representation.
    pub fn to_pg_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "t" } else { "f" }.into()),
            Self::Int2(v) => Some(v.to_string()),
            Self::Int4(v) => Some(v.to_string()),
            Self::Int8(v) => Some(v.to_string()),
            Self::Float4(v) => Some(v.to_string()),
            Self::Float8(v) => Some(v.to_string()),
            Self::Numeric(s) | Self::Text(s) | Self::Jsonb(s) => Some(s.clone()),
            Self::Bytea(b) => Some(format!("\\x{}", model::hex::encode(b))),
            Self::Uuid(u) => Some(format_uuid(*u)),
            Self::Timestamp(us) | Self::Timestamptz(us) => {
                let secs = us.div_euclid(1_000_000).max(0) as u64;
                Some(model::time::format_rfc3339_utc(secs))
            }
            Self::Vector(vec) => {
                let parts: Vec<String> = vec.iter().map(|v| v.to_string()).collect();
                Some(format!("[{}]", parts.join(",")))
            }
            Self::Array(elems) => {
                let parts: Vec<String> = elems
                    .iter()
                    .map(|v| v.to_pg_text().unwrap_or_else(|| "NULL".into()))
                    .collect();
                Some(format!("{{{}}}", parts.join(",")))
            }
        }
    }
}

/// Format a 16-byte UUID in canonical lowercase hyphenated form.
pub fn format_uuid(bytes: [u8; 16]) -> String {
    let hex = model::hex::encode(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Result column metadata matching PostgreSQL `RowDescription` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbColumnMeta {
    pub name: String,
    pub col_type: RdbColumnType,
    pub type_oid: u32,
    pub nullable: bool,
    pub table_oid: u32,
    pub attr_num: i16,
}

impl RdbColumnMeta {
    pub fn simple(name: impl Into<String>, col_type: RdbColumnType, nullable: bool) -> Self {
        let type_oid = col_type.pg_type_oid();
        Self {
            name: name.into(),
            col_type,
            type_oid,
            nullable,
            table_oid: 0,
            attr_num: 0,
        }
    }
}

/// Single positional result row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbRow {
    pub values: Vec<RdbValue>,
}

/// PostgreSQL `CommandComplete` tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdbCommandTag {
    Select(u64),
    Insert(u64),
    Update(u64),
    Delete(u64),
    CreateDatabase,
    DropDatabase,
    CreateSchema,
    DropSchema,
    CreateTable,
    AlterTable,
    DropTable,
    TruncateTable,
    CreateIndex,
    DropIndex,
    CreateExtension,
    DropExtension,
    CreateRole,
    AlterRole,
    DropRole,
    GrantRole,
    RevokeRole,
    Begin,
    Commit,
    Rollback,
    Savepoint,
    Release,
    Set,
    Show,
    Copy(u64),
    Explain,
    Empty,
    /// Engine-validated session setting. Only Some updates the connection default.
    SetStatementTimeout(Option<u64>),
    CommitWithStatementTimeout(u64),
    SetTransaction,
}

impl RdbCommandTag {
    /// Returns `true` for read-only result-set statements whose rows may be bounded by
    /// [`RdbResultCap`] (`SELECT`, `SHOW`, `EXPLAIN`). Write/DDL/control statements are never capped.
    pub const fn is_cappable_read(&self) -> bool {
        matches!(self, Self::Select(_) | Self::Show | Self::Explain)
    }

    pub fn to_pg_tag(&self) -> String {
        match self {
            Self::Select(n) => format!("SELECT {n}"),
            Self::Insert(n) => format!("INSERT 0 {n}"),
            Self::Update(n) => format!("UPDATE {n}"),
            Self::Delete(n) => format!("DELETE {n}"),
            Self::CreateDatabase => "CREATE DATABASE".into(),
            Self::DropDatabase => "DROP DATABASE".into(),
            Self::CreateSchema => "CREATE SCHEMA".into(),
            Self::DropSchema => "DROP SCHEMA".into(),
            Self::CreateTable => "CREATE TABLE".into(),
            Self::AlterTable => "ALTER TABLE".into(),
            Self::DropTable => "DROP TABLE".into(),
            Self::TruncateTable => "TRUNCATE TABLE".into(),
            Self::CreateIndex => "CREATE INDEX".into(),
            Self::DropIndex => "DROP INDEX".into(),
            Self::CreateExtension => "CREATE EXTENSION".into(),
            Self::DropExtension => "DROP EXTENSION".into(),
            Self::CreateRole => "CREATE ROLE".into(),
            Self::AlterRole => "ALTER ROLE".into(),
            Self::DropRole => "DROP ROLE".into(),
            Self::GrantRole => "GRANT ROLE".into(),
            Self::RevokeRole => "REVOKE ROLE".into(),
            Self::Begin => "BEGIN".into(),
            Self::Commit | Self::CommitWithStatementTimeout(_) => "COMMIT".into(),
            Self::Rollback => "ROLLBACK".into(),
            Self::Savepoint => "SAVEPOINT".into(),
            Self::Release => "RELEASE".into(),
            Self::Set | Self::SetStatementTimeout(_) | Self::SetTransaction => "SET".into(),
            Self::Show => "SHOW".into(),
            Self::Copy(n) => format!("COPY {n}"),
            Self::Explain => "EXPLAIN".into(),
            Self::Empty => String::new(),
        }
    }
}

/// Server ceiling for `x-gamja-result-max-rows`.
pub const MAX_RDB_RESULT_CAP_ROWS: usize = 10_000;

/// Server ceiling for `x-gamja-result-max-bytes` (`8 MiB`).
pub const MAX_RDB_RESULT_CAP_BYTES: usize = 8 * 1024 * 1024;

/// Optional per-statement result cap carried on internal `ExecuteStatement` requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbResultCap {
    pub max_rows: Option<usize>,
    pub max_bytes: Option<usize>,
}

impl RdbResultCap {
    /// Returns `true` when neither row nor byte ceiling is specified.
    pub const fn is_empty(&self) -> bool {
        self.max_rows.is_none() && self.max_bytes.is_none()
    }

    /// Validate that every specified ceiling is positive and within server bounds.
    pub fn validate(&self) -> RdbResult<()> {
        if let Some(rows) = self.max_rows
            && (rows == 0 || rows > MAX_RDB_RESULT_CAP_ROWS)
        {
            return Err(RdbError::invalid_text_rep(format!(
                "result max_rows must be between 1 and {MAX_RDB_RESULT_CAP_ROWS}"
            )));
        }
        if let Some(bytes) = self.max_bytes
            && (bytes == 0 || bytes > MAX_RDB_RESULT_CAP_BYTES)
        {
            return Err(RdbError::invalid_text_rep(format!(
                "result max_bytes must be between 1 and {MAX_RDB_RESULT_CAP_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Complete SQL statement execution result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbQueryResult {
    pub columns: Vec<RdbColumnMeta>,
    pub rows: Vec<RdbRow>,
    pub command_tag: RdbCommandTag,
    pub rows_affected: u64,
    pub tx_id: Option<RdbTxId>,
    #[serde(default)]
    pub truncated: bool,
}

impl RdbQueryResult {
    /// Construct an empty, non-truncated statement result with the given tag and transaction ID.
    pub fn empty(command_tag: RdbCommandTag, tx_id: Option<RdbTxId>) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            command_tag,
            rows_affected: 0,
            tx_id,
            truncated: false,
        }
    }
}

/// Per-request SQL session context propagated from gateways to `crates/rdb`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbSessionContext {
    pub cluster: String,
    pub database: String,
    pub schema: String,
    pub user: String,
    pub tx_id: Option<RdbTxId>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub as_of: Option<AsOfPoint>,
    pub branch: Option<String>,
    pub search_path: Vec<String>,
    pub params: BTreeMap<String, String>,
}

impl Default for RdbSessionContext {
    fn default() -> Self {
        Self {
            cluster: "default".into(),
            database: "postgres".into(),
            schema: "public".into(),
            user: "postgres".into(),
            tx_id: None,
            isolation: RdbIsolationLevel::ReadCommitted,
            read_only: false,
            as_of: None,
            branch: None,
            search_path: vec!["public".into()],
            params: BTreeMap::new(),
        }
    }
}

/// Zero-copy `0ms` COW SQL database branch descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbBranchSpec {
    pub source_database: String,
    pub target_database: String,
    pub parent_branch: Option<String>,
    pub base_snapshot_seq: u64,
    pub created_at_ms: u64,
}

/// Transactional outbox message staged by `aws_sqs.send_message(...)` inside SQL MVCC tx.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbOutboxMessage {
    pub queue_url_or_arn: String,
    pub body: String,
    pub message_group_id: Option<String>,
    pub message_deduplication_id: Option<String>,
}

/// Role authentication metadata returned to `apps/gw-rdb` for SCRAM-SHA-256 and `rds_iam`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbRoleAuthInfo {
    pub role_name: String,
    pub can_login: bool,
    pub is_superuser: bool,
    pub has_rds_iam: bool,
    pub scram_verifier: Option<String>,
}

/// Result of `BatchExecuteStatement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbBatchExecuteResp {
    pub results: Vec<RdbQueryResult>,
}

/// Result of `BeginTransaction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbBeginTxResp {
    pub tx_id: RdbTxId,
}

/// Result of `COPY ... TO STDOUT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbCopyOutResp {
    pub payload: Vec<u8>,
    pub rows_exported: u64,
}

/// `:7000` `/v1/rdb/*` RPC request envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdbRequest {
    ExecuteStatement {
        session: RdbSessionContext,
        sql: String,
        params: Vec<RdbValue>,
        #[serde(default)]
        result_cap: Option<RdbResultCap>,
    },
    BatchExecute {
        session: RdbSessionContext,
        sql: String,
        param_sets: Vec<Vec<RdbValue>>,
    },
    BeginTx {
        session: RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    },
    CommitTx {
        session: RdbSessionContext,
        tx_id: RdbTxId,
    },
    RollbackTx {
        session: RdbSessionContext,
        tx_id: RdbTxId,
    },
    CopyIn {
        session: RdbSessionContext,
        sql: String,
        payload: Vec<u8>,
    },
    CopyOut {
        session: RdbSessionContext,
        sql: String,
    },
    GetRoleAuthInfo {
        cluster: String,
        role_name: String,
    },
}

/// `:7000` `/v1/rdb/*` RPC response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdbResponse {
    Ack,
    Query(RdbQueryResult),
    Batch(RdbBatchExecuteResp),
    BeginTx(RdbBeginTxResp),
    CopyOut(RdbCopyOutResp),
    RoleAuthInfo(RdbRoleAuthInfo),
    RdbErr(RdbError),
}
