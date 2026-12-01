//! Table schema bounds constants, `TableId`, `TableName`, and identifier validators.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Maximum byte length for DynamoDB-compatible table and index names.
pub const MAX_TABLE_NAME_BYTES: usize = 255;

/// Minimum byte length for DynamoDB-compatible table and index names.
pub const MIN_TABLE_NAME_BYTES: usize = 3;

/// Maximum byte length for key and schema attribute names.
pub const MAX_SCHEMA_ATTR_NAME_BYTES: usize = 255;

/// Maximum attribute names listed in a `Projection::Include` clause.
pub const MAX_PROJECTION_ATTRS: usize = 100;

/// Maximum local secondary indexes per table.
pub const MAX_LSIS_PER_TABLE: usize = 5;

/// Maximum global secondary indexes per table.
pub const MAX_GSIS_PER_TABLE: usize = 20;

/// Maximum vector indexes per table.
pub const MAX_VECTOR_INDEXES_PER_TABLE: usize = 8;

/// Maximum sparse indexes per table.
pub const MAX_SPARSE_INDEXES_PER_TABLE: usize = 8;

/// Maximum payload inverted indexes per table.
pub const MAX_PAYLOAD_INDEXES_PER_TABLE: usize = 32;

/// Maximum multi-vector indexes per table.
pub const MAX_MULTI_VECTOR_INDEXES_PER_TABLE: usize = 8;

/// Maximum vector embedding dimensionality supported by a vector index.
pub const MAX_VECTOR_DIMENSION: u16 = 16_384;

/// Maximum per-token embedding dimensionality supported by a multi-vector index.
pub const MAX_MULTI_VECTOR_DIMENSION: u16 = 4096;

/// Maximum coarse IVF centroid lists (`nlist`) per vector index.
pub const MAX_VECTOR_NLIST: u16 = 16_384;

/// Maximum encoded partition boundary key length in bytes.
pub const MAX_PARTITION_BOUNDARY_BYTES: usize = 2048;

/// Maximum partitions tracked in a single table directory snapshot.
pub const MAX_PARTITIONS_PER_TABLE: usize = 4096;

/// Deterministic nonzero numeric identifier for a logical table.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct TableId(pub u64);

impl TableId {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument("table ID must be nonzero"));
        }
        Ok(())
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated DynamoDB-compatible table name (`3..=255` ASCII `[a-zA-Z0-9_.-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TableName(String);

impl TableName {
    pub fn parse(name: &str) -> Result<Self> {
        Self::validate_str(name)?;
        Ok(Self(name.to_owned()))
    }

    pub fn validate_str(name: &str) -> Result<()> {
        validate_dynamo_identifier(name, "table name must be 3..=255 ASCII [a-zA-Z0-9_.-]")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for TableName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TableName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for TableName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<TableName> for String {
    fn from(value: TableName) -> Self {
        value.0
    }
}

pub(crate) fn validate_dynamo_identifier(name: &str, err: &'static str) -> Result<()> {
    if name.len() < MIN_TABLE_NAME_BYTES
        || name.len() > MAX_TABLE_NAME_BYTES
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

pub(crate) fn validate_schema_attr_name(name: &str, err: &'static str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SCHEMA_ATTR_NAME_BYTES {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}
