//! Domain schema, secondary/vector index definitions, and partition directory routing.

pub use super::partition::{PartitionDirectorySnapshot, PartitionId, PartitionRange};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt, str::FromStr};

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

/// Maximum vector embedding dimensionality supported by a vector index.
pub const MAX_VECTOR_DIMENSION: u16 = 16_384;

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

/// Scalar attribute type allowed in primary and secondary key schemas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AttributeType {
    String,
    Number,
    Binary,
}

/// Named key attribute and its scalar type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyAttribute {
    pub name: String,
    pub kind: AttributeType,
}

impl KeyAttribute {
    pub fn validate(&self) -> Result<()> {
        validate_schema_attr_name(&self.name, "key attribute name must be 1..=255 UTF-8 bytes")
    }
}

/// Primary or GSI key schema (`partition_key` plus optional `sort_key`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeySchema {
    pub partition_key: KeyAttribute,
    pub sort_key: Option<KeyAttribute>,
}

impl KeySchema {
    pub fn validate(&self) -> Result<()> {
        self.partition_key.validate()?;
        if let Some(sk) = &self.sort_key {
            sk.validate()?;
            if sk.name == self.partition_key.name {
                return Err(Error::InvalidArgument(
                    "partition key and sort key attribute names must differ",
                ));
            }
        }
        Ok(())
    }
}

/// Secondary index attribute projection policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Projection {
    All,
    KeysOnly,
    Include(Vec<String>),
}

impl Projection {
    pub fn validate(&self) -> Result<()> {
        if let Self::Include(attrs) = self {
            if attrs.is_empty() || attrs.len() > MAX_PROJECTION_ATTRS {
                return Err(Error::InvalidArgument(
                    "projection include list must contain 1..=100 attribute names",
                ));
            }
            let mut seen = HashSet::with_capacity(attrs.len());
            for attr in attrs {
                validate_schema_attr_name(
                    attr,
                    "projected attribute name must be 1..=255 UTF-8 bytes",
                )?;
                if !seen.insert(attr.as_str()) {
                    return Err(Error::InvalidArgument(
                        "duplicate attribute in projection include list",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Local secondary index sharing the base table's partition key with an alternate sort key.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalSecondaryIndex {
    pub name: String,
    pub sort_key: KeyAttribute,
    pub projection: Projection,
}

impl LocalSecondaryIndex {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(&self.name, "LSI name must be 3..=255 ASCII [a-zA-Z0-9_.-]")?;
        self.sort_key.validate()?;
        self.projection.validate()
    }
}

/// Global secondary index with an independent key schema.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GlobalSecondaryIndex {
    pub name: String,
    pub key_schema: KeySchema,
    pub projection: Projection,
}

impl GlobalSecondaryIndex {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(&self.name, "GSI name must be 3..=255 ASCII [a-zA-Z0-9_.-]")?;
        self.key_schema.validate()?;
        self.projection.validate()
    }
}

/// Similarity metric used for approximate and exact vector ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DistanceMetric {
    Cosine,
    Dot,
    L2,
}

/// Vector quantization representation stored inside IVF posting lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuantizationKind {
    Float32,
    Float16,
    Int8Scalar,
    BinaryRaBitQ,
}

/// Specification of a native IVF-quantized vector index bound to a table attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VectorIndexSpec {
    pub name: String,
    pub vector_attr: String,
    pub dimension: u16,
    pub metric: DistanceMetric,
    pub quantization: QuantizationKind,
    pub nlist: u16,
}

impl VectorIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.vector_attr,
            "vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if self.dimension == 0 || self.dimension > MAX_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "vector dimension must be within 1..=16384",
            ));
        }
        if self.nlist == 0 || self.nlist > MAX_VECTOR_NLIST {
            return Err(Error::InvalidArgument(
                "vector index nlist must be within 1..=16384",
            ));
        }
        Ok(())
    }
}

/// Per-item time-to-live expiration attribute specification.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TtlSpec {
    pub attr_name: String,
    pub enabled: bool,
}

impl TtlSpec {
    pub fn validate(&self) -> Result<()> {
        validate_schema_attr_name(
            &self.attr_name,
            "TTL attribute name must be 1..=255 UTF-8 bytes",
        )
    }
}

/// Provisioned read/write throughput capacities (0 denotes on-demand / unthrottled).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvisionedThroughput {
    pub read_capacity_units: u64,
    pub write_capacity_units: u64,
}

/// Complete validated table definition including key schema, indexes, TTL, and throughput.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub id: TableId,
    pub name: String,
    pub key_schema: KeySchema,
    pub lsis: Vec<LocalSecondaryIndex>,
    pub gsis: Vec<GlobalSecondaryIndex>,
    pub vector_indexes: Vec<VectorIndexSpec>,
    pub ttl: Option<TtlSpec>,
    pub throughput: ProvisionedThroughput,
    pub created_at_ms: u64,
}

impl TableSchema {
    pub fn table_name(&self) -> Result<TableName> {
        TableName::parse(&self.name)
    }

    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        TableName::validate_str(&self.name)?;
        self.key_schema.validate()?;
        if self.lsis.len() > MAX_LSIS_PER_TABLE {
            return Err(Error::InvalidArgument("table exceeds maximum of 5 LSIs"));
        }
        if !self.lsis.is_empty() && self.key_schema.sort_key.is_none() {
            return Err(Error::InvalidArgument(
                "local secondary indexes require a base table sort key",
            ));
        }
        if self.gsis.len() > MAX_GSIS_PER_TABLE {
            return Err(Error::InvalidArgument("table exceeds maximum of 20 GSIs"));
        }
        if self.vector_indexes.len() > MAX_VECTOR_INDEXES_PER_TABLE {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 8 vector indexes",
            ));
        }

        let mut index_names =
            HashSet::with_capacity(self.lsis.len() + self.gsis.len() + self.vector_indexes.len());
        for lsi in &self.lsis {
            lsi.validate()?;
            if lsi.sort_key.name == self.key_schema.partition_key.name {
                return Err(Error::InvalidArgument(
                    "LSI sort key cannot reuse base table partition key",
                ));
            }
            if !index_names.insert(lsi.name.as_str()) {
                return Err(Error::InvalidArgument("duplicate index name in table"));
            }
        }
        for gsi in &self.gsis {
            gsi.validate()?;
            if !index_names.insert(gsi.name.as_str()) {
                return Err(Error::InvalidArgument("duplicate index name in table"));
            }
        }
        for vec_idx in &self.vector_indexes {
            vec_idx.validate()?;
            if vec_idx.vector_attr == self.key_schema.partition_key.name
                || self
                    .key_schema
                    .sort_key
                    .as_ref()
                    .is_some_and(|sk| sk.name == vec_idx.vector_attr)
            {
                return Err(Error::InvalidArgument(
                    "vector attribute cannot collide with primary key attributes",
                ));
            }
            if !index_names.insert(vec_idx.name.as_str()) {
                return Err(Error::InvalidArgument("duplicate index name in table"));
            }
        }
        if let Some(ttl) = &self.ttl {
            ttl.validate()?;
        }
        Ok(())
    }
}
