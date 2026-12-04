//! Primary key, projection policy, and DynamoDB secondary index definitions (LSI/GSI).

use super::identifiers::{
    MAX_PROJECTION_ATTRS, validate_dynamo_identifier, validate_schema_attr_name,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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
                    "partition key and sort key attribute names must differ".into(),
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
                    "projection include list must contain 1..=100 attribute names".into(),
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
                        "duplicate attribute in projection include list".into(),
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
