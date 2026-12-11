//! Id-less user table definition (`CreateTable` input) bound to a catalog-assigned [`TableId`].
//!
//! Callers describe a table with a [`TableSpec`]; only the table catalog owner (the controller, or
//! the direct-mode agent) turns it into a [`TableSchema`] through [`TableSpec::into_schema`] with an
//! id minted by [`TableIdCatalog`](crate::table::TableIdCatalog). The serde form is closed, so a
//! caller-supplied `id` is rejected instead of ignored (#889).

use super::{
    identifiers::TableId,
    indexes::{MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, VectorIndexSpec},
    keys::{GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex},
    platform::TableOwnership,
    table_def::{ProvisionedThroughput, TableSchema, TtlSpec},
};
use model::Result;
use serde::{Deserialize, Serialize};

/// Every [`TableSchema`] field except the catalog-assigned `id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSpec {
    pub name: String,
    #[serde(default)]
    pub ownership: TableOwnership,
    pub key_schema: KeySchema,
    #[serde(default)]
    pub lsis: Vec<LocalSecondaryIndex>,
    #[serde(default)]
    pub gsis: Vec<GlobalSecondaryIndex>,
    #[serde(default)]
    pub vector_indexes: Vec<VectorIndexSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<SparseIndexSpec>,
    #[serde(default)]
    pub payload_indexes: Vec<PayloadIndexSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<MultiVectorIndexSpec>,
    #[serde(default)]
    pub ttl: Option<TtlSpec>,
    #[serde(default)]
    pub throughput: ProvisionedThroughput,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub incarnation: u64,
    #[serde(default)]
    pub stream_specification: Option<super::StreamSpecification>,
}

impl TableSpec {
    /// Binds this spec to the catalog-assigned `id`; the result still needs [`TableSchema::validate`].
    pub fn into_schema(self, id: TableId) -> TableSchema {
        TableSchema {
            id,
            name: self.name,
            ownership: self.ownership,
            key_schema: self.key_schema,
            lsis: self.lsis,
            gsis: self.gsis,
            vector_indexes: self.vector_indexes,
            sparse_indexes: self.sparse_indexes,
            payload_indexes: self.payload_indexes,
            multi_vector_indexes: self.multi_vector_indexes,
            ttl: self.ttl,
            throughput: self.throughput,
            created_at_ms: self.created_at_ms,
            incarnation: self.incarnation,
            stream_specification: self.stream_specification,
            schema_version: 0,
        }
    }

    /// Validates everything except the id by checking a template [`TableSchema`].
    pub fn validate(&self) -> Result<()> {
        self.clone().into_schema(TableId(1)).validate()
    }

    pub fn is_platform_managed(&self) -> bool {
        matches!(self.ownership, TableOwnership::PlatformManaged { .. })
    }
}

impl From<TableSchema> for TableSpec {
    /// Drops the id of an existing definition (e.g. to describe a re-create).
    fn from(schema: TableSchema) -> Self {
        Self {
            name: schema.name,
            ownership: schema.ownership,
            key_schema: schema.key_schema,
            lsis: schema.lsis,
            gsis: schema.gsis,
            vector_indexes: schema.vector_indexes,
            sparse_indexes: schema.sparse_indexes,
            payload_indexes: schema.payload_indexes,
            multi_vector_indexes: schema.multi_vector_indexes,
            ttl: schema.ttl,
            throughput: schema.throughput,
            created_at_ms: schema.created_at_ms,
            incarnation: schema.incarnation,
            stream_specification: schema.stream_specification,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{AttributeType, KeyAttribute};

    fn spec() -> TableSpec {
        TableSpec {
            name: "orders".into(),
            ownership: TableOwnership::User,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 7,
            incarnation: 9,
            stream_specification: None,
        }
    }

    #[test]
    fn spec_round_trips_through_schema_without_its_id() {
        let schema = spec().into_schema(TableId(42));
        assert_eq!(schema.id, TableId(42));
        schema.validate().unwrap();
        assert_eq!(TableSpec::from(schema), spec());
    }

    #[test]
    fn closed_spec_rejects_caller_supplied_ids() {
        let mut value = serde_json::to_value(spec()).unwrap();
        assert_eq!(
            serde_json::from_value::<TableSpec>(value.clone()).unwrap(),
            spec()
        );
        for field in ["id", "table_id", "TableId"] {
            value[field] = serde_json::json!(5);
            assert!(serde_json::from_value::<TableSpec>(value.clone()).is_err());
            value.as_object_mut().unwrap().remove(field);
        }
    }
}
