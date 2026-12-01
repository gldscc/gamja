//! Domain schema, secondary/vector index definitions, and partition directory routing.

mod identifiers;
mod indexes;
mod keys;
mod table_def;

pub use super::partition::{PartitionDirectorySnapshot, PartitionId, PartitionRange};
pub use identifiers::{
    MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE, MAX_MULTI_VECTOR_DIMENSION,
    MAX_MULTI_VECTOR_INDEXES_PER_TABLE, MAX_PARTITION_BOUNDARY_BYTES, MAX_PARTITIONS_PER_TABLE,
    MAX_PAYLOAD_INDEXES_PER_TABLE, MAX_PROJECTION_ATTRS, MAX_SCHEMA_ATTR_NAME_BYTES,
    MAX_SPARSE_INDEXES_PER_TABLE, MAX_TABLE_NAME_BYTES, MAX_VECTOR_DIMENSION,
    MAX_VECTOR_INDEXES_PER_TABLE, MAX_VECTOR_NLIST, MIN_TABLE_NAME_BYTES, TableId, TableName,
};
pub(crate) use identifiers::{validate_dynamo_identifier, validate_schema_attr_name};
pub use indexes::{
    DistanceMetric, MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, QuantizationKind,
    SparseIndexSpec, SparseMetric, SparseTokenizerMode, VectorCompression, VectorIndexSpec,
};
pub use keys::{
    AttributeType, GlobalSecondaryIndex, KeyAttribute, KeySchema, LocalSecondaryIndex, Projection,
};
pub use table_def::{ProvisionedThroughput, TableSchema, TtlSpec};
