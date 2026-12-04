//! Vector, sparse, payload, and multi-vector search index specifications.

use super::identifiers::{
    MAX_MULTI_VECTOR_DIMENSION, MAX_VECTOR_DIMENSION, MAX_VECTOR_NLIST, validate_dynamo_identifier,
    validate_schema_attr_name,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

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
    RaBitQ4,
}

/// Compression mode alias used by dense and multi-vector index specifications.
pub type VectorCompression = QuantizationKind;

/// Scoring metric used by a sparse inverted index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SparseMetric {
    Bm25 { k1_millis: u16, b_millis: u16 },
    DotProduct,
}

/// Tokenization mode used when indexing sparse / text attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SparseTokenizerMode {
    UnicodeWordCjk2Gram,
    PreTokenizedSparse,
}

/// Specification of a sparse (BM25 / SPLADE) inverted index bound to a table attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SparseIndexSpec {
    pub name: String,
    pub attribute: String,
    pub metric: SparseMetric,
    pub tokenizer: SparseTokenizerMode,
}

impl SparseIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "sparse index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "sparse attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if let SparseMetric::Bm25 { b_millis, .. } = self.metric
            && b_millis > 1000
        {
            return Err(Error::InvalidArgument(
                "BM25 b_millis must be within 0..=1000".into(),
            ));
        }
        Ok(())
    }
}

/// Field type tracked by a non-PK payload inverted index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PayloadFieldType {
    Keyword,
    Numeric,
    Bool,
    TagSet,
}

/// Specification of a non-PK payload inverted index for filtered search.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PayloadIndexSpec {
    pub name: String,
    pub attribute: String,
    pub field_type: PayloadFieldType,
}

impl PayloadIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "payload index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "payload attribute name must be 1..=255 UTF-8 bytes",
        )
    }
}

/// Specification of a multi-vector (ColBERT `MaxSim`) index bound to an `MV` attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MultiVectorIndexSpec {
    pub name: String,
    pub attribute: String,
    pub dimensions: u16,
    pub metric: DistanceMetric,
    pub compression: VectorCompression,
}

impl MultiVectorIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "multi-vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "multi-vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if self.dimensions == 0 || self.dimensions > MAX_MULTI_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "multi-vector dimensions must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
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
                "vector dimension must be within 1..=16384".into(),
            ));
        }
        if self.nlist == 0 || self.nlist > MAX_VECTOR_NLIST {
            return Err(Error::InvalidArgument(
                "vector index nlist must be within 1..=16384".into(),
            ));
        }
        Ok(())
    }
}
