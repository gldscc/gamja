//! Disk-native SIMD-accelerated SPFresh LIRE quantized vector engine.
//!
//! `unsafe` code is strictly isolated inside [`simd`]; all quantization,
//! K-means training, SPFresh LIRE posting-list/directory codecs, and bounded
//! Top-K search modules forbid `unsafe`.

#![deny(unsafe_code)]

pub mod f16;
pub mod fastscan;
pub mod fwht;
pub mod kmeans;
pub mod multivec;
pub mod payload;
pub mod quantizer;
pub mod rabitq4;
pub mod simd;
pub mod sparse;
pub mod spfresh;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_multivec;
#[cfg(test)]
mod tests_payload;
#[cfg(test)]
mod tests_simd;
#[cfg(test)]
mod tests_sparse;
#[cfg(test)]
mod tests_spfresh_sota;

pub use fastscan::{AlignedBlock32, FastScanBlock32, QueryLut4};
pub use fwht::FwhtRotator;
pub use kmeans::{KmeansConfig, KmeansModel, train_kmeans};
pub use model::{Error, Result};
pub use multivec::{
    MultiVectorCompression, MultiVectorDoc, MultiVectorIndex, MultiVectorSearchScratch,
    max_sim_exact, max_sim_metric_exact,
};
pub use payload::{
    DocBitset, DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadFieldType, PayloadIndex,
    PayloadPredicate, PayloadQueryValue, PayloadValue, PlannedFilter, plan_filter,
};
pub use quantizer::{
    Float16Quantizer, Float32Quantizer, Int8ScalarQuantizer, PreparedQuery, Quantizer,
    make_quantizer,
};
pub use rabitq4::RaBitQ4Quantizer;
pub use sparse::{
    BLOCK_SIZE, BlockMaxWandIndex, Bm25Params, HybridFuseHit, LinearNorm, SearchStats,
    WandSearchScratch, rrf_fuse, rrf_fuse_detailed, tokenize_for_bm25, tokenize_unicode_cjk,
    weighted_linear_fuse, weighted_linear_fuse_with_norm,
};
pub use spfresh::cascade::CascadeStats;
pub use spfresh::microbatch::{
    BatchQuery, FusionScheduler, MicroBatchConfig, MicroBatchFusion, MicroBatchStats,
    search_spfresh_batch, search_spfresh_batch_with_rerank,
};
pub use spfresh::search::{
    SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx, search_spfresh_cascade,
    search_spfresh_with_cascade,
};

/// Distance metric used by a vector index and search query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DistanceMetric {
    /// Squared Euclidean distance (`sum((a[i] - b[i])^2)`). Smaller is closer.
    L2 = 0,
    /// Cosine distance (`1.0 - cosine_similarity(a, b)`). Smaller is closer.
    Cosine = 1,
    /// Negative inner product (`-dot(a, b)`). Smaller means higher inner product.
    Dot = 2,
}

impl DistanceMetric {
    /// Decodes a metric tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::L2),
            1 => Ok(Self::Cosine),
            2 => Ok(Self::Dot),
            _ => Err(Error::Corruption(format!(
                "unknown distance metric tag {tag}"
            ))),
        }
    }

    /// Computes exact SIMD distance between `a` and `b` (smaller is closer).
    pub fn distance(self, a: &[f32], b: &[f32]) -> f32 {
        match self {
            Self::L2 => simd::l2_squared_f32(a, b),
            Self::Cosine => simd::cosine_distance_f32(a, b),
            Self::Dot => -simd::dot_f32(a, b),
        }
    }
}

/// Quantization scheme applied to posting codes in a vector index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuantizerKind {
    Float32 = 0,
    Float16 = 1,
    Int8Scalar = 2,
    RaBitQ4 = 3,
}

impl QuantizerKind {
    /// Decodes a quantizer tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Float32),
            1 => Ok(Self::Float16),
            2 => Ok(Self::Int8Scalar),
            3 => Ok(Self::RaBitQ4),
            _ => Err(Error::Corruption(format!(
                "unknown quantizer kind tag {tag}"
            ))),
        }
    }
}

/// Exact raw vector payload encoding used for bounded reranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RawEncoding {
    Float32 = 0,
    Float16 = 1,
}

impl RawEncoding {
    /// Decodes a raw encoding tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Float32),
            1 => Ok(Self::Float16),
            _ => Err(Error::Corruption(format!("unknown raw encoding tag {tag}"))),
        }
    }

    /// Byte length of one raw vector of dimension `dim`.
    pub const fn bytes_per_vec(self, dim: usize) -> usize {
        match self {
            Self::Float32 => dim * 4,
            Self::Float16 => dim * 2,
        }
    }
}
