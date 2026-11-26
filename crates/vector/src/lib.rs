//! Disk-native SIMD-accelerated IVF-quantized vector engine.
//!
//! `unsafe` code is strictly isolated inside [`simd`]; all quantization,
//! K-means training, `GJVEC001` segment serialization/verification, and bounded
//! Top-K search modules forbid `unsafe`.

#![deny(unsafe_code)]

pub mod f16;
pub mod fastscan;
pub mod fwht;
pub mod kmeans;
pub mod quantizer;
pub mod rabitq4;
pub mod search;
pub mod segment;
pub mod simd;

#[cfg(test)]
mod tests;

pub use fastscan::{FastScanBlock32, QueryLut4};
pub use fwht::FwhtRotator;
pub use kmeans::{KmeansConfig, KmeansModel, train_kmeans};
pub use model::{Error, Result};
pub use quantizer::{
    Float16Quantizer, Float32Quantizer, Int8ScalarQuantizer, PreparedQuery, Quantizer,
    make_quantizer,
};
pub use rabitq4::RaBitQ4Quantizer;
pub use search::{SearchHit, SearchParams, SearchScratch};
pub use segment::{
    BytesSegmentSource, FileSegmentSource, PostingEntry, SectionDesc, Segment, SegmentBuildConfig,
    SegmentBuilder, SegmentHeader, SegmentSource,
};

/// 4 KiB page alignment boundary for all `GJVEC001` segment sections.
pub const PAGE_SIZE: usize = 4096;

/// Magic bytes identifying an immutable disk-native vector segment.
pub const SEGMENT_MAGIC: [u8; 8] = *b"GJVEC001";

/// Current on-disk format version for `GJVEC001` segments.
pub const SEGMENT_VERSION: u32 = 1;

/// Distance metric used by a vector segment and search query.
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

/// Quantization scheme applied to posting codes in a vector segment.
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
