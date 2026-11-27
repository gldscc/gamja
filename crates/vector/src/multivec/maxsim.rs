//! ColBERT late-interaction `MaxSim` kernels and per-document `ExactF32` / `RaBitQ4`
//! multi-vector token representations accelerated via [`crate::simd`].

#![forbid(unsafe_code)]

use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::read_f32_le,
    simd,
};

/// Compression mode for stored multi-vector token matrices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiVectorCompression {
    /// Lossless `f32` token embeddings scored via [`crate::simd::dot_f32`].
    ExactF32,
    /// 4-bit Extended `RaBitQ4` token embeddings packed into [`FastScanBlock32`] blocks.
    RaBitQ4,
}

/// Computes exact ColBERT late-interaction `MaxSim`:
/// `sum_{q in query} max_{d in doc} dot(q, d)`.
///
/// Returns `0.0` if either `query` or `doc` is empty.
///
/// # Panics
/// Panics if any `(q, d)` token pair has mismatched dimensions.
pub fn max_sim_exact(query: &[&[f32]], doc: &[&[f32]]) -> f32 {
    if query.is_empty() || doc.is_empty() {
        return 0.0;
    }
    let mut total = 0.0f32;
    for q in query {
        let mut best = f32::NEG_INFINITY;
        for d in doc {
            let sim = simd::dot_f32(q, d);
            if sim > best {
                best = sim;
            }
        }
        total += best;
    }
    total
}

/// Computes exact late-interaction `MaxSim` under `metric` (`Dot`, `Cosine`, or `-L2^2`),
/// validating token dimensions fail-closed.
pub fn max_sim_metric_exact(
    query: &[&[f32]],
    doc: &[&[f32]],
    metric: DistanceMetric,
) -> Result<f32> {
    if query.is_empty() || doc.is_empty() {
        return Ok(0.0);
    }
    let dim = query[0].len();
    if dim == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector dimension must be >= 1",
        ));
    }
    for q in query {
        if q.len() != dim {
            return Err(Error::InvalidArgument("query token dimension mismatch"));
        }
    }
    for d in doc {
        if d.len() != dim {
            return Err(Error::InvalidArgument("document token dimension mismatch"));
        }
    }
    let mut total = 0.0f32;
    for q in query {
        let mut best = f32::NEG_INFINITY;
        for d in doc {
            let sim = exact_pair_similarity(q, d, metric);
            if sim > best {
                best = sim;
            }
        }
        total += best;
    }
    Ok(total)
}

#[inline]
fn exact_pair_similarity(q: &[f32], d: &[f32], metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Dot => simd::dot_f32(q, d),
        DistanceMetric::Cosine => 1.0 - simd::cosine_distance_f32(q, d),
        DistanceMetric::L2 => -simd::l2_squared_f32(q, d),
    }
}

/// Per-document token matrix stored either as lossless `ExactF32` or FastScan32-packed `RaBitQ4`.
#[derive(Debug, Clone)]
pub enum MultiVectorDoc {
    ExactF32 {
        dim: usize,
        num_tokens: usize,
        flat: Vec<f32>,
    },
    RaBitQ4 {
        dim: usize,
        padded_dim: usize,
        num_tokens: usize,
        blocks: Vec<FastScanBlock32>,
        metas: Vec<u8>,
    },
}

impl MultiVectorDoc {
    /// Creates an `ExactF32` [`MultiVectorDoc`] from token slices.
    pub fn from_f32_tokens(dim: usize, tokens: &[&[f32]]) -> Result<Self> {
        validate_tokens(dim, tokens)?;
        let mut flat = Vec::with_capacity(tokens.len() * dim);
        for tok in tokens {
            flat.extend_from_slice(tok);
        }
        Ok(Self::ExactF32 {
            dim,
            num_tokens: tokens.len(),
            flat,
        })
    }

    /// Creates a quantized `RaBitQ4` [`MultiVectorDoc`] packed into [`FastScanBlock32`] blocks.
    pub fn from_rabitq4_tokens(quantizer: &RaBitQ4Quantizer, tokens: &[&[f32]]) -> Result<Self> {
        let dim = quantizer.dim();
        validate_tokens(dim, tokens)?;

        let num_tokens = tokens.len();
        let padded_dim = quantizer.padded_dim();
        let code_bytes = quantizer.code_bytes();
        let num_blocks = num_tokens.div_ceil(FASTSCAN_BLOCK_LANES);

        let mut blocks = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            blocks.push(FastScanBlock32::new(padded_dim)?);
        }

        let mut metas = Vec::with_capacity(num_tokens * 16);
        let mut per_code = vec![0u8; code_bytes];
        let mut meta = [0u8; 16];
        let mut scratch = Vec::with_capacity(padded_dim);

        for (idx, tok) in tokens.iter().enumerate() {
            let norm_sq = simd::dot_f32(tok, tok);
            quantizer.encode_with_scratch(tok, norm_sq, &mut per_code, &mut meta, &mut scratch)?;
            let block_idx = idx / FASTSCAN_BLOCK_LANES;
            let lane = idx % FASTSCAN_BLOCK_LANES;
            blocks[block_idx].pack_vector(lane, &per_code)?;
            metas.extend_from_slice(&meta);
        }

        Ok(Self::RaBitQ4 {
            dim,
            padded_dim,
            num_tokens,
            blocks,
            metas,
        })
    }

    /// Vector dimensionality of each token in this document.
    #[inline]
    pub fn dim(&self) -> usize {
        match self {
            Self::ExactF32 { dim, .. } | Self::RaBitQ4 { dim, .. } => *dim,
        }
    }

    /// Number of tokens in this document.
    #[inline]
    pub fn num_tokens(&self) -> usize {
        match self {
            Self::ExactF32 { num_tokens, .. } | Self::RaBitQ4 { num_tokens, .. } => *num_tokens,
        }
    }

    /// Evaluates exact `MaxSim` against `query` tokens (only for `ExactF32` documents).
    pub fn score_exact(&self, query: &[&[f32]], metric: DistanceMetric) -> Result<f32> {
        match self {
            Self::ExactF32 {
                dim,
                num_tokens,
                flat,
            } => {
                if query.is_empty() || *num_tokens == 0 {
                    return Ok(0.0);
                }
                for q in query {
                    if q.len() != *dim {
                        return Err(Error::InvalidArgument("query token dimension mismatch"));
                    }
                }
                let mut total = 0.0f32;
                for q in query {
                    let mut best = f32::NEG_INFINITY;
                    for d in flat.chunks_exact(*dim) {
                        let sim = exact_pair_similarity(q, d, metric);
                        if sim > best {
                            best = sim;
                        }
                    }
                    total += best;
                }
                Ok(total)
            }
            Self::RaBitQ4 { .. } => Err(Error::InvalidArgument(
                "score_exact requires ExactF32 MultiVectorDoc",
            )),
        }
    }

    /// Evaluates SIMD FastScan32 `RaBitQ4` `MaxSim` against prepared query tokens.
    pub fn score_rabitq4_prepared(
        &self,
        prepared_queries: &[PreparedQuery],
        metric: DistanceMetric,
    ) -> Result<f32> {
        let Self::RaBitQ4 {
            num_tokens,
            blocks,
            metas,
            ..
        } = self
        else {
            return Err(Error::InvalidArgument(
                "score_rabitq4_prepared requires RaBitQ4 MultiVectorDoc",
            ));
        };
        if prepared_queries.is_empty() || *num_tokens == 0 {
            return Ok(0.0);
        }

        let mut total = 0.0f32;
        let mut acc_u32 = [0u32; FASTSCAN_BLOCK_LANES];

        for pq in prepared_queries {
            let mut best = f32::NEG_INFINITY;
            for (block_idx, block) in blocks.iter().enumerate() {
                let start = block_idx * FASTSCAN_BLOCK_LANES;
                let lane_count = (*num_tokens - start).min(FASTSCAN_BLOCK_LANES);
                block.accumulate(&pq.rabitq4_lut, &mut acc_u32);

                for (lane, &acc) in acc_u32[..lane_count].iter().enumerate() {
                    let slot = start + lane;
                    let m = &metas[slot * 16..(slot + 1) * 16];
                    let res_norm_sq = read_f32_le(m, 0);
                    let vec_norm_sq = read_f32_le(m, 4);
                    let scale = read_f32_le(m, 8);
                    let offset = read_f32_le(m, 12);
                    let est_dot = pq.rabitq4_lut.estimate_dot(acc, scale, offset);
                    let sim = match metric {
                        DistanceMetric::Dot => est_dot,
                        DistanceMetric::Cosine => {
                            1.0 - simd::finish_cosine_distance(est_dot, pq.norm_sq, vec_norm_sq)
                        }
                        DistanceMetric::L2 => {
                            -((pq.norm_sq + res_norm_sq - 2.0 * est_dot).max(0.0))
                        }
                    };
                    if sim > best {
                        best = sim;
                    }
                }
            }
            total += best;
        }
        Ok(total)
    }
}

pub(crate) fn validate_tokens(dim: usize, tokens: &[&[f32]]) -> Result<()> {
    if dim == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector dimension must be >= 1",
        ));
    }
    if tokens.is_empty() {
        return Err(Error::InvalidArgument(
            "multi-vector document must contain at least 1 token",
        ));
    }
    for tok in tokens {
        if tok.len() != dim {
            return Err(Error::InvalidArgument(
                "multi-vector token dimension mismatch",
            ));
        }
        if tok.iter().any(|v| !v.is_finite()) {
            return Err(Error::InvalidArgument(
                "multi-vector token contains non-finite value",
            ));
        }
    }
    Ok(())
}
