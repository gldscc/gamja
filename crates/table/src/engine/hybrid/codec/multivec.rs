//! Binary token-matrix codec and compression adapter for multi-vector indexes.

use contracts::table::QuantizationKind;
use model::{
    Error, Result,
    binary::{ByteCursor, Magic},
};
use std::slice::ChunksExact;
use vector::MultiVectorCompression;

const MV_DOC_MAGIC: &[u8; 6] = &Magic::TableMultivecDoc.as_6();

/// Contiguous Structure-of-Arrays token matrix storing `num_tokens * dim` floats in one `Vec<f32>`.
#[derive(Clone, Debug, PartialEq)]
pub struct FlatMultiVec {
    dim: usize,
    data: Vec<f32>,
}

impl FlatMultiVec {
    /// Constructs a [`FlatMultiVec`], enforcing `dim == 0` iff `data.is_empty()` and `data.len() % dim == 0`.
    pub fn new(dim: usize, data: Vec<f32>) -> Result<Self> {
        if dim == 0 {
            if !data.is_empty() {
                return Err(Error::InvalidArgument(
                    "flat multi-vector with dim=0 must have empty data".into(),
                ));
            }
            return Ok(Self { dim, data });
        }
        if data.is_empty() {
            return Err(Error::InvalidArgument(
                "flat multi-vector with non-zero dim must have non-empty data".into(),
            ));
        }
        if !data.len().is_multiple_of(dim) {
            return Err(Error::InvalidArgument(
                "flat multi-vector data length must be a multiple of dim".into(),
            ));
        }
        Ok(Self { dim, data })
    }

    /// Embedding dimensionality of each token vector (`0` when empty).
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Number of token vectors stored in this matrix.
    #[inline]
    pub fn num_tokens(&self) -> usize {
        self.data.len().checked_div(self.dim).unwrap_or(0)
    }

    /// Returns `true` when this matrix contains zero tokens.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the underlying contiguous token float buffer.
    #[inline]
    pub fn as_slice(&self) -> &[f32] {
        &self.data
    }

    /// Iterates over each token as a contiguous `&[f32]` slice without panicking when `dim == 0`.
    #[inline]
    pub fn tokens(&self) -> ChunksExact<'_, f32> {
        // `dim == 0` guarantees `data.is_empty()`, so `chunks_exact(1)` safely yields zero items.
        self.data.chunks_exact(self.dim.max(1))
    }

    /// Returns the `idx`-th token vector slice, or `None` if out of bounds or empty.
    #[inline]
    pub fn token(&self, idx: usize) -> Option<&[f32]> {
        if self.dim == 0 {
            return None;
        }
        let start = idx.checked_mul(self.dim)?;
        let end = start.checked_add(self.dim)?;
        self.data.get(start..end)
    }
}

fn init_mv_doc_buf(num_tokens: usize, expected_dim: usize) -> Result<Vec<u8>> {
    if num_tokens == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector attribute must contain at least 1 token".into(),
        ));
    }
    if expected_dim == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector dimension must be >= 1".into(),
        ));
    }
    let num_tokens_u32 = u32::try_from(num_tokens)
        .map_err(|_| Error::InvalidArgument("multi-vector token count exceeds u32".into()))?;
    let dim_u16 = u16::try_from(expected_dim)
        .map_err(|_| Error::InvalidArgument("multi-vector dimension exceeds u16".into()))?;
    let payload_bytes = num_tokens
        .checked_mul(expected_dim)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| Error::InvalidArgument("multi-vector byte size overflow".into()))?;
    let mut out = Vec::with_capacity(12 + payload_bytes);
    out.extend_from_slice(MV_DOC_MAGIC);
    out.extend_from_slice(&num_tokens_u32.to_le_bytes());
    out.extend_from_slice(&dim_u16.to_le_bytes());
    Ok(out)
}

fn push_checked_f32s(out: &mut Vec<u8>, values: &[f32]) -> Result<()> {
    for &v in values {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "multi-vector token contains non-finite value".into(),
            ));
        }
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(())
}

/// Encodes a document's multi-vector token matrix for `\x82tbl/<table_id_be>/mv/` storage.
pub fn encode_mv_doc_tokens<T: AsRef<[f32]>>(tokens: &[T], expected_dim: usize) -> Result<Vec<u8>> {
    let mut out = init_mv_doc_buf(tokens.len(), expected_dim)?;
    for tok in tokens {
        let slice = tok.as_ref();
        if slice.len() != expected_dim {
            return Err(Error::InvalidArgument(
                "multi-vector token dimension mismatches index spec".into(),
            ));
        }
        push_checked_f32s(&mut out, slice)?;
    }
    Ok(out)
}

/// Encodes a contiguous [`FlatMultiVec`] token matrix for `\x82tbl/<table_id_be>/mv/` storage.
pub fn encode_mv_doc_flat(tokens: &FlatMultiVec) -> Result<Vec<u8>> {
    let mut out = init_mv_doc_buf(tokens.num_tokens(), tokens.dim())?;
    push_checked_f32s(&mut out, tokens.as_slice())?;
    Ok(out)
}

/// Decodes a document's multi-vector token matrix from `\x82tbl/<table_id_be>/mv/` into a single contiguous [`FlatMultiVec`].
pub fn decode_mv_doc_tokens(bytes: &[u8]) -> Result<FlatMultiVec> {
    if bytes.len() < 12 || &bytes[..6] != MV_DOC_MAGIC {
        return Err(Error::corruption("invalid mv extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let num_tokens = cur.read_u32_le()? as usize;
    let dim = cur.read_u16_le()? as usize;
    if num_tokens == 0 || dim == 0 {
        return Err(Error::corruption("empty multi-vector token matrix"));
    }
    let total_floats = num_tokens
        .checked_mul(dim)
        .ok_or_else(|| Error::corruption("multi-vector byte size overflow"))?;
    let payload_bytes = total_floats
        .checked_mul(4)
        .ok_or_else(|| Error::corruption("multi-vector byte size overflow"))?;
    let raw = cur.read_slice(payload_bytes)?;
    cur.finish()?;
    let mut data = Vec::with_capacity(total_floats);
    let (chunks, _) = raw.as_chunks::<4>();
    for c in chunks {
        let v = f32::from_le_bytes(*c);
        if !v.is_finite() {
            return Err(Error::corruption("non-finite f32 in mv extent"));
        }
        data.push(v);
    }
    FlatMultiVec::new(dim, data)
}

/// Converts contracts `QuantizationKind` into `vector::MultiVectorCompression`.
pub const fn to_mv_compression(q: QuantizationKind) -> MultiVectorCompression {
    match q {
        QuantizationKind::RaBitQ4 => MultiVectorCompression::RaBitQ4,
        QuantizationKind::Float32 | QuantizationKind::Float16 | QuantizationKind::Int8Scalar => {
            MultiVectorCompression::ExactF32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vector::{DistanceMetric, MultiVectorIndex, max_sim_metric_exact};

    #[test]
    fn flat_multivec_invariants_and_zero_dim_safety() -> Result<()> {
        let empty = FlatMultiVec::new(0, vec![])?;
        assert!(empty.is_empty());
        assert_eq!(empty.dim(), 0);
        assert_eq!(empty.num_tokens(), 0);
        assert!(empty.as_slice().is_empty());
        assert_eq!(empty.tokens().count(), 0);
        assert_eq!(empty.token(0), None);

        assert!(matches!(
            FlatMultiVec::new(0, vec![1.0]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            FlatMultiVec::new(4, vec![]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            FlatMultiVec::new(4, vec![1.0, 2.0, 3.0]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            FlatMultiVec::new(4, vec![1.0, 2.0, 3.0, 4.0, 5.0]),
            Err(Error::InvalidArgument(_))
        ));

        let mv = FlatMultiVec::new(3, vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0])?;
        assert!(!mv.is_empty());
        assert_eq!(mv.dim(), 3);
        assert_eq!(mv.num_tokens(), 2);
        assert_eq!(mv.as_slice(), &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0]);
        assert_eq!(mv.token(0), Some(&[1.0, 2.0, 3.0][..]));
        assert_eq!(mv.token(1), Some(&[4.0, 5.0, 6.0][..]));
        assert_eq!(mv.token(2), None);
        assert_eq!(mv.token(usize::MAX), None);
        assert_eq!(
            mv.tokens().collect::<Vec<_>>(),
            vec![&[1.0, 2.0, 3.0][..], &[4.0, 5.0, 6.0][..]]
        );
        Ok(())
    }

    #[test]
    fn multivec_binary_codec_contract_and_corruption_rejections() -> Result<()> {
        let sample = FlatMultiVec::new(
            4,
            vec![
                0.25, -0.5, 1.0, 0.0, // token 0
                -1.5, 2.0, 0.75, 0.125, // token 1
                0.0, 0.0, -0.25, 3.5, // token 2
            ],
        )?;
        model::binary::assert_unchecksummed_codec_contract(
            &sample,
            Magic::TableMultivecDoc,
            encode_mv_doc_flat,
            decode_mv_doc_tokens,
        );
        model::binary::assert_rejects_legacy_json(decode_mv_doc_tokens);

        let vec_tokens: Vec<Vec<f32>> = sample.tokens().map(|t| t.to_vec()).collect();
        let encoded_vecs = encode_mv_doc_tokens(&vec_tokens, 4)?;
        let encoded_flat = encode_mv_doc_flat(&sample)?;
        assert_eq!(encoded_vecs, encoded_flat);
        assert_eq!(decode_mv_doc_tokens(&encoded_vecs)?, sample);

        // Zero count or zero dim in header must fail closed as corruption.
        let mut zero_tokens = encoded_flat.clone();
        zero_tokens[6..10].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            decode_mv_doc_tokens(&zero_tokens),
            Err(Error::Corruption(_))
        ));
        let mut zero_dim = encoded_flat.clone();
        zero_dim[10..12].copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            decode_mv_doc_tokens(&zero_dim),
            Err(Error::Corruption(_))
        ));

        // Overflowing header multiplication must fail closed as corruption.
        let mut overflow = encoded_flat.clone();
        overflow[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
        overflow[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            decode_mv_doc_tokens(&overflow),
            Err(Error::Corruption(_))
        ));

        // Non-finite f32 in payload must fail closed as corruption.
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_payload = encoded_flat.clone();
            bad_payload[12..16].copy_from_slice(&bad.to_le_bytes());
            assert!(matches!(
                decode_mv_doc_tokens(&bad_payload),
                Err(Error::Corruption(_))
            ));
        }

        // Encoder validation errors.
        let empty = FlatMultiVec::new(0, vec![])?;
        assert!(matches!(
            encode_mv_doc_flat(&empty),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            encode_mv_doc_tokens::<Vec<f32>>(&[], 4),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            encode_mv_doc_tokens(&[vec![1.0, 2.0]], 0),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            encode_mv_doc_tokens(&[vec![1.0, 2.0]], 4),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            encode_mv_doc_tokens(&[vec![f32::NAN, 1.0]], 2),
            Err(Error::InvalidArgument(_))
        ));
        let bad_flat = FlatMultiVec::new(2, vec![f32::INFINITY, 1.0])?;
        assert!(matches!(
            encode_mv_doc_flat(&bad_flat),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[test]
    fn flat_multivec_maxsim_bit_for_bit_ranking_equivalence() -> Result<()> {
        let dim = 4;
        let docs_vecs: Vec<(u64, Vec<Vec<f32>>)> = vec![
            (
                10,
                vec![
                    vec![0.9, 0.1, 0.0, 0.0],
                    vec![0.0, 0.8, 0.2, 0.0],
                    vec![0.1, 0.0, 0.7, 0.3],
                ],
            ),
            (20, vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]]),
            (
                30,
                vec![
                    vec![0.2, 0.3, 0.5, 0.1],
                    vec![-0.4, 0.6, 0.2, 0.8],
                    vec![0.3, 0.3, 0.3, 0.3],
                ],
            ),
            (40, vec![vec![0.0, 0.0, 0.0, 1.0]]),
        ];
        let queries = [
            vec![1.0, 0.0, 0.0, 0.0],
            vec![0.0, 0.9, 0.1, 0.0],
            vec![0.0, 0.0, 0.5, 0.5],
        ];
        let q_refs: Vec<&[f32]> = queries.iter().map(Vec::as_slice).collect();

        for metric in [
            DistanceMetric::Dot,
            DistanceMetric::Cosine,
            DistanceMetric::L2,
        ] {
            let mut ref_idx =
                MultiVectorIndex::with_metric(dim, MultiVectorCompression::ExactF32, metric)?;
            let mut flat_idx =
                MultiVectorIndex::with_metric(dim, MultiVectorCompression::ExactF32, metric)?;

            for (doc_id, vecs) in &docs_vecs {
                ref_idx.upsert_doc_vecs(*doc_id, vecs)?;
                let encoded = encode_mv_doc_tokens(vecs, dim)?;
                let flat = decode_mv_doc_tokens(&encoded)?;
                let flat_refs: Vec<&[f32]> = flat.tokens().collect();
                flat_idx.upsert_doc(*doc_id, &flat_refs)?;

                // Also verify direct max_sim_metric_exact bit-for-bit equality.
                let vec_refs: Vec<&[f32]> = vecs.iter().map(Vec::as_slice).collect();
                let s_ref = max_sim_metric_exact(&q_refs, &vec_refs, metric)?;
                let s_flat = max_sim_metric_exact(&q_refs, &flat_refs, metric)?;
                assert_eq!(s_ref.to_bits(), s_flat.to_bits());
            }

            let ref_hits = ref_idx.search(&q_refs, docs_vecs.len(), None)?;
            let flat_hits = flat_idx.search(&q_refs, docs_vecs.len(), None)?;
            assert_eq!(ref_hits.len(), flat_hits.len());
            for (r, f) in ref_hits.iter().zip(flat_hits.iter()) {
                assert_eq!(r.0, f.0);
                assert_eq!(r.1.to_bits(), f.1.to_bits());
            }
        }
        Ok(())
    }
}
