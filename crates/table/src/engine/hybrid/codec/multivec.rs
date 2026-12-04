//! Binary token-matrix codec and compression adapter for multi-vector indexes.

use contracts::table::QuantizationKind;
use model::{
    Error, Result,
    binary::{ByteCursor, Magic},
};
use vector::MultiVectorCompression;

const MV_DOC_MAGIC: &[u8; 6] = &Magic::TableMultivecDoc.as_6();

/// Encodes a document's multi-vector token matrix for 1-hop `\x82ext/mv/` storage.
pub fn encode_mv_doc_tokens(tokens: &[Vec<f32>], expected_dim: usize) -> Result<Vec<u8>> {
    if tokens.is_empty() {
        return Err(Error::InvalidArgument(
            "multi-vector attribute must contain at least 1 token".into(),
        ));
    }
    let num_tokens = u32::try_from(tokens.len())
        .map_err(|_| Error::InvalidArgument("multi-vector token count exceeds u32".into()))?;
    let dim = u16::try_from(expected_dim)
        .map_err(|_| Error::InvalidArgument("multi-vector dimension exceeds u16".into()))?;
    let mut out = Vec::with_capacity(12 + tokens.len() * expected_dim * 4);
    out.extend_from_slice(MV_DOC_MAGIC);
    out.extend_from_slice(&num_tokens.to_le_bytes());
    out.extend_from_slice(&dim.to_le_bytes());
    for tok in tokens {
        if tok.len() != expected_dim {
            return Err(Error::InvalidArgument(
                "multi-vector token dimension mismatches index spec".into(),
            ));
        }
        for &v in tok {
            if !v.is_finite() {
                return Err(Error::InvalidArgument(
                    "multi-vector token contains non-finite value".into(),
                ));
            }
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    Ok(out)
}

/// Decodes a document's multi-vector token matrix from `\x82ext/mv/`.
pub fn decode_mv_doc_tokens(bytes: &[u8]) -> Result<Vec<Vec<f32>>> {
    if bytes.len() < 12 || &bytes[..6] != MV_DOC_MAGIC {
        return Err(Error::corruption("invalid mv extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let num_tokens = cur.read_u32_le()? as usize;
    let dim = cur.read_u16_le()? as usize;
    if num_tokens == 0 || dim == 0 {
        return Err(Error::corruption("empty multi-vector token matrix"));
    }
    let payload_bytes = num_tokens
        .checked_mul(dim)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| Error::corruption("multi-vector byte size overflow"))?;
    let raw = cur.read_slice(payload_bytes)?;
    cur.finish()?;
    let mut tokens = Vec::with_capacity(num_tokens);
    let (chunks, _) = raw.as_chunks::<4>();
    for tok_idx in 0..num_tokens {
        let start = tok_idx * dim;
        let mut vec = Vec::with_capacity(dim);
        for c in &chunks[start..start + dim] {
            let v = f32::from_le_bytes(*c);
            if !v.is_finite() {
                return Err(Error::corruption("non-finite f32 in mv extent"));
            }
            vec.push(v);
        }
        tokens.push(vec);
    }
    Ok(tokens)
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
