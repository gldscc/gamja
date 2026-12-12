//! Raw vector decoding and `GJSPFR01` serialization accessors for [`PostingList`].

#![forbid(unsafe_code)]

use super::super::codec::{decode_posting_list, encode_posting_list};
use super::PostingList;
use crate::{Error, QuantizerKind, Result, rabitq4::binary_code_bytes};

impl PostingList {
    /// Returns the per-vector byte stride of derived 1-bit sign codes (`0` when not `RaBitQ4`).
    #[inline]
    pub fn binary_code_stride(&self) -> usize {
        if self.spec.quantizer_kind != QuantizerKind::RaBitQ4 || self.packed_fastscan.is_empty() {
            return 0;
        }
        binary_code_bytes(self.packed_fastscan[0].padded_dim())
    }

    /// Decodes the raw rerank vector at `slot` into `out` (`len == self.spec.dim`).
    pub fn extract_raw_f32(&self, slot: usize, out: &mut [f32]) -> Result<()> {
        if slot >= self.len() {
            return Err(Error::InvalidArgument(
                "posting list slot out of bounds".into(),
            ));
        }
        if out.len() != self.spec.dim {
            return Err(Error::InvalidArgument(
                "extract_raw_f32 output dimension mismatch".into(),
            ));
        }
        let encoding = self.spec.raw_encoding;
        let stride = encoding.bytes_per_vec(self.spec.dim);
        let raw = (slot + 1)
            .checked_mul(stride)
            .and_then(|end| self.raw_vecs.get(end - stride..end))
            .ok_or_else(|| Error::corruption("posting list raw vector slot out of bounds"))?;
        encoding.decode_slice_to_f32(raw, out)
    }

    /// Serializes this posting list to `GJSPFR01` bytes with a trailing 32-byte BLAKE3 digest.
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_posting_list(self)
    }

    /// Decodes `GJSPFR01` bytes and verifies the trailing 32-byte BLAKE3 digest fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_posting_list(bytes)
    }
}
