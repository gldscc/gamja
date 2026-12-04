//! Incremental vector encoding and append operations for [`PostingList`].

#![forbid(unsafe_code)]

use super::super::VectorRecordId;
use super::PostingList;
use crate::{
    Error, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding, Result,
    f16::encode_f16_le,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::{make_quantizer, read_f32_le},
    rabitq4::{binary_code_bytes, pack_binary_sign_code},
    simd,
};

/// Reusable scratch buffers for [`PostingList::append_vector_with_scratch`],
/// avoiding per-vector `RaBitQ4Quantizer` construction and temporary heap allocations.
#[derive(Debug, Clone, Default)]
pub struct PostingListAppendScratch {
    quantizer: Option<RaBitQ4Quantizer>,
    quantizer_dim: usize,
    quantizer_seed: u64,
    residual: Vec<f32>,
    per_vec_code: Vec<u8>,
    rotated_scratch: Vec<f32>,
}

impl PostingListAppendScratch {
    /// Creates an empty [`PostingListAppendScratch`] buffer set.
    pub fn new() -> Self {
        Self::default()
    }

    fn rabitq4_parts(
        &mut self,
        dim: usize,
        rotation_seed: u64,
    ) -> (
        &RaBitQ4Quantizer,
        &mut Vec<f32>,
        &mut Vec<u8>,
        &mut Vec<f32>,
    ) {
        if self.quantizer_dim != dim || self.quantizer_seed != rotation_seed {
            self.quantizer = None;
            self.quantizer_dim = dim;
            self.quantizer_seed = rotation_seed;
        }
        let rq = self
            .quantizer
            .get_or_insert_with(|| RaBitQ4Quantizer::with_seed(dim, rotation_seed));
        (
            rq,
            &mut self.residual,
            &mut self.per_vec_code,
            &mut self.rotated_scratch,
        )
    }
}

impl PostingList {
    /// Appends a vector record to this posting list, encoding residuals for `RaBitQ4`
    /// or direct codes for other quantizers, appending raw rerank bytes, and bumping `self.version`.
    pub fn append_vector(
        &mut self,
        id: VectorRecordId,
        record_version: u64,
        pk_hash: u64,
        vec: &[f32],
    ) -> Result<()> {
        let mut scratch = PostingListAppendScratch::default();
        self.append_vector_with_scratch(id, record_version, pk_hash, vec, &mut scratch)
    }

    /// Appends a vector record to this posting list, reusing `scratch` buffers to avoid
    /// per-vector `RaBitQ4Quantizer` construction and temporary heap allocations.
    pub fn append_vector_with_scratch(
        &mut self,
        id: VectorRecordId,
        record_version: u64,
        pk_hash: u64,
        vec: &[f32],
        scratch: &mut PostingListAppendScratch,
    ) -> Result<()> {
        if vec.len() != self.spec.dim || self.centroid.len() != self.spec.dim {
            return Err(Error::InvalidArgument(
                "posting list append vector dimension mismatch".into(),
            ));
        }

        let slot = self.record_ids.len();
        match self.spec.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                let (rq, residual, per_vec_code, rotated_scratch) =
                    scratch.rabitq4_parts(self.spec.dim, self.spec.rotation_seed);
                let padded_dim = rq.padded_dim();
                residual.resize(self.spec.dim, 0.0);
                for ((r, &x), &c) in residual
                    .iter_mut()
                    .zip(vec.iter())
                    .zip(self.centroid.iter())
                {
                    *r = x - c;
                }
                let vec_norm_sq = simd::dot_f32(vec, vec);
                per_vec_code.resize(rq.code_bytes(), 0);
                let mut meta = [0u8; 16];
                if rotated_scratch.capacity() < padded_dim {
                    rotated_scratch.reserve(padded_dim - rotated_scratch.capacity());
                }
                rq.encode_with_scratch(
                    residual,
                    vec_norm_sq,
                    per_vec_code,
                    &mut meta,
                    rotated_scratch,
                )?;

                let block_idx = slot / FASTSCAN_BLOCK_LANES;
                let lane = slot % FASTSCAN_BLOCK_LANES;
                if lane == 0 {
                    self.packed_fastscan.push(FastScanBlock32::new(padded_dim)?);
                }
                self.packed_fastscan[block_idx].pack_vector(lane, per_vec_code)?;
                self.rabitq4_metas.extend_from_slice(&meta);
                let scale = read_f32_le(&meta, 8);
                let offset = read_f32_le(&meta, 12);
                let bin_stride = binary_code_bytes(padded_dim);
                let bin_start = self.rabitq1_codes.len();
                self.rabitq1_codes.resize(bin_start + bin_stride, 0);
                pack_binary_sign_code(
                    per_vec_code,
                    scale,
                    offset,
                    padded_dim,
                    &mut self.rabitq1_codes[bin_start..],
                );
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                let q = make_quantizer(self.spec.quantizer_kind, self.spec.dim);
                let code_len = q.code_bytes();
                let meta_len = q.meta_bytes();
                let code_start = self.std_codes.len();
                let meta_start = self.std_metas.len();
                self.std_codes.resize(code_start + code_len, 0);
                self.std_metas.resize(meta_start + meta_len, 0);
                if let Err(err) = q.encode(
                    vec,
                    &mut self.std_codes[code_start..],
                    &mut self.std_metas[meta_start..],
                ) {
                    self.std_codes.truncate(code_start);
                    self.std_metas.truncate(meta_start);
                    return Err(err);
                }
            }
        }

        let raw_stride = self.spec.raw_encoding.bytes_per_vec(self.spec.dim);
        let raw_start = self.raw_vecs.len();
        self.raw_vecs.resize(raw_start + raw_stride, 0);
        encode_raw(self.spec.raw_encoding, vec, &mut self.raw_vecs[raw_start..]);

        self.record_ids.push(id);
        self.slot_meta.record_versions.push(record_version);
        self.slot_meta.pk_hashes.push(pk_hash);
        self.version = self.version.saturating_add(1);
        Ok(())
    }
}

pub(crate) fn encode_raw(encoding: RawEncoding, src: &[f32], dst: &mut [u8]) {
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = dst.as_chunks_mut::<4>();
            for (&v, out) in src.iter().zip(chunks.iter_mut()) {
                *out = v.to_le_bytes();
            }
        }
        RawEncoding::Float16 => encode_f16_le(src, dst),
    }
}
