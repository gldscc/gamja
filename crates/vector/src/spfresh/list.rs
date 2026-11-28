//! SPFresh posting list storage layout, incremental append/remove, and codec wrappers.

#![forbid(unsafe_code)]

use super::{
    PostingListId, SpfreshConfig, VectorRecordId,
    codec::{decode_posting_list, encode_posting_list},
};
use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding, Result,
    f16::{decode_f16_le, encode_f16_le},
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::{make_quantizer, read_f32_le},
    rabitq4::{binary_code_bytes, pack_binary_sign_code},
    simd,
};

/// In-memory and serializable SPFresh posting list storing FastScan32 / standard
/// quantized codes alongside raw rerank vectors.
#[derive(Debug, Clone)]
pub struct PostingList {
    pub list_id: PostingListId,
    pub version: u64,
    pub dim: usize,
    pub metric: DistanceMetric,
    pub quantizer_kind: QuantizerKind,
    pub raw_encoding: RawEncoding,
    pub rotation_seed: u64,
    pub centroid: Vec<f32>,
    pub record_ids: Vec<VectorRecordId>,
    pub record_versions: Vec<u64>,
    pub pk_hashes: Vec<u64>,
    pub packed_fastscan: Vec<FastScanBlock32>,
    pub rabitq4_metas: Vec<u8>,
    /// Derived in-memory 1-bit sign codes (`binary_code_bytes(padded_dim)` per slot); not serialized.
    pub rabitq1_codes: Vec<u8>,
    pub std_codes: Vec<u8>,
    pub std_metas: Vec<u8>,
    pub raw_vecs: Vec<u8>,
}

impl PostingList {
    /// Creates an empty posting list for `list_id` with the given `version` and `centroid`.
    ///
    /// # Panics
    /// Panics if `centroid.len() != config.dim`.
    pub fn new(
        config: &SpfreshConfig,
        list_id: PostingListId,
        version: u64,
        centroid: Vec<f32>,
    ) -> Self {
        assert_eq!(
            centroid.len(),
            config.dim,
            "PostingList centroid dimension mismatch"
        );
        Self {
            list_id,
            version,
            dim: config.dim,
            metric: config.metric,
            quantizer_kind: config.quantizer_kind,
            raw_encoding: config.raw_encoding,
            rotation_seed: config.rotation_seed,
            centroid,
            record_ids: Vec::new(),
            record_versions: Vec::new(),
            pk_hashes: Vec::new(),
            packed_fastscan: Vec::new(),
            rabitq4_metas: Vec::new(),
            rabitq1_codes: Vec::new(),
            std_codes: Vec::new(),
            std_metas: Vec::new(),
            raw_vecs: Vec::new(),
        }
    }

    /// Number of vectors currently stored in this posting list.
    #[inline]
    pub fn len(&self) -> usize {
        self.record_ids.len()
    }

    /// Returns `true` if this posting list contains no vectors.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.record_ids.is_empty()
    }

    /// Appends a vector record to this posting list, encoding residuals for `RaBitQ4`
    /// or direct codes for other quantizers, appending raw rerank bytes, and bumping `self.version`.
    pub fn append_vector(
        &mut self,
        id: VectorRecordId,
        record_version: u64,
        pk_hash: u64,
        vec: &[f32],
    ) -> Result<()> {
        if vec.len() != self.dim || self.centroid.len() != self.dim {
            return Err(Error::InvalidArgument(
                "posting list append vector dimension mismatch",
            ));
        }

        let slot = self.record_ids.len();
        match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                let rq = RaBitQ4Quantizer::with_seed(self.dim, self.rotation_seed);
                let padded_dim = rq.padded_dim();
                let mut residual = vec![0.0f32; self.dim];
                for ((r, &x), &c) in residual
                    .iter_mut()
                    .zip(vec.iter())
                    .zip(self.centroid.iter())
                {
                    *r = x - c;
                }
                let vec_norm_sq = simd::dot_f32(vec, vec);
                let mut per_vec_code = vec![0u8; rq.code_bytes()];
                let mut meta = [0u8; 16];
                let mut rotated_scratch = Vec::with_capacity(padded_dim);
                rq.encode_with_scratch(
                    &residual,
                    vec_norm_sq,
                    &mut per_vec_code,
                    &mut meta,
                    &mut rotated_scratch,
                )?;

                let block_idx = slot / FASTSCAN_BLOCK_LANES;
                let lane = slot % FASTSCAN_BLOCK_LANES;
                if lane == 0 {
                    self.packed_fastscan.push(FastScanBlock32::new(padded_dim)?);
                }
                self.packed_fastscan[block_idx].pack_vector(lane, &per_vec_code)?;
                self.rabitq4_metas.extend_from_slice(&meta);
                let scale = read_f32_le(&meta, 8);
                let offset = read_f32_le(&meta, 12);
                let bin_stride = binary_code_bytes(padded_dim);
                let bin_start = self.rabitq1_codes.len();
                self.rabitq1_codes.resize(bin_start + bin_stride, 0);
                pack_binary_sign_code(
                    &per_vec_code,
                    scale,
                    offset,
                    padded_dim,
                    &mut self.rabitq1_codes[bin_start..],
                );
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                let q = make_quantizer(self.quantizer_kind, self.dim);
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

        let raw_stride = self.raw_encoding.bytes_per_vec(self.dim);
        let raw_start = self.raw_vecs.len();
        self.raw_vecs.resize(raw_start + raw_stride, 0);
        encode_raw(self.raw_encoding, vec, &mut self.raw_vecs[raw_start..]);

        self.record_ids.push(id);
        self.record_versions.push(record_version);
        self.pk_hashes.push(pk_hash);
        self.version = self.version.saturating_add(1);
        Ok(())
    }

    /// Removes the record matching `id`, swap-repacking compressed codes so `FastScanBlock32`
    /// remains contiguous and valid. Returns `(record_version, pk_hash, raw_f32)` if found.
    pub fn remove_record(&mut self, id: VectorRecordId) -> Option<(u64, u64, Vec<f32>)> {
        let slot = self.record_ids.iter().position(|&rid| rid == id)?;
        let last = self.record_ids.len() - 1;
        let mut raw_vec = vec![0.0f32; self.dim];
        self.extract_raw_f32(slot, &mut raw_vec).ok()?;

        let rec_ver = self.record_versions[slot];
        let pk_hash = self.pk_hashes[slot];

        self.record_ids.swap_remove(slot);
        self.record_versions.swap_remove(slot);
        self.pk_hashes.swap_remove(slot);

        let raw_stride = self.raw_encoding.bytes_per_vec(self.dim);
        if slot != last {
            self.raw_vecs.copy_within(
                last * raw_stride..(last + 1) * raw_stride,
                slot * raw_stride,
            );
        }
        self.raw_vecs.truncate(last * raw_stride);

        match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                const META_STRIDE: usize = 16;
                if slot != last {
                    self.rabitq4_metas.copy_within(
                        last * META_STRIDE..(last + 1) * META_STRIDE,
                        slot * META_STRIDE,
                    );
                }
                self.rabitq4_metas.truncate(last * META_STRIDE);

                let bin_stride = self.binary_code_stride();
                if bin_stride > 0 {
                    if slot != last {
                        self.rabitq1_codes.copy_within(
                            last * bin_stride..(last + 1) * bin_stride,
                            slot * bin_stride,
                        );
                    }
                    self.rabitq1_codes.truncate(last * bin_stride);
                }

                self.swap_fastscan_lane(slot, last);
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                let q = make_quantizer(self.quantizer_kind, self.dim);
                let code_stride = q.code_bytes();
                let meta_stride = q.meta_bytes();
                if slot != last {
                    if code_stride > 0 {
                        self.std_codes.copy_within(
                            last * code_stride..(last + 1) * code_stride,
                            slot * code_stride,
                        );
                    }
                    if meta_stride > 0 {
                        self.std_metas.copy_within(
                            last * meta_stride..(last + 1) * meta_stride,
                            slot * meta_stride,
                        );
                    }
                }
                self.std_codes.truncate(last * code_stride);
                self.std_metas.truncate(last * meta_stride);
            }
        }

        self.version = self.version.saturating_add(1);
        Some((rec_ver, pk_hash, raw_vec))
    }

    /// Returns the per-vector byte stride of derived 1-bit sign codes (`0` when not `RaBitQ4`).
    #[inline]
    pub fn binary_code_stride(&self) -> usize {
        if self.quantizer_kind != QuantizerKind::RaBitQ4 || self.packed_fastscan.is_empty() {
            return 0;
        }
        binary_code_bytes(self.packed_fastscan[0].padded_dim())
    }

    /// Decodes the raw rerank vector at `slot` into `out` (`len == self.dim`).
    pub fn extract_raw_f32(&self, slot: usize, out: &mut [f32]) -> Result<()> {
        if slot >= self.len() {
            return Err(Error::InvalidArgument("posting list slot out of bounds"));
        }
        if out.len() != self.dim {
            return Err(Error::InvalidArgument(
                "extract_raw_f32 output dimension mismatch",
            ));
        }
        let raw_stride = self.raw_encoding.bytes_per_vec(self.dim);
        let raw_slice = &self.raw_vecs[slot * raw_stride..(slot + 1) * raw_stride];
        decode_raw_to_f32(self.raw_encoding, raw_slice, out);
        Ok(())
    }

    /// Serializes this posting list to `GJSPFR01` bytes with a trailing 32-byte BLAKE3 digest.
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_posting_list(self)
    }

    /// Decodes `GJSPFR01` bytes and verifies the trailing 32-byte BLAKE3 digest fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_posting_list(bytes)
    }

    fn swap_fastscan_lane(&mut self, slot: usize, last: usize) {
        if self.packed_fastscan.is_empty() {
            return;
        }
        let dst_block = slot / FASTSCAN_BLOCK_LANES;
        let dst_lane = slot % FASTSCAN_BLOCK_LANES;
        let src_block = last / FASTSCAN_BLOCK_LANES;
        let src_lane = last % FASTSCAN_BLOCK_LANES;

        if slot != last {
            if src_block == dst_block {
                for block in self.packed_fastscan[dst_block].as_blocks_mut() {
                    let val = block.0[src_lane];
                    block.0[dst_lane] = val;
                    block.0[src_lane] = 0;
                }
            } else {
                let (left, right) = self.packed_fastscan.split_at_mut(src_block);
                let dst_blocks = left[dst_block].as_blocks_mut();
                let src_blocks = right[0].as_blocks_mut();
                for (dst, src) in dst_blocks.iter_mut().zip(src_blocks.iter_mut()) {
                    dst.0[dst_lane] = src.0[src_lane];
                    src.0[src_lane] = 0;
                }
            }
        } else {
            for block in self.packed_fastscan[src_block].as_blocks_mut() {
                block.0[src_lane] = 0;
            }
        }

        if src_lane == 0 {
            self.packed_fastscan.pop();
        }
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

pub(crate) fn decode_raw_to_f32(encoding: RawEncoding, raw: &[u8], out: &mut [f32]) {
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = raw.as_chunks::<4>();
            for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                *dst = f32::from_le_bytes(*src);
            }
        }
        RawEncoding::Float16 => decode_f16_le(raw, out),
    }
}
