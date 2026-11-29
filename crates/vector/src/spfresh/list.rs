//! SPFresh posting list storage layout, incremental append/remove, and codec wrappers.

#![forbid(unsafe_code)]

use std::collections::HashSet;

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
        if vec.len() != self.dim || self.centroid.len() != self.dim {
            return Err(Error::InvalidArgument(
                "posting list append vector dimension mismatch",
            ));
        }

        let slot = self.record_ids.len();
        match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                let (rq, residual, per_vec_code, rotated_scratch) =
                    scratch.rabitq4_parts(self.dim, self.rotation_seed);
                let padded_dim = rq.padded_dim();
                residual.resize(self.dim, 0.0);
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
        let mut raw_vec = vec![0.0f32; self.dim];
        self.extract_raw_f32(slot, &mut raw_vec).ok()?;

        let rec_ver = self.record_versions[slot];
        let pk_hash = self.pk_hashes[slot];
        self.remove_slot_at(slot);
        Some((rec_ver, pk_hash, raw_vec))
    }

    /// Removes the record matching `id` without decoding or allocating its raw vector.
    /// Returns `true` if a matching record was removed.
    pub fn remove_record_discard(&mut self, id: VectorRecordId) -> bool {
        let Some(slot) = self.record_ids.iter().position(|&rid| rid == id) else {
            return false;
        };
        self.remove_slot_at(slot);
        true
    }

    /// Removes all records matching any ID in `ids` in a single `O(D + L)` swap-repack pass
    /// without allocating temporary raw vectors. Returns the number of removed records and
    /// bumps `self.version` once when at least one record is removed.
    pub fn remove_records_batch(&mut self, ids: &[VectorRecordId]) -> usize {
        if ids.is_empty() || self.record_ids.is_empty() {
            return 0;
        }
        if ids.len() == 1 {
            return usize::from(self.remove_record_discard(ids[0]));
        }

        let targets: HashSet<VectorRecordId> = ids.iter().copied().collect();
        let strides = self.payload_strides();
        let is_rabitq4 = self.quantizer_kind == QuantizerKind::RaBitQ4;

        let mut len = self.record_ids.len();
        let mut i = 0;
        let mut removed = 0;

        while i < len {
            if targets.contains(&self.record_ids[i]) {
                while len > i + 1 && targets.contains(&self.record_ids[len - 1]) {
                    len -= 1;
                    removed += 1;
                    if is_rabitq4 {
                        self.clear_fastscan_lane(len);
                    }
                }
                if i == len - 1 {
                    len -= 1;
                    removed += 1;
                    if is_rabitq4 {
                        self.clear_fastscan_lane(len);
                    }
                    break;
                }
                len -= 1;
                removed += 1;
                self.copy_slot(i, len, strides);
                i += 1;
            } else {
                i += 1;
            }
        }

        if removed > 0 {
            self.truncate_slots(len, strides);
            self.version = self.version.saturating_add(1);
        }
        removed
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

    fn remove_slot_at(&mut self, slot: usize) {
        let last = self.record_ids.len() - 1;
        let strides = self.payload_strides();
        if slot != last {
            self.copy_slot(slot, last, strides);
        } else if self.quantizer_kind == QuantizerKind::RaBitQ4 {
            self.clear_fastscan_lane(last);
        }
        self.truncate_slots(last, strides);
        self.version = self.version.saturating_add(1);
    }

    fn payload_strides(&self) -> PayloadStrides {
        let (std_code, std_meta) = match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => (0, 0),
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                let q = make_quantizer(self.quantizer_kind, self.dim);
                (q.code_bytes(), q.meta_bytes())
            }
        };
        PayloadStrides {
            raw: self.raw_encoding.bytes_per_vec(self.dim),
            bin: self.binary_code_stride(),
            std_code,
            std_meta,
        }
    }

    fn copy_slot(&mut self, dst: usize, src: usize, strides: PayloadStrides) {
        self.record_ids[dst] = self.record_ids[src];
        self.record_versions[dst] = self.record_versions[src];
        self.pk_hashes[dst] = self.pk_hashes[src];

        if strides.raw > 0 {
            self.raw_vecs.copy_within(
                src * strides.raw..(src + 1) * strides.raw,
                dst * strides.raw,
            );
        }

        match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                const META_STRIDE: usize = 16;
                self.rabitq4_metas.copy_within(
                    src * META_STRIDE..(src + 1) * META_STRIDE,
                    dst * META_STRIDE,
                );
                if strides.bin > 0 {
                    self.rabitq1_codes.copy_within(
                        src * strides.bin..(src + 1) * strides.bin,
                        dst * strides.bin,
                    );
                }
                self.move_fastscan_lane(dst, src);
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                if strides.std_code > 0 {
                    self.std_codes.copy_within(
                        src * strides.std_code..(src + 1) * strides.std_code,
                        dst * strides.std_code,
                    );
                }
                if strides.std_meta > 0 {
                    self.std_metas.copy_within(
                        src * strides.std_meta..(src + 1) * strides.std_meta,
                        dst * strides.std_meta,
                    );
                }
            }
        }
    }

    fn truncate_slots(&mut self, new_len: usize, strides: PayloadStrides) {
        self.record_ids.truncate(new_len);
        self.record_versions.truncate(new_len);
        self.pk_hashes.truncate(new_len);
        self.raw_vecs.truncate(new_len * strides.raw);

        match self.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                const META_STRIDE: usize = 16;
                self.rabitq4_metas.truncate(new_len * META_STRIDE);
                if strides.bin > 0 {
                    self.rabitq1_codes.truncate(new_len * strides.bin);
                }
                self.packed_fastscan
                    .truncate(new_len.div_ceil(FASTSCAN_BLOCK_LANES));
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                self.std_codes.truncate(new_len * strides.std_code);
                self.std_metas.truncate(new_len * strides.std_meta);
            }
        }
    }

    fn move_fastscan_lane(&mut self, dst: usize, src: usize) {
        if self.packed_fastscan.is_empty() || dst == src {
            return;
        }
        let dst_block = dst / FASTSCAN_BLOCK_LANES;
        let dst_lane = dst % FASTSCAN_BLOCK_LANES;
        let src_block = src / FASTSCAN_BLOCK_LANES;
        let src_lane = src % FASTSCAN_BLOCK_LANES;

        if src_block == dst_block {
            for block in self.packed_fastscan[dst_block].as_blocks_mut() {
                let val = block.0[src_lane];
                block.0[dst_lane] = val;
                block.0[src_lane] = 0;
            }
        } else {
            let (lo, hi) = (dst_block.min(src_block), dst_block.max(src_block));
            let (left, right) = self.packed_fastscan.split_at_mut(hi);
            let (dst_blocks, src_blocks) = if dst_block < src_block {
                (left[lo].as_blocks_mut(), right[0].as_blocks_mut())
            } else {
                (right[0].as_blocks_mut(), left[lo].as_blocks_mut())
            };
            for (d, s) in dst_blocks.iter_mut().zip(src_blocks.iter_mut()) {
                d.0[dst_lane] = s.0[src_lane];
                s.0[src_lane] = 0;
            }
        }
    }

    fn clear_fastscan_lane(&mut self, slot: usize) {
        if self.packed_fastscan.is_empty() {
            return;
        }
        let block_idx = slot / FASTSCAN_BLOCK_LANES;
        let lane = slot % FASTSCAN_BLOCK_LANES;
        for block in self.packed_fastscan[block_idx].as_blocks_mut() {
            block.0[lane] = 0;
        }
    }
}

#[derive(Clone, Copy)]
struct PayloadStrides {
    raw: usize,
    bin: usize,
    std_code: usize,
    std_meta: usize,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct TestRecord {
        id: VectorRecordId,
        version: u64,
        pk_hash: u64,
        vec: Vec<f32>,
    }

    fn build_list_and_records(
        dim: usize,
        qkind: QuantizerKind,
        raw_enc: RawEncoding,
        count: usize,
    ) -> (PostingList, HashMap<VectorRecordId, TestRecord>) {
        let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
        cfg.raw_encoding = raw_enc;
        let centroid: Vec<f32> = (0..dim).map(|d| (d as f32) * 0.05).collect();
        let mut list = PostingList::new(&cfg, 11, 1, centroid);
        let mut records = HashMap::with_capacity(count);
        for i in 0..count {
            let id = 1_000 + i as u64;
            let version = 10 + i as u64;
            let pk_hash = (i as u64).wrapping_mul(0x9E37_79B9);
            let vec: Vec<f32> = (0..dim)
                .map(|d| ((i * 7 + d * 3) as f32 % 17.0) * 0.25 - 1.5)
                .collect();
            list.append_vector(id, version, pk_hash, &vec).unwrap();
            records.insert(
                id,
                TestRecord {
                    id,
                    version,
                    pk_hash,
                    vec,
                },
            );
        }
        (list, records)
    }

    fn assert_list_aligned(list: &PostingList, expected: &HashMap<VectorRecordId, TestRecord>) {
        assert_eq!(list.len(), expected.len());
        assert_eq!(list.record_versions.len(), list.len());
        assert_eq!(list.pk_hashes.len(), list.len());

        let mut cfg = SpfreshConfig::new(list.dim, list.metric, list.quantizer_kind);
        cfg.raw_encoding = list.raw_encoding;
        cfg.rotation_seed = list.rotation_seed;
        let mut reference =
            PostingList::new(&cfg, list.list_id, list.version, list.centroid.clone());

        let mut seen = HashSet::new();
        let mut extracted = vec![0.0f32; list.dim];
        for (slot, &id) in list.record_ids.iter().enumerate() {
            assert!(seen.insert(id), "duplicate id {id}");
            let rec = expected.get(&id).expect("unexpected surviving record id");
            assert_eq!(list.record_versions[slot], rec.version);
            assert_eq!(list.pk_hashes[slot], rec.pk_hash);
            list.extract_raw_f32(slot, &mut extracted).unwrap();
            match list.raw_encoding {
                RawEncoding::Float32 => assert_eq!(extracted, rec.vec),
                RawEncoding::Float16 => {
                    for (&got, &orig) in extracted.iter().zip(&rec.vec) {
                        assert!((got - orig).abs() < 0.02);
                    }
                }
            }
            reference
                .append_vector(rec.id, rec.version, rec.pk_hash, &rec.vec)
                .unwrap();
        }
        assert_eq!(seen.len(), expected.len());

        assert_eq!(list.raw_vecs, reference.raw_vecs);
        assert_eq!(list.rabitq4_metas, reference.rabitq4_metas);
        assert_eq!(list.rabitq1_codes, reference.rabitq1_codes);
        assert_eq!(list.std_codes, reference.std_codes);
        assert_eq!(list.std_metas, reference.std_metas);
        assert_eq!(list.packed_fastscan.len(), reference.packed_fastscan.len());
        for (got_blk, ref_blk) in list
            .packed_fastscan
            .iter()
            .zip(reference.packed_fastscan.iter())
        {
            assert_eq!(got_blk.as_blocks(), ref_blk.as_blocks());
        }

        // Verify GJSPFR01 encode/decode roundtrip preserves exact payload & derived bitplanes.
        let encoded = list.encode().unwrap();
        let decoded = PostingList::decode(&encoded).unwrap();
        assert_eq!(decoded.record_ids, list.record_ids);
        assert_eq!(decoded.rabitq1_codes, list.rabitq1_codes);
        assert_eq!(decoded.raw_vecs, list.raw_vecs);
    }

    #[test]
    fn remove_record_discard_matches_expected_payloads() {
        for qkind in [
            QuantizerKind::RaBitQ4,
            QuantizerKind::Int8Scalar,
            QuantizerKind::Float16,
            QuantizerKind::Float32,
        ] {
            for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
                let (mut list, mut expected) = build_list_and_records(32, qkind, raw_enc, 35);
                let v0 = list.version;
                assert!(!list.remove_record_discard(999_999));
                assert_eq!(list.version, v0);

                for victim in [1_000u64, 1_015, 1_034, 1_033, 1_032] {
                    assert!(list.remove_record_discard(victim));
                    expected.remove(&victim);
                }
                assert!(!list.remove_record_discard(1_000));
                assert_eq!(list.version, v0 + 5);
                assert_list_aligned(&list, &expected);
            }
        }
    }

    #[test]
    fn remove_records_batch_handles_edge_cases_and_aligns_payloads() {
        for qkind in [
            QuantizerKind::RaBitQ4,
            QuantizerKind::Int8Scalar,
            QuantizerKind::Float16,
            QuantizerKind::Float32,
        ] {
            for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
                // 1. Empty list and empty/non-existent batch inputs.
                let (mut empty_list, _) = build_list_and_records(32, qkind, raw_enc, 0);
                let empty_ver = empty_list.version;
                assert_eq!(empty_list.remove_records_batch(&[]), 0);
                assert_eq!(empty_list.remove_records_batch(&[1, 2, 3]), 0);
                assert_eq!(empty_list.version, empty_ver);

                // 2. Multi-block list (70 vectors = 3 FastScan32 blocks).
                let (mut list, mut expected) = build_list_and_records(32, qkind, raw_enc, 70);
                let v0 = list.version;
                assert_eq!(list.remove_records_batch(&[]), 0);
                assert_eq!(list.remove_records_batch(&[888_888, 999_999]), 0);
                assert_eq!(list.version, v0);

                // Single-item batch fast path.
                assert_eq!(list.remove_records_batch(&[1_069]), 1);
                expected.remove(&1_069);
                assert_list_aligned(&list, &expected);

                // Multi-item batch with duplicates, non-existent IDs, head, block boundaries, and tail.
                let batch = vec![
                    1_000, 1_000, // duplicate head
                    1_005, 1_031, 1_032, 1_033, // across block 0 -> 1 boundary
                    1_063, 1_064, 1_067, 1_068, // tail / block 2 boundary
                    777_777, 1_005, // non-existent + repeated
                ];
                let removed = list.remove_records_batch(&batch);
                assert_eq!(removed, 9);
                for id in [
                    1_000, 1_005, 1_031, 1_032, 1_033, 1_063, 1_064, 1_067, 1_068,
                ] {
                    expected.remove(&id);
                }
                assert_list_aligned(&list, &expected);

                // Remove remaining records all at once (with extra non-existent IDs).
                let mut all_remaining: Vec<VectorRecordId> = expected.keys().copied().collect();
                all_remaining.sort_unstable();
                all_remaining.push(555_555);
                let removed_rest = list.remove_records_batch(&all_remaining);
                assert_eq!(removed_rest, expected.len());
                expected.clear();
                assert!(list.is_empty());
                assert!(list.raw_vecs.is_empty());
                assert!(list.packed_fastscan.is_empty());
                assert!(list.rabitq4_metas.is_empty());
                assert!(list.rabitq1_codes.is_empty());
                assert!(list.std_codes.is_empty());
                assert!(list.std_metas.is_empty());
                assert_list_aligned(&list, &expected);
            }
        }
    }

    #[test]
    fn append_vector_with_scratch_matches_append_vector_byte_for_byte() {
        let mut scratch = PostingListAppendScratch::new();
        let configs = [
            (
                7usize,
                0x1111_u64,
                QuantizerKind::RaBitQ4,
                RawEncoding::Float32,
            ),
            (32, 0x2222_u64, QuantizerKind::RaBitQ4, RawEncoding::Float16),
            (64, 0x3333_u64, QuantizerKind::RaBitQ4, RawEncoding::Float32),
            (
                130,
                0x4444_u64,
                QuantizerKind::RaBitQ4,
                RawEncoding::Float16,
            ),
            (
                32,
                0x2222_u64,
                QuantizerKind::Int8Scalar,
                RawEncoding::Float32,
            ),
            (32, 0x2222_u64, QuantizerKind::Float16, RawEncoding::Float16),
            (32, 0x2222_u64, QuantizerKind::Float32, RawEncoding::Float32),
        ];

        for (case_idx, &(dim, seed, qkind, raw_enc)) in configs.iter().enumerate() {
            let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
            cfg.raw_encoding = raw_enc;
            cfg.rotation_seed = seed;

            let centroid: Vec<f32> = (0..dim).map(|d| (d as f32) * 0.03 - 0.5).collect();
            let mut list_ref = PostingList::new(&cfg, 100 + case_idx as u32, 1, centroid.clone());
            let mut list_scratch =
                PostingList::new(&cfg, 100 + case_idx as u32, 1, centroid.clone());

            let count = if qkind == QuantizerKind::RaBitQ4 {
                40
            } else {
                12
            };
            for i in 0..count {
                let id = 5_000 + (case_idx as u64) * 100 + i as u64;
                let ver = 1 + i as u64;
                let pk_hash = id.wrapping_mul(0x9E37_79B9);
                let vec = if i == 0 {
                    // Zero-residual edge case.
                    centroid.clone()
                } else {
                    (0..dim)
                        .map(|d| ((i * 11 + d * 5 + case_idx) as f32 % 19.0) * 0.25 - 2.0)
                        .collect()
                };

                list_ref.append_vector(id, ver, pk_hash, &vec).unwrap();
                list_scratch
                    .append_vector_with_scratch(id, ver, pk_hash, &vec, &mut scratch)
                    .unwrap();
            }

            assert_eq!(list_scratch.version, list_ref.version);
            assert_eq!(list_scratch.record_ids, list_ref.record_ids);
            assert_eq!(list_scratch.record_versions, list_ref.record_versions);
            assert_eq!(list_scratch.pk_hashes, list_ref.pk_hashes);
            assert_eq!(list_scratch.raw_vecs, list_ref.raw_vecs);
            assert_eq!(list_scratch.rabitq4_metas, list_ref.rabitq4_metas);
            assert_eq!(list_scratch.rabitq1_codes, list_ref.rabitq1_codes);
            assert_eq!(list_scratch.std_codes, list_ref.std_codes);
            assert_eq!(list_scratch.std_metas, list_ref.std_metas);
            assert_eq!(
                list_scratch.packed_fastscan.len(),
                list_ref.packed_fastscan.len()
            );
            for (got_blk, ref_blk) in list_scratch
                .packed_fastscan
                .iter()
                .zip(list_ref.packed_fastscan.iter())
            {
                assert_eq!(got_blk.as_blocks(), ref_blk.as_blocks());
            }
            assert_eq!(list_scratch.encode().unwrap(), list_ref.encode().unwrap());

            // Dimension mismatch fails cleanly without mutating the list.
            let bad_vec = vec![0.0f32; dim + 1];
            let prev_len = list_scratch.len();
            assert!(
                list_scratch
                    .append_vector_with_scratch(99_999, 1, 1, &bad_vec, &mut scratch)
                    .is_err()
            );
            assert_eq!(list_scratch.len(), prev_len);
        }
    }
}
