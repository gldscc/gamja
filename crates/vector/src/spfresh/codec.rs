//! Binary codecs with fail-closed BLAKE3 integrity verification for SPFresh
//! [`CentroidDirectory`] (`GJSPCD01`) and [`PostingList`] (`GJSPFR01`).

#![forbid(unsafe_code)]

use std::collections::HashSet;

use super::{
    CentroidDirectory, DIRECTORY_MAGIC, DirEntry, POSTING_MAGIC, PostingListId, SpfreshConfig,
    list::PostingList,
};
use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::{make_quantizer, read_f32_le},
    rabitq4::{binary_code_bytes, pack_binary_sign_code_from_blocks},
};

const FORMAT_VERSION: u32 = 1;
const BLAKE3_LEN: usize = 32;

// Directory header: magic(8) + ver(4) + max(4) + min(4) + kneigh(4) + dim(4)
//   + metric(1) + qkind(1) + raw(1) + pad(1) + seed(8) + next_id(4) + global_ver(8) + count(4) = 56 bytes
const DIR_HEADER_LEN: usize = 56;
// Posting header: magic(8) + ver(4) + list_id(4) + list_ver(8) + dim(4)
//   + metric(1) + qkind(1) + raw(1) + pad(1) + seed(8) + count(4) = 44 bytes
const POSTING_HEADER_LEN: usize = 44;

impl CentroidDirectory {
    /// Encodes the directory into `GJSPCD01` bytes with a trailing 32-byte BLAKE3 checksum.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.config.validate()?;
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| Error::InvalidArgument("directory entry count exceeds u32::MAX"))?;
        for entry in &self.entries {
            if entry.centroid.len() != self.config.dim {
                return Err(Error::InvalidArgument(
                    "directory entry centroid dimension mismatch",
                ));
            }
        }

        let entry_bytes = 4usize
            .checked_add(8)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(self.config.dim.checked_mul(4)?))
            .ok_or(Error::InvalidArgument("directory entry size overflow"))?;
        let body_len = DIR_HEADER_LEN
            .checked_add(
                self.entries
                    .len()
                    .checked_mul(entry_bytes)
                    .ok_or(Error::InvalidArgument("directory byte size overflow"))?,
            )
            .ok_or(Error::InvalidArgument("directory byte size overflow"))?;
        let mut out = Vec::with_capacity(body_len + BLAKE3_LEN);

        out.extend_from_slice(&DIRECTORY_MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.config.max_list_size as u32).to_le_bytes());
        out.extend_from_slice(&(self.config.min_list_size as u32).to_le_bytes());
        out.extend_from_slice(&(self.config.k_neighbors as u32).to_le_bytes());
        out.extend_from_slice(&(self.config.dim as u32).to_le_bytes());
        out.push(self.config.metric as u8);
        out.push(self.config.quantizer_kind as u8);
        out.push(self.config.raw_encoding as u8);
        out.push(0);
        out.extend_from_slice(&self.config.rotation_seed.to_le_bytes());
        out.extend_from_slice(&self.next_list_id.to_le_bytes());
        out.extend_from_slice(&self.global_version.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());

        for entry in &self.entries {
            out.extend_from_slice(&entry.list_id.to_le_bytes());
            out.extend_from_slice(&entry.version.to_le_bytes());
            out.extend_from_slice(&entry.count.to_le_bytes());
            write_f32_slice(&entry.centroid, &mut out);
        }

        append_blake3_trailer(&mut out);
        Ok(out)
    }

    /// Decodes a `GJSPCD01` directory and verifies its 32-byte BLAKE3 checksum fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let payload = verify_magic_and_trailer(bytes, &DIRECTORY_MAGIC, DIR_HEADER_LEN)?;
        let mut cur = ByteCursor::new(payload);

        cur.skip(8)?; // magic already checked
        let version = cur.read_u32()?;
        if version != FORMAT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported SPFresh directory format version {version}"
            )));
        }
        let max_list_size = cur.read_u32()? as usize;
        let min_list_size = cur.read_u32()? as usize;
        let k_neighbors = cur.read_u32()? as usize;
        let dim = cur.read_u32()? as usize;
        let metric = DistanceMetric::from_u8(cur.read_u8()?)?;
        let quantizer_kind = QuantizerKind::from_u8(cur.read_u8()?)?;
        let raw_encoding = RawEncoding::from_u8(cur.read_u8()?)?;
        let reserved = cur.read_u8()?;
        if reserved != 0 {
            return Err(Error::Corruption(
                "non-zero reserved byte in SPFresh directory".into(),
            ));
        }
        let rotation_seed = cur.read_u64()?;
        let next_list_id = cur.read_u32()?;
        let global_version = cur.read_u64()?;
        let entry_count = cur.read_u32()? as usize;

        let config = SpfreshConfig {
            max_list_size,
            min_list_size,
            k_neighbors,
            dim,
            metric,
            quantizer_kind,
            raw_encoding,
            rotation_seed,
        };
        config
            .validate()
            .map_err(|e| Error::Corruption(format!("invalid directory config: {e}")))?;

        let centroid_bytes = dim
            .checked_mul(4)
            .ok_or_else(|| Error::Corruption("centroid byte length overflow".into()))?;
        let per_entry = 16usize
            .checked_add(centroid_bytes)
            .ok_or_else(|| Error::Corruption("directory entry byte length overflow".into()))?;
        let expected_rem = entry_count
            .checked_mul(per_entry)
            .ok_or_else(|| Error::Corruption("directory entries length overflow".into()))?;
        if cur.remaining() != expected_rem {
            return Err(Error::Corruption(format!(
                "SPFresh directory length mismatch: expected {expected_rem} entry bytes, got {}",
                cur.remaining()
            )));
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut seen_ids = HashSet::with_capacity(entry_count);
        for _ in 0..entry_count {
            let list_id = cur.read_u32()?;
            if !seen_ids.insert(list_id) {
                return Err(Error::Corruption(format!(
                    "duplicate list_id {list_id} in SPFresh directory"
                )));
            }
            let entry_version = cur.read_u64()?;
            let count = cur.read_u32()?;
            let centroid = cur.read_f32_vec(dim)?;
            entries.push(DirEntry {
                list_id,
                version: entry_version,
                count,
                centroid,
            });
        }

        Ok(Self {
            config,
            next_list_id,
            global_version,
            entries,
        })
    }
}

pub(crate) fn encode_posting_list(list: &PostingList) -> Result<Vec<u8>> {
    if list.dim == 0 || list.dim > u32::MAX as usize {
        return Err(Error::InvalidArgument(
            "posting list dimension must be in 1..=u32::MAX",
        ));
    }
    if list.centroid.len() != list.dim {
        return Err(Error::InvalidArgument(
            "posting list centroid dimension mismatch",
        ));
    }
    let count = list.record_ids.len();
    let count_u32 = u32::try_from(count)
        .map_err(|_| Error::InvalidArgument("posting list count exceeds u32::MAX"))?;
    if list.record_versions.len() != count || list.pk_hashes.len() != count {
        return Err(Error::InvalidArgument(
            "posting list metadata array length mismatch",
        ));
    }
    let raw_stride = list.raw_encoding.bytes_per_vec(list.dim);
    if list.raw_vecs.len() != count * raw_stride {
        return Err(Error::InvalidArgument(
            "posting list raw_vecs length mismatch",
        ));
    }

    let (block_bytes, expected_blocks) = validate_posting_code_lengths(list, count)?;

    let body_len = POSTING_HEADER_LEN
        + list.dim * 4
        + count * 24
        + expected_blocks * block_bytes
        + list.rabitq4_metas.len()
        + list.std_codes.len()
        + list.std_metas.len()
        + list.raw_vecs.len();
    let mut out = Vec::with_capacity(body_len + BLAKE3_LEN);

    out.extend_from_slice(&POSTING_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&list.list_id.to_le_bytes());
    out.extend_from_slice(&list.version.to_le_bytes());
    out.extend_from_slice(&(list.dim as u32).to_le_bytes());
    out.push(list.metric as u8);
    out.push(list.quantizer_kind as u8);
    out.push(list.raw_encoding as u8);
    out.push(0);
    out.extend_from_slice(&list.rotation_seed.to_le_bytes());
    out.extend_from_slice(&count_u32.to_le_bytes());

    write_f32_slice(&list.centroid, &mut out);
    for &id in &list.record_ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    for &ver in &list.record_versions {
        out.extend_from_slice(&ver.to_le_bytes());
    }
    for &pk in &list.pk_hashes {
        out.extend_from_slice(&pk.to_le_bytes());
    }
    for block in &list.packed_fastscan {
        block.write_bytes_to(&mut out);
    }
    out.extend_from_slice(&list.rabitq4_metas);
    out.extend_from_slice(&list.std_codes);
    out.extend_from_slice(&list.std_metas);
    out.extend_from_slice(&list.raw_vecs);

    append_blake3_trailer(&mut out);
    Ok(out)
}

pub(crate) fn decode_posting_list(bytes: &[u8]) -> Result<PostingList> {
    let payload = verify_magic_and_trailer(bytes, &POSTING_MAGIC, POSTING_HEADER_LEN)?;
    let mut cur = ByteCursor::new(payload);

    cur.skip(8)?; // magic already checked
    let version = cur.read_u32()?;
    if version != FORMAT_VERSION {
        return Err(Error::Corruption(format!(
            "unsupported SPFresh posting format version {version}"
        )));
    }
    let list_id: PostingListId = cur.read_u32()?;
    let list_version = cur.read_u64()?;
    let dim = cur.read_u32()? as usize;
    if dim == 0 {
        return Err(Error::Corruption(
            "posting list dimension cannot be zero".into(),
        ));
    }
    let metric = DistanceMetric::from_u8(cur.read_u8()?)?;
    let quantizer_kind = QuantizerKind::from_u8(cur.read_u8()?)?;
    let raw_encoding = RawEncoding::from_u8(cur.read_u8()?)?;
    let reserved = cur.read_u8()?;
    if reserved != 0 {
        return Err(Error::Corruption(
            "non-zero reserved byte in SPFresh posting".into(),
        ));
    }
    let rotation_seed = cur.read_u64()?;
    let count = cur.read_u32()? as usize;

    let centroid_bytes = dim
        .checked_mul(4)
        .ok_or_else(|| Error::Corruption("posting centroid length overflow".into()))?;
    let ids_bytes = count
        .checked_mul(8)
        .ok_or_else(|| Error::Corruption("posting ids length overflow".into()))?;
    let raw_bytes = count
        .checked_mul(raw_encoding.bytes_per_vec(dim))
        .ok_or_else(|| Error::Corruption("posting raw_vecs length overflow".into()))?;

    let (padded_dim, block_bytes, block_count, rq_meta_bytes, std_code_bytes, std_meta_bytes) =
        expected_code_section_sizes(quantizer_kind, dim, rotation_seed, count)?;

    let fastscan_bytes = block_count
        .checked_mul(block_bytes)
        .ok_or_else(|| Error::Corruption("posting fastscan length overflow".into()))?;

    let expected_rem =
        centroid_bytes
            .checked_add(ids_bytes.checked_mul(3).ok_or_else(|| {
                Error::Corruption("posting record metadata length overflow".into())
            })?)
            .and_then(|v| v.checked_add(fastscan_bytes))
            .and_then(|v| v.checked_add(rq_meta_bytes))
            .and_then(|v| v.checked_add(std_code_bytes))
            .and_then(|v| v.checked_add(std_meta_bytes))
            .and_then(|v| v.checked_add(raw_bytes))
            .ok_or_else(|| Error::Corruption("posting total length overflow".into()))?;

    if cur.remaining() != expected_rem {
        return Err(Error::Corruption(format!(
            "SPFresh posting length mismatch: expected {expected_rem} body bytes, got {}",
            cur.remaining()
        )));
    }

    let centroid = cur.read_f32_vec(dim)?;
    let record_ids = cur.read_u64_vec(count)?;
    let record_versions = cur.read_u64_vec(count)?;
    let pk_hashes = cur.read_u64_vec(count)?;

    let mut packed_fastscan = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let slice = cur.read_bytes(block_bytes)?;
        let mut block = FastScanBlock32::new(padded_dim)?;
        block.copy_from_bytes(slice)?;
        packed_fastscan.push(block);
    }

    let rabitq4_metas = cur.read_bytes(rq_meta_bytes)?.to_vec();
    let std_codes = cur.read_bytes(std_code_bytes)?.to_vec();
    let std_metas = cur.read_bytes(std_meta_bytes)?.to_vec();
    let raw_vecs = cur.read_bytes(raw_bytes)?.to_vec();

    let mut rabitq1_codes = Vec::new();
    if quantizer_kind == QuantizerKind::RaBitQ4 && count > 0 {
        let bin_stride = binary_code_bytes(padded_dim);
        rabitq1_codes.resize(count * bin_stride, 0);
        for slot in 0..count {
            let block_idx = slot / FASTSCAN_BLOCK_LANES;
            let lane = slot % FASTSCAN_BLOCK_LANES;
            let meta = &rabitq4_metas[slot * 16..(slot + 1) * 16];
            let scale = read_f32_le(meta, 8);
            let offset = read_f32_le(meta, 12);
            pack_binary_sign_code_from_blocks(
                packed_fastscan[block_idx].as_blocks(),
                lane,
                scale,
                offset,
                &mut rabitq1_codes[slot * bin_stride..(slot + 1) * bin_stride],
            );
        }
    }

    Ok(PostingList {
        list_id,
        version: list_version,
        dim,
        metric,
        quantizer_kind,
        raw_encoding,
        rotation_seed,
        centroid,
        record_ids,
        record_versions,
        pk_hashes,
        packed_fastscan,
        rabitq4_metas,
        rabitq1_codes,
        std_codes,
        std_metas,
        raw_vecs,
    })
}

fn validate_posting_code_lengths(list: &PostingList, count: usize) -> Result<(usize, usize)> {
    match list.quantizer_kind {
        QuantizerKind::RaBitQ4 => {
            let rq = RaBitQ4Quantizer::with_seed(list.dim, list.rotation_seed);
            let padded_dim = rq.padded_dim();
            let block_bytes = FastScanBlock32::block_bytes(padded_dim);
            let expected_blocks = count.div_ceil(FASTSCAN_BLOCK_LANES);
            if list.packed_fastscan.len() != expected_blocks {
                return Err(Error::InvalidArgument(
                    "posting list FastScanBlock32 count mismatch",
                ));
            }
            for block in &list.packed_fastscan {
                if block.padded_dim() != padded_dim {
                    return Err(Error::InvalidArgument(
                        "posting list FastScanBlock32 padded_dim mismatch",
                    ));
                }
            }
            if list.rabitq4_metas.len() != count * rq.meta_bytes() {
                return Err(Error::InvalidArgument(
                    "posting list rabitq4_metas length mismatch",
                ));
            }
            if !list.std_codes.is_empty() || !list.std_metas.is_empty() {
                return Err(Error::InvalidArgument(
                    "RaBitQ4 posting list must have empty std_codes/std_metas",
                ));
            }
            Ok((block_bytes, expected_blocks))
        }
        QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
            let q = make_quantizer(list.quantizer_kind, list.dim);
            if !list.packed_fastscan.is_empty() || !list.rabitq4_metas.is_empty() {
                return Err(Error::InvalidArgument(
                    "non-RaBitQ4 posting list must have empty fastscan/rabitq4 fields",
                ));
            }
            if list.std_codes.len() != count * q.code_bytes()
                || list.std_metas.len() != count * q.meta_bytes()
            {
                return Err(Error::InvalidArgument(
                    "posting list std_codes/std_metas length mismatch",
                ));
            }
            Ok((0, 0))
        }
    }
}

fn expected_code_section_sizes(
    quantizer_kind: QuantizerKind,
    dim: usize,
    rotation_seed: u64,
    count: usize,
) -> Result<(usize, usize, usize, usize, usize, usize)> {
    match quantizer_kind {
        QuantizerKind::RaBitQ4 => {
            let rq = RaBitQ4Quantizer::with_seed(dim, rotation_seed);
            let padded_dim = rq.padded_dim();
            let block_bytes = FastScanBlock32::block_bytes(padded_dim);
            let block_count = count.div_ceil(FASTSCAN_BLOCK_LANES);
            let rq_meta_bytes = count
                .checked_mul(rq.meta_bytes())
                .ok_or_else(|| Error::Corruption("rabitq4_metas length overflow".into()))?;
            Ok((padded_dim, block_bytes, block_count, rq_meta_bytes, 0, 0))
        }
        QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
            let q = make_quantizer(quantizer_kind, dim);
            let std_code_bytes = count
                .checked_mul(q.code_bytes())
                .ok_or_else(|| Error::Corruption("std_codes length overflow".into()))?;
            let std_meta_bytes = count
                .checked_mul(q.meta_bytes())
                .ok_or_else(|| Error::Corruption("std_metas length overflow".into()))?;
            Ok((0, 0, 0, 0, std_code_bytes, std_meta_bytes))
        }
    }
}

fn verify_magic_and_trailer<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 8],
    min_header_len: usize,
) -> Result<&'a [u8]> {
    if bytes.len() < min_header_len + BLAKE3_LEN {
        return Err(Error::Corruption("truncated SPFresh payload".into()));
    }
    if &bytes[0..8] != expected_magic {
        return Err(Error::Corruption("invalid SPFresh magic header".into()));
    }
    let split = bytes.len() - BLAKE3_LEN;
    let (payload, trailer) = bytes.split_at(split);
    let actual = blake3::hash(payload);
    if actual.as_bytes() != trailer {
        return Err(Error::Corruption(
            "SPFresh BLAKE3 integrity check failed".into(),
        ));
    }
    Ok(payload)
}

fn append_blake3_trailer(out: &mut Vec<u8>) {
    let hash = blake3::hash(out);
    out.extend_from_slice(hash.as_bytes());
}

fn write_f32_slice(src: &[f32], out: &mut Vec<u8>) {
    for &v in src {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn skip(&mut self, len: usize) -> Result<()> {
        let _ = self.read_bytes(len)?;
        Ok(())
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Corruption("SPFresh decode offset overflow".into()))?;
        if end > self.data.len() {
            return Err(Error::Corruption("truncated SPFresh encoded buffer".into()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        model::binary::read_u64_le(self.read_bytes(8)?)
    }

    fn read_f32_vec(&mut self, count: usize) -> Result<Vec<f32>> {
        let bytes = self.read_bytes(
            count
                .checked_mul(4)
                .ok_or_else(|| Error::Corruption("f32 vec byte count overflow".into()))?,
        )?;
        let (chunks, _) = bytes.as_chunks::<4>();
        Ok(chunks.iter().map(|c| f32::from_le_bytes(*c)).collect())
    }

    fn read_u64_vec(&mut self, count: usize) -> Result<Vec<u64>> {
        let bytes = self.read_bytes(
            count
                .checked_mul(8)
                .ok_or_else(|| Error::Corruption("u64 vec byte count overflow".into()))?,
        )?;
        let (chunks, _) = bytes.as_chunks::<8>();
        Ok(chunks.iter().map(|c| u64::from_le_bytes(*c)).collect())
    }
}
