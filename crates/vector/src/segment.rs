//! Immutable disk-native `GJVEC001` IVF-quantized segment format and reader/writer.

#![forbid(unsafe_code)]

use std::{fs::File, io::Write, sync::Arc};

use bytes::Bytes;

use crate::{
    DistanceMetric, Error, PAGE_SIZE, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding,
    Result, SEGMENT_MAGIC, SEGMENT_VERSION,
    f16::encode_f16_le,
    fastscan::{FASTSCAN_BLOCK_LANES, pack_vector_into_block},
    kmeans::{KmeansConfig, KmeansModel, train_kmeans},
    quantizer::make_quantizer,
    simd,
};

const HEADER_HASH_OFFSET: usize = 4064;
const SECTION_COUNT: usize = 5;
const VERIFY_CHUNK_BYTES: usize = 64 * 1024;
pub const POSTING_ENTRY_BYTES: usize = 48;

/// Random-access byte source for streaming vector segments without loading all bytes into RAM.
pub trait SegmentSource: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Zero-copy in-memory `bytes::Bytes` backed [`SegmentSource`].
#[derive(Debug, Clone)]
pub struct BytesSegmentSource {
    data: Bytes,
}

impl BytesSegmentSource {
    pub fn new(data: Bytes) -> Self {
        Self { data }
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        Self {
            data: Bytes::from(data),
        }
    }
}

impl SegmentSource for BytesSegmentSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| Error::Corruption("segment read offset overflow".into()))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| Error::Corruption("segment read length overflow".into()))?;
        if end > self.data.len() {
            return Err(Error::Corruption(format!(
                "truncated segment read: requested [{start}..{end}), total {}",
                self.data.len()
            )));
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }
}

/// Positioned disk-file [`SegmentSource`] using OS pread (`FileExt::read_exact_at` on Unix).
#[derive(Debug)]
pub struct FileSegmentSource {
    file: File,
    len: u64,
}

impl FileSegmentSource {
    pub fn open(file: File) -> Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl SegmentSource for FileSegmentSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Corruption("segment file read overflow".into()))?;
        if end > self.len {
            return Err(Error::Corruption(format!(
                "truncated file segment read: requested [{offset}..{end}), len {}",
                self.len
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (offset, buf);
            Err(Error::InvalidArgument(
                "FileSegmentSource requires unix FileExt",
            ))
        }
    }
}

/// On-disk descriptor for a 4 KiB-aligned section in `GJVEC001`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionDesc {
    pub offset: u64,
    pub len: u64,
    pub blake3: [u8; 32],
}

impl SectionDesc {
    fn encode(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..16].copy_from_slice(&self.len.to_le_bytes());
        out[16..48].copy_from_slice(&self.blake3);
    }

    fn decode(bytes: &[u8]) -> Self {
        let offset = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let mut blake3 = [0u8; 32];
        blake3.copy_from_slice(&bytes[16..48]);
        Self {
            offset,
            len,
            blake3,
        }
    }
}

/// Parsed 4 KiB `GJVEC001` segment header page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    pub version: u32,
    pub flags: u32,
    pub metric: DistanceMetric,
    pub quantizer_kind: QuantizerKind,
    pub raw_encoding: RawEncoding,
    pub dim: u32,
    pub nlist: u32,
    pub vector_count: u64,
    pub code_bytes_per_vec: u32,
    pub meta_bytes_per_vec: u32,
    pub raw_bytes_per_vec: u32,
    pub total_bytes: u64,
    pub centroids: SectionDesc,
    pub posting_dir: SectionDesc,
    pub codes: SectionDesc,
    pub metadata: SectionDesc,
    pub raw_vectors: SectionDesc,
}

impl SegmentHeader {
    /// Serializes the header into a 4096-byte page with trailing BLAKE3 digest.
    pub fn encode_page(&self) -> [u8; PAGE_SIZE] {
        let mut page = [0u8; PAGE_SIZE];
        page[0..8].copy_from_slice(&SEGMENT_MAGIC);
        page[8..12].copy_from_slice(&self.version.to_le_bytes());
        page[12..16].copy_from_slice(&self.flags.to_le_bytes());
        page[16] = self.metric as u8;
        page[17] = self.quantizer_kind as u8;
        page[18] = self.raw_encoding as u8;
        page[19] = 0;
        page[20..24].copy_from_slice(&self.dim.to_le_bytes());
        page[24..28].copy_from_slice(&self.nlist.to_le_bytes());
        page[28..36].copy_from_slice(&self.vector_count.to_le_bytes());
        page[36..40].copy_from_slice(&self.code_bytes_per_vec.to_le_bytes());
        page[40..44].copy_from_slice(&self.meta_bytes_per_vec.to_le_bytes());
        page[44..48].copy_from_slice(&self.raw_bytes_per_vec.to_le_bytes());
        page[48..56].copy_from_slice(&self.total_bytes.to_le_bytes());
        let sections = [
            self.centroids,
            self.posting_dir,
            self.codes,
            self.metadata,
            self.raw_vectors,
        ];
        for (i, sec) in sections.iter().enumerate() {
            sec.encode(&mut page[56 + i * 48..56 + (i + 1) * 48]);
        }
        let hash = blake3::hash(&page[..HEADER_HASH_OFFSET]);
        page[HEADER_HASH_OFFSET..PAGE_SIZE].copy_from_slice(hash.as_bytes());
        page
    }

    /// Parses and verifies a 4096-byte header page fail-closed.
    pub fn decode_page(page: &[u8; PAGE_SIZE]) -> Result<Self> {
        if page[0..8] != SEGMENT_MAGIC {
            return Err(Error::Corruption("invalid GJVEC001 segment magic".into()));
        }
        let actual_hash = blake3::hash(&page[..HEADER_HASH_OFFSET]);
        if actual_hash.as_bytes() != &page[HEADER_HASH_OFFSET..PAGE_SIZE] {
            return Err(Error::Corruption(
                "segment header BLAKE3 checksum mismatch".into(),
            ));
        }
        let version = u32::from_le_bytes(page[8..12].try_into().unwrap());
        if version != SEGMENT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported segment version {version}"
            )));
        }
        let flags = u32::from_le_bytes(page[12..16].try_into().unwrap());
        let metric = DistanceMetric::from_u8(page[16])?;
        let quantizer_kind = QuantizerKind::from_u8(page[17])?;
        let raw_encoding = RawEncoding::from_u8(page[18])?;
        let dim = u32::from_le_bytes(page[20..24].try_into().unwrap());
        let nlist = u32::from_le_bytes(page[24..28].try_into().unwrap());
        let vector_count = u64::from_le_bytes(page[28..36].try_into().unwrap());
        let code_bytes_per_vec = u32::from_le_bytes(page[36..40].try_into().unwrap());
        let meta_bytes_per_vec = u32::from_le_bytes(page[40..44].try_into().unwrap());
        let raw_bytes_per_vec = u32::from_le_bytes(page[44..48].try_into().unwrap());
        let total_bytes = u64::from_le_bytes(page[48..56].try_into().unwrap());

        if dim == 0 {
            return Err(Error::Corruption("segment dimension cannot be zero".into()));
        }
        let q = make_quantizer(quantizer_kind, dim as usize);
        if code_bytes_per_vec as usize != q.code_bytes()
            || meta_bytes_per_vec as usize != q.meta_bytes()
            || raw_bytes_per_vec as usize != raw_encoding.bytes_per_vec(dim as usize)
        {
            return Err(Error::Corruption(
                "segment vector byte stride mismatch".into(),
            ));
        }

        let mut secs = [SectionDesc {
            offset: 0,
            len: 0,
            blake3: [0; 32],
        }; SECTION_COUNT];
        for (i, sec) in secs.iter_mut().enumerate() {
            *sec = SectionDesc::decode(&page[56 + i * 48..56 + (i + 1) * 48]);
        }
        Ok(Self {
            version,
            flags,
            metric,
            quantizer_kind,
            raw_encoding,
            dim,
            nlist,
            vector_count,
            code_bytes_per_vec,
            meta_bytes_per_vec,
            raw_bytes_per_vec,
            total_bytes,
            centroids: secs[0],
            posting_dir: secs[1],
            codes: secs[2],
            metadata: secs[3],
            raw_vectors: secs[4],
        })
    }
}

/// Directory entry for a single inverted posting list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostingEntry {
    pub start_ordinal: u64,
    pub count: u64,
    pub posting_blake3: [u8; 32],
}

/// Build parameters for constructing an immutable `GJVEC001` segment.
#[derive(Debug, Clone, Copy)]
pub struct SegmentBuildConfig {
    pub metric: DistanceMetric,
    pub quantizer_kind: QuantizerKind,
    pub raw_encoding: RawEncoding,
    pub nlist: usize,
    pub kmeans_iters: usize,
    pub seed: u64,
}

impl SegmentBuildConfig {
    pub fn new(metric: DistanceMetric, quantizer_kind: QuantizerKind, nlist: usize) -> Self {
        Self {
            metric,
            quantizer_kind,
            raw_encoding: RawEncoding::Float32,
            nlist,
            kmeans_iters: 20,
            seed: 0x517c_c1b7_2722_0a95,
        }
    }
}

/// Builds an immutable `GJVEC001` IVF-quantized segment.
pub struct SegmentBuilder;

impl SegmentBuilder {
    /// Builds a `GJVEC001` segment in memory and returns its bytes.
    pub fn build_bytes(
        ids: &[u64],
        vectors: &[f32],
        dim: usize,
        config: SegmentBuildConfig,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        Self::write_to(ids, vectors, dim, config, &mut out)?;
        Ok(out)
    }

    /// Builds and writes a `GJVEC001` segment to `writer`.
    pub fn write_to<W: Write>(
        ids: &[u64],
        vectors: &[f32],
        dim: usize,
        config: SegmentBuildConfig,
        writer: &mut W,
    ) -> Result<SegmentHeader> {
        if dim == 0 {
            return Err(Error::InvalidArgument("vector dimension must be >= 1"));
        }
        if !vectors.len().is_multiple_of(dim) || vectors.len() / dim != ids.len() {
            return Err(Error::InvalidArgument("ids and vectors length mismatch"));
        }
        let vector_count = ids.len();
        let quantizer = make_quantizer(config.quantizer_kind, dim);
        let code_bytes = quantizer.code_bytes();
        let meta_bytes = quantizer.meta_bytes();
        let meta_stride = 8 + meta_bytes;
        let raw_bytes = config.raw_encoding.bytes_per_vec(dim);

        if vector_count == 0 {
            let empty_hash = *blake3::hash(&[]).as_bytes();
            let empty_sec = SectionDesc {
                offset: PAGE_SIZE as u64,
                len: 0,
                blake3: empty_hash,
            };
            let header = SegmentHeader {
                version: SEGMENT_VERSION,
                flags: 0,
                metric: config.metric,
                quantizer_kind: config.quantizer_kind,
                raw_encoding: config.raw_encoding,
                dim: dim as u32,
                nlist: 0,
                vector_count: 0,
                code_bytes_per_vec: code_bytes as u32,
                meta_bytes_per_vec: meta_bytes as u32,
                raw_bytes_per_vec: raw_bytes as u32,
                total_bytes: PAGE_SIZE as u64,
                centroids: empty_sec,
                posting_dir: empty_sec,
                codes: empty_sec,
                metadata: empty_sec,
                raw_vectors: empty_sec,
            };
            writer.write_all(&header.encode_page())?;
            return Ok(header);
        }

        let effective_nlist = config.nlist.max(1).min(vector_count);
        let km_cfg = KmeansConfig {
            nlist: effective_nlist,
            max_iters: config.kmeans_iters,
            seed: config.seed,
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric: config.metric,
        };
        let model = train_kmeans(vectors, dim, &km_cfg)?;
        let (buckets, centroids_bytes) = bucketize_vectors(ids, vectors, dim, &model);

        let mut codes_sec = vec![0u8; vector_count * code_bytes];
        let mut meta_sec = vec![0u8; vector_count * meta_stride];
        let mut raw_sec = vec![0u8; vector_count * raw_bytes];
        let mut posting_dir_sec = vec![0u8; effective_nlist * POSTING_ENTRY_BYTES];
        let mut residual = vec![0.0f32; dim];
        let rabitq4 =
            (config.quantizer_kind == QuantizerKind::RaBitQ4).then(|| RaBitQ4Quantizer::new(dim));
        let mut rotated_scratch = Vec::new();
        let mut vec_code_scratch = vec![0u8; code_bytes];
        let mut ordinal = 0usize;

        for (list_idx, bucket) in buckets.iter().enumerate() {
            let start_ordinal = ordinal;
            let centroid = model.centroid(list_idx);
            let full_block_vecs = (bucket.len() / FASTSCAN_BLOCK_LANES) * FASTSCAN_BLOCK_LANES;

            for (pos_in_list, &vec_idx) in bucket.iter().enumerate() {
                let src = &vectors[vec_idx * dim..(vec_idx + 1) * dim];
                let m_dst = &mut meta_sec[ordinal * meta_stride..(ordinal + 1) * meta_stride];
                m_dst[0..8].copy_from_slice(&ids[vec_idx].to_le_bytes());

                if let Some(rq4) = &rabitq4 {
                    for ((r, &x), &c) in residual.iter_mut().zip(src.iter()).zip(centroid.iter()) {
                        *r = x - c;
                    }
                    let vec_norm_sq = simd::dot_f32(src, src);
                    if pos_in_list < full_block_vecs {
                        rq4.encode_with_scratch(
                            &residual,
                            vec_norm_sq,
                            &mut vec_code_scratch,
                            &mut m_dst[8..],
                            &mut rotated_scratch,
                        )?;
                        let block_idx = pos_in_list / FASTSCAN_BLOCK_LANES;
                        let lane = pos_in_list % FASTSCAN_BLOCK_LANES;
                        let block_start_ord = start_ordinal + block_idx * FASTSCAN_BLOCK_LANES;
                        let block_dst = &mut codes_sec[block_start_ord * code_bytes
                            ..(block_start_ord + FASTSCAN_BLOCK_LANES) * code_bytes];
                        pack_vector_into_block(
                            block_dst,
                            rq4.padded_dim(),
                            lane,
                            &vec_code_scratch,
                        )?;
                    } else {
                        let c_dst =
                            &mut codes_sec[ordinal * code_bytes..(ordinal + 1) * code_bytes];
                        rq4.encode_with_scratch(
                            &residual,
                            vec_norm_sq,
                            c_dst,
                            &mut m_dst[8..],
                            &mut rotated_scratch,
                        )?;
                    }
                } else {
                    let c_dst = &mut codes_sec[ordinal * code_bytes..(ordinal + 1) * code_bytes];
                    quantizer.encode(src, c_dst, &mut m_dst[8..])?;
                }

                let r_dst = &mut raw_sec[ordinal * raw_bytes..(ordinal + 1) * raw_bytes];
                encode_raw(config.raw_encoding, src, r_dst);
                ordinal += 1;
            }
            let count = bucket.len();
            let mut hasher = blake3::Hasher::new();
            hasher.update(&codes_sec[start_ordinal * code_bytes..ordinal * code_bytes]);
            hasher.update(&meta_sec[start_ordinal * meta_stride..ordinal * meta_stride]);
            let p_off = list_idx * POSTING_ENTRY_BYTES;
            posting_dir_sec[p_off..p_off + 8]
                .copy_from_slice(&(start_ordinal as u64).to_le_bytes());
            posting_dir_sec[p_off + 8..p_off + 16].copy_from_slice(&(count as u64).to_le_bytes());
            posting_dir_sec[p_off + 16..p_off + 48].copy_from_slice(hasher.finalize().as_bytes());
        }

        let sections = [
            &centroids_bytes,
            &posting_dir_sec,
            &codes_sec,
            &meta_sec,
            &raw_sec,
        ];
        let mut cursor = PAGE_SIZE as u64;
        let mut descs = [SectionDesc {
            offset: 0,
            len: 0,
            blake3: [0; 32],
        }; SECTION_COUNT];
        for (i, sec) in sections.iter().enumerate() {
            descs[i] = SectionDesc {
                offset: cursor,
                len: sec.len() as u64,
                blake3: *blake3::hash(sec).as_bytes(),
            };
            cursor += align_up(sec.len(), PAGE_SIZE) as u64;
        }

        let header = SegmentHeader {
            version: SEGMENT_VERSION,
            flags: 0,
            metric: config.metric,
            quantizer_kind: config.quantizer_kind,
            raw_encoding: config.raw_encoding,
            dim: dim as u32,
            nlist: effective_nlist as u32,
            vector_count: vector_count as u64,
            code_bytes_per_vec: code_bytes as u32,
            meta_bytes_per_vec: meta_bytes as u32,
            raw_bytes_per_vec: raw_bytes as u32,
            total_bytes: cursor,
            centroids: descs[0],
            posting_dir: descs[1],
            codes: descs[2],
            metadata: descs[3],
            raw_vectors: descs[4],
        };

        writer.write_all(&header.encode_page())?;
        let zeros = [0u8; PAGE_SIZE];
        for sec in sections {
            writer.write_all(sec)?;
            let pad = align_up(sec.len(), PAGE_SIZE) - sec.len();
            if pad > 0 {
                writer.write_all(&zeros[..pad])?;
            }
        }
        Ok(header)
    }
}

fn bucketize_vectors(
    ids: &[u64],
    vectors: &[f32],
    dim: usize,
    model: &KmeansModel,
) -> (Vec<Vec<usize>>, Vec<u8>) {
    let mut buckets = vec![Vec::new(); model.nlist];
    for (idx, _) in ids.iter().enumerate() {
        let v = &vectors[idx * dim..(idx + 1) * dim];
        let list_idx = model.assign_nearest(v);
        buckets[list_idx].push(idx);
    }
    let mut centroids_bytes = Vec::with_capacity(model.centroids.len() * 4);
    for &c in &model.centroids {
        centroids_bytes.extend_from_slice(&c.to_le_bytes());
    }
    (buckets, centroids_bytes)
}

fn encode_raw(encoding: RawEncoding, src: &[f32], dst: &mut [u8]) {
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

const fn align_up(len: usize, align: usize) -> usize {
    let rem = len % align;
    if rem == 0 { len } else { len + (align - rem) }
}

/// Opened, integrity-verified immutable `GJVEC001` vector segment.
pub struct Segment {
    pub(crate) source: Arc<dyn SegmentSource>,
    pub(crate) header: SegmentHeader,
    pub(crate) quantizer: Box<dyn Quantizer>,
    pub(crate) centroids: Vec<f32>,
    pub(crate) posting_dir: Vec<PostingEntry>,
}

impl Segment {
    /// Opens a segment and verifies header, alignment, lengths, and all section BLAKE3 hashes fail-closed.
    pub fn open(source: Arc<dyn SegmentSource>) -> Result<Self> {
        let total_len = source.len();
        if total_len < PAGE_SIZE as u64 {
            return Err(Error::Corruption(
                "segment smaller than 4 KiB header page".into(),
            ));
        }
        let mut page = [0u8; PAGE_SIZE];
        source.read_at(0, &mut page)?;
        let header = SegmentHeader::decode_page(&page)?;
        if header.total_bytes != total_len {
            return Err(Error::Corruption(format!(
                "segment length mismatch: header {}, source {}",
                header.total_bytes, total_len
            )));
        }

        validate_layout(&header, total_len)?;
        let centroids_raw =
            read_and_verify_section(source.as_ref(), header.centroids, "centroids")?;
        let posting_raw =
            read_and_verify_section(source.as_ref(), header.posting_dir, "posting_dir")?;

        let mut verify_buf = vec![0u8; VERIFY_CHUNK_BYTES];
        verify_section_streaming(source.as_ref(), header.codes, "codes", &mut verify_buf)?;
        verify_section_streaming(
            source.as_ref(),
            header.metadata,
            "metadata",
            &mut verify_buf,
        )?;
        verify_section_streaming(
            source.as_ref(),
            header.raw_vectors,
            "raw_vectors",
            &mut verify_buf,
        )?;

        let mut centroids = Vec::with_capacity(centroids_raw.len() / 4);
        let (c_chunks, _) = centroids_raw.as_chunks::<4>();
        for c in c_chunks {
            centroids.push(f32::from_le_bytes(*c));
        }
        let mut posting_dir = Vec::with_capacity(header.nlist as usize);
        let (p_chunks, _) = posting_raw.as_chunks::<POSTING_ENTRY_BYTES>();
        for chunk in p_chunks {
            let start_ordinal = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let count = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            if start_ordinal
                .checked_add(count)
                .is_none_or(|e| e > header.vector_count)
            {
                return Err(Error::Corruption(
                    "posting directory ordinal out of bounds".into(),
                ));
            }
            let mut posting_blake3 = [0u8; 32];
            posting_blake3.copy_from_slice(&chunk[16..48]);
            posting_dir.push(PostingEntry {
                start_ordinal,
                count,
                posting_blake3,
            });
        }

        let quantizer = make_quantizer(header.quantizer_kind, header.dim as usize);
        Ok(Self {
            source,
            header,
            quantizer,
            centroids,
            posting_dir,
        })
    }

    pub fn header(&self) -> &SegmentHeader {
        &self.header
    }

    pub fn quantizer(&self) -> &dyn Quantizer {
        self.quantizer.as_ref()
    }

    pub fn centroid(&self, list_idx: usize) -> &[f32] {
        let dim = self.header.dim as usize;
        &self.centroids[list_idx * dim..(list_idx + 1) * dim]
    }

    pub fn posting_dir(&self) -> &[PostingEntry] {
        &self.posting_dir
    }

    /// Reads posting `list_idx` into `codes_out` and `meta_out`, verifying per-posting BLAKE3.
    pub fn read_posting(
        &self,
        list_idx: usize,
        codes_out: &mut [u8],
        meta_out: &mut [u8],
    ) -> Result<()> {
        let entry = self
            .posting_dir
            .get(list_idx)
            .ok_or(Error::InvalidArgument("posting index out of bounds"))?;
        let code_stride = self.header.code_bytes_per_vec as u64;
        let meta_stride = 8 + self.header.meta_bytes_per_vec as u64;
        let expected_code_len = (entry.count * code_stride) as usize;
        let expected_meta_len = (entry.count * meta_stride) as usize;
        if codes_out.len() != expected_code_len || meta_out.len() != expected_meta_len {
            return Err(Error::InvalidArgument(
                "posting output buffer length mismatch",
            ));
        }
        if entry.count > 0 {
            self.source.read_at(
                self.header.codes.offset + entry.start_ordinal * code_stride,
                codes_out,
            )?;
            self.source.read_at(
                self.header.metadata.offset + entry.start_ordinal * meta_stride,
                meta_out,
            )?;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(codes_out);
        hasher.update(meta_out);
        if hasher.finalize().as_bytes() != &entry.posting_blake3 {
            return Err(Error::Corruption(format!(
                "posting {list_idx} failed BLAKE3 checksum verification"
            )));
        }
        Ok(())
    }

    /// Reads a contiguous slice of raw vectors `[start_ordinal .. start_ordinal + count)`.
    pub fn read_raw_range(&self, start_ordinal: u64, count: usize, out: &mut [u8]) -> Result<()> {
        let raw_stride = self.header.raw_bytes_per_vec as u64;
        let end = start_ordinal
            .checked_add(count as u64)
            .ok_or_else(|| Error::Corruption("raw range ordinal overflow".into()))?;
        if end > self.header.vector_count || out.len() != count * (raw_stride as usize) {
            return Err(Error::InvalidArgument("raw range out of bounds"));
        }
        if count == 0 {
            return Ok(());
        }
        self.source.read_at(
            self.header.raw_vectors.offset + start_ordinal * raw_stride,
            out,
        )
    }
}

fn validate_layout(h: &SegmentHeader, total_len: u64) -> Result<()> {
    let dim = h.dim as u64;
    let nlist = h.nlist as u64;
    let n = h.vector_count;
    let expected_lens = [
        nlist * dim * 4,
        nlist * (POSTING_ENTRY_BYTES as u64),
        n * (h.code_bytes_per_vec as u64),
        n * (8 + h.meta_bytes_per_vec as u64),
        n * (h.raw_bytes_per_vec as u64),
    ];
    let secs = [
        h.centroids,
        h.posting_dir,
        h.codes,
        h.metadata,
        h.raw_vectors,
    ];
    let mut min_next = PAGE_SIZE as u64;
    for (sec, exp_len) in secs.iter().zip(expected_lens.iter()) {
        if sec.offset < PAGE_SIZE as u64 || sec.offset % (PAGE_SIZE as u64) != 0 {
            return Err(Error::Corruption(
                "segment section is not 4 KiB aligned".into(),
            ));
        }
        if sec.len != *exp_len {
            return Err(Error::Corruption(
                "segment section byte length mismatch".into(),
            ));
        }
        let end = sec
            .offset
            .checked_add(sec.len)
            .ok_or_else(|| Error::Corruption("section end overflow".into()))?;
        if end > total_len {
            return Err(Error::Corruption("segment section extends past EOF".into()));
        }
        if sec.offset < min_next {
            return Err(Error::Corruption("segment sections overlap".into()));
        }
        if sec.len > 0 {
            min_next = end;
        }
    }
    Ok(())
}

fn read_and_verify_section(
    source: &dyn SegmentSource,
    sec: SectionDesc,
    name: &str,
) -> Result<Vec<u8>> {
    let len = usize::try_from(sec.len)
        .map_err(|_| Error::Corruption(format!("section {name} exceeds addressable size")))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        source.read_at(sec.offset, &mut buf)?;
    }
    if blake3::hash(&buf).as_bytes() != &sec.blake3 {
        return Err(Error::Corruption(format!(
            "section {name} failed BLAKE3 verification"
        )));
    }
    Ok(buf)
}

fn verify_section_streaming(
    source: &dyn SegmentSource,
    sec: SectionDesc,
    name: &str,
    chunk_buf: &mut [u8],
) -> Result<()> {
    let mut hasher = blake3::Hasher::new();
    let mut rem = sec.len;
    let mut off = sec.offset;
    while rem > 0 {
        let take = (rem as usize).min(chunk_buf.len());
        source.read_at(off, &mut chunk_buf[..take])?;
        hasher.update(&chunk_buf[..take]);
        off += take as u64;
        rem -= take as u64;
    }
    if hasher.finalize().as_bytes() != &sec.blake3 {
        return Err(Error::Corruption(format!(
            "section {name} failed BLAKE3 verification"
        )));
    }
    Ok(())
}
