//! Stage A: Single-pass `FastCDC` + `SuperFeatureSketch` slicer and aligned `4 KiB / 64 KiB`
//! frame slicer for block volumes and vector segments.
#![forbid(unsafe_code)]

use contracts::slab::MAX_SLAB_CHUNK_BYTES;
use model::{
    Error, Result,
    cdc::{FastCdcParams, GearTable, SuperFeatureSketch},
};
use std::io::Read;

/// Valid aligned block/vector frame sizes (`4 KiB` or `64 KiB`).
pub const ALIGNED_FRAME_4K: usize = 4096;
pub const ALIGNED_FRAME_64K: usize = 64 * 1024;

/// A delimited raw plaintext slice paired with its single-pass `[u64; 3]` super-feature sketch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlicedChunk {
    pub data: Vec<u8>,
    pub sketch: SuperFeatureSketch,
}

/// Slice a stream via canonical `GearTable::DEFAULT` (`16 KiB` min / `64 KiB` avg / `256 KiB` max)
/// while computing `[u64; 3]` super-feature sketches in the exact same byte pass (`0` extra passes).
pub fn slice_stream_fastcdc(
    input: &mut dyn Read,
    params: FastCdcParams,
    mut on_chunk: impl FnMut(&[u8], SuperFeatureSketch) -> Result<()>,
) -> Result<()> {
    GearTable::DEFAULT.chunk_with_super_features(input, params, &mut on_chunk)
}

/// Slice an in-memory buffer via canonical `GearTable::DEFAULT` (`16 / 64 / 256 KiB`) with
/// single-pass `[u64; 3]` super-feature sketching.
pub fn slice_bytes_fastcdc<'a>(
    input: &'a [u8],
    params: FastCdcParams,
    mut on_chunk: impl FnMut(&'a [u8], SuperFeatureSketch) -> Result<()>,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < input.len() {
        let (cut, sketch) = GearTable::DEFAULT.cut_with_super_features(&input[offset..], params);
        if cut == 0 {
            return Err(Error::Corruption(
                "FastCDC produced an invalid zero cut length".into(),
            ));
        }
        on_chunk(&input[offset..offset + cut], sketch)?;
        offset += cut;
    }
    Ok(())
}

/// Compute a `[u64; 3]` super-feature sketch for one raw chunk using `GearTable::DEFAULT`.
pub fn sketch_chunk(raw: &[u8]) -> Result<SuperFeatureSketch> {
    if raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
        return Err(Error::InvalidArgument(
            "chunk exceeds MAX_SLAB_CHUNK_BYTES".into(),
        ));
    }
    Ok(GearTable::DEFAULT.sketch(raw))
}

/// Slice `raw` into aligned `4 KiB` or `64 KiB` frames (final tail frame allowed if shorter)
/// for block volumes and cold vector segments, computing single-pass super-features per frame.
pub fn slice_aligned_frames<'a>(
    raw: &'a [u8],
    frame_bytes: usize,
    mut on_frame: impl FnMut(&'a [u8], SuperFeatureSketch) -> Result<()>,
) -> Result<()> {
    if !matches!(frame_bytes, ALIGNED_FRAME_4K | ALIGNED_FRAME_64K) {
        return Err(Error::InvalidArgument(
            "aligned frame size must be 4096 (4 KiB) or 65536 (64 KiB)".into(),
        ));
    }
    if raw.is_empty() {
        return Ok(());
    }
    for frame in raw.chunks(frame_bytes) {
        let sketch = GearTable::DEFAULT.sketch(frame);
        on_frame(frame, sketch)?;
    }
    Ok(())
}
