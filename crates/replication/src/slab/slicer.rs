//! Stage A: Aligned `4 KiB / 64 KiB` frame slicer paired with `model::cdc` single-pass
//! `SuperFeatureSketch` computation for block volumes and vector segments.
#![forbid(unsafe_code)]

use model::{
    Error, Result,
    cdc::{GearTable, SuperFeatureSketch},
};

/// Valid aligned block/vector frame sizes (`4 KiB` or `64 KiB`).
pub const ALIGNED_FRAME_4K: usize = 4096;
pub const ALIGNED_FRAME_64K: usize = 64 * 1024;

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
