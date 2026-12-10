//! Canonical exact-retry rule for catch-up frames, shared by the durable archive index and
//! the pending frames of a group-commit epoch.

use super::log::Inner;
use model::{ChunkId, Error, Result};

pub(super) enum FrameCheck<S> {
    /// Exact retry of a known frame; carries where the retry's result comes from.
    Duplicate(S),
    Append,
}

/// Metadata of one frame already known to the archive (durable) or to the current
/// group-commit epoch (pending), tagged with where a matching retry attaches.
pub(super) struct KnownFrame<S> {
    pub last_order: u64,
    pub digest: ChunkId,
    pub source: S,
}

/// The single exact-retry rule for catch-up frames, shared by durable and pending metadata.
///
/// `known_last` is the highest order the caller can vouch for; `lookup(first_order)` returns
/// the known frame starting exactly at `first_order`. A frame at or below `known_last` is a
/// retry only if it matches that frame's range and digest exactly; every other overlap (a
/// covered sub-range, a straddling range, or a different digest) fails closed.
pub(super) fn classify_frame<S>(
    known_last: u64,
    first_order: u64,
    last_order: u64,
    digest: ChunkId,
    lookup: impl FnOnce(u64) -> Option<KnownFrame<S>>,
) -> Result<FrameCheck<S>> {
    if known_last != 0 && last_order <= known_last {
        return match lookup(first_order) {
            Some(known) if known.last_order == last_order && known.digest == digest => {
                Ok(FrameCheck::Duplicate(known.source))
            }
            Some(_) => Err(Error::Corruption(
                "catchup log append conflicts with existing batch digest".into(),
            )),
            None => Err(Error::Conflict(
                format!(
                    "catchup log append [{first_order}..={last_order}] overlaps archived \
                     history without matching a stored frame"
                )
                .into(),
            )),
        };
    }
    if known_last != 0 && first_order != known_last + 1 {
        return Err(Error::Conflict(
            format!(
                "catchup log gap: expected order {}, got {first_order}",
                known_last + 1
            )
            .into(),
        ));
    }
    Ok(FrameCheck::Append)
}

/// Durable frame starting exactly at `first_order`, if the archive holds one.
pub(super) fn durable_frame_at(inner: &Inner, first_order: u64) -> Option<KnownFrame<()>> {
    let seg_pos = inner
        .segments
        .partition_point(|seg| seg.last_order < first_order);
    let seg = inner.segments.get(seg_pos)?;
    let pos = seg
        .frames
        .binary_search_by_key(&first_order, |f| f.first_order)
        .ok()?;
    let frame = &seg.frames[pos];
    Some(KnownFrame {
        last_order: frame.last_order,
        digest: frame.digest,
        source: (),
    })
}

pub(super) fn classify_against_inner(
    inner: &Inner,
    first_order: u64,
    last_order: u64,
    digest: ChunkId,
) -> Result<FrameCheck<()>> {
    classify_frame(inner.last_order, first_order, last_order, digest, |fo| {
        durable_frame_at(inner, fo)
    })
}
