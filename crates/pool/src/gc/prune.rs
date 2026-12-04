//! Shared dead-metadata classification, retired-operation key construction, and pruning rules.
use super::{
    mark::{self, MarkRead},
    native,
};
use model::Error;
use model::{ChunkId, DatasetId, OperationId, Result};
use volume::Snapshot;

/// Classification for a native blob `LOCATOR` row during GC pruning/relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LocatorAction {
    /// Keep the locator unchanged (either live in a retained segment, or dead in a mixed
    /// non-candidate data segment so `segment_total` remains accurate for future GC cycles).
    Keep,
    /// Chunk is live and resides in a selected relocation candidate segment: copy and update locator.
    Relocate,
    /// Chunk is dead and resides in a segment being reclaimed/relocated (or a journal segment): delete.
    Prune,
}

/// Return `true` when `stage` is a dead committed operation that has not yet been retired.
pub(super) fn is_dead_committed_stage(
    source: &Snapshot,
    marks: &mut impl MarkRead,
    dataset: DatasetId,
    operation: OperationId,
    stage: &native::Stage,
) -> Result<bool> {
    Ok(stage.kind == native::StageKind::Committed
        && marks
            .get_mark(&mark::operation(dataset, operation))?
            .is_none()
        && native::retired(source, dataset, operation)?.is_none())
}

/// Construct the canonical retired-operation KV record `(key, value)` for a dead committed stage.
pub(super) fn retired_record(
    dataset: DatasetId,
    operation: OperationId,
    stage: &native::Stage,
) -> Result<([u8; native::RETIRED.len() + 24], [u8; 41])> {
    let receipt = stage.receipt(dataset, operation)?;
    Ok((
        native::retired_key(dataset, operation),
        native::encode_retired(&receipt),
    ))
}

/// Return `true` when the independent `SHARED_MANIFEST` header for `body` is marked live.
pub(super) fn shared_manifest_is_live(
    marks: &mut impl MarkRead,
    dataset: DatasetId,
    body: native::ManifestId,
) -> Result<bool> {
    Ok(marks.get_mark(&mark::manifest(dataset, body))?.is_some())
}

/// Classify whether a native `MANIFEST` block row should be retained or pruned.
pub(super) fn manifest_block_is_live(
    source: &Snapshot,
    marks: &mut impl MarkRead,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<bool> {
    let body = native::ManifestId(operation.0);
    if let Some(header) = source.get(&native::shared_manifest(dataset, body))? {
        native::SharedManifest::decode(&header)?;
        return shared_manifest_is_live(marks, dataset, body);
    }
    let stage = source
        .get(&native::stage(dataset, operation))?
        .ok_or_else(|| Error::corruption("native Manifest has no stage identity"))?;
    if native::Stage::decode(&stage)?.shared.is_some() {
        return Err(Error::corruption(
            "canonical Manifest has no independent header",
        ));
    }
    Ok(marks
        .get_mark(&mark::operation(dataset, operation))?
        .is_some())
}

/// Classify a `LOCATOR` row into `Keep`, `Relocate`, or `Prune` using shared liveness rules.
pub(super) fn classify_locator(
    marks: &mut impl MarkRead,
    dataset: DatasetId,
    handle: u64,
    location: native::Locator,
    selected_segment: bool,
) -> Result<LocatorAction> {
    if marks.get_mark(&mark::chunk(dataset, handle))?.is_some() {
        return Ok(if selected_segment {
            LocatorAction::Relocate
        } else {
            LocatorAction::Keep
        });
    }
    if selected_segment
        || volume::journal::is_segment_address(location.address)
        || marks.get_mark(&mark::segment(location.address))?.is_none()
    {
        Ok(LocatorAction::Prune)
    } else {
        Ok(LocatorAction::Keep)
    }
}

/// Return `true` when an `INDEX` entry's target chunk handle is marked live.
/// When `verify_locator_hash` is true, validates that the live locator hash matches `hash`.
pub(super) fn index_is_live(
    source: &Snapshot,
    marks: &mut impl MarkRead,
    dataset: DatasetId,
    hash: ChunkId,
    handle: u64,
    verify_locator_hash: bool,
) -> Result<bool> {
    if marks.get_mark(&mark::chunk(dataset, handle))?.is_none() {
        return Ok(false);
    }
    if verify_locator_hash && native::read_locator(source, dataset, handle)?.hash != hash {
        return Err(Error::corruption("marked index hash differs from locator"));
    }
    Ok(true)
}
