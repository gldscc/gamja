//! Shared dead-metadata classification, retired-operation key construction, and pruning rules.
use super::{
    mark::{self, MarkRead},
    native,
};
use model::Error;
use model::{DatasetId, OperationId, Result};
use volume::Snapshot;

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
    if source
        .get_with(&native::shared_manifest(dataset, body), |header| {
            native::SharedManifest::decode(header)?;
            Ok(())
        })?
        .is_some()
    {
        return shared_manifest_is_live(marks, dataset, body);
    }
    let stage = source
        .get_with(&native::stage(dataset, operation), native::Stage::decode)?
        .ok_or_else(|| Error::corruption("native Manifest has no stage identity"))?;
    if stage.shared.is_some() {
        return Err(Error::corruption(
            "canonical Manifest has no independent header",
        ));
    }
    Ok(marks
        .get_mark(&mark::operation(dataset, operation))?
        .is_some())
}
