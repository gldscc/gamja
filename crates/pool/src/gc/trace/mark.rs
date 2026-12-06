use super::super::mark::{self as gc_mark, MarkTable};
use super::super::*;
use super::roots::TracePolicy;
use crate::roots::RootReference;
use model::{DatasetId, OperationId};

pub(super) fn mark_block_pin(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    address: volume::Address,
) -> Result<()> {
    let key = gc_mark::pinned_block_segment(address);
    let bytes = match marks.get_mark(&key)? {
        Some(bytes) => bytes,
        None => {
            let bytes = source.journal_segment_bytes(address)?;
            marks.insert_mark(&key, bytes)?;
            bytes
        }
    };
    let offset = u64::from(address.offset);
    if offset < PAGE_BYTES as u64
        || offset + contracts::block::SECTOR_BYTES as u64 > bytes + PAGE_BYTES as u64
    {
        return Err(Error::corruption(
            "Block reference exceeds its journal segment",
        ));
    }
    Ok(())
}

pub(super) fn mark_root_receipt(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    root: RootReference,
    policy: &TracePolicy<'_>,
    stats: &mut Stats,
) -> Result<()> {
    if let Some((dataset, id, stage)) = resolve_live_root_stage(source, root)? {
        mark_operation(source, marks, dataset, id, &stage, policy, stats)?;
    }
    Ok(())
}

pub(super) fn mark_operation(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    policy: &TracePolicy<'_>,
    stats: &mut Stats,
) -> Result<()> {
    if !marks.insert_mark(&gc_mark::operation(dataset, id), 1)? {
        return Ok(());
    }
    stats.record_marked_operation()?;
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        // A header owns canonical blocks independently of the original operation's lifetime.
        // Check every referencing stage even when another alias already marked the same body.
        shared.check_stage(stage)?;
        if !marks.insert_mark(&gc_mark::manifest(dataset, body), 1)? {
            return Ok(());
        }
        stats.record_marked_shared_manifest()?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption(
            "live shared Manifest has no independent header",
        ));
    }
    if !policy.verify_manifests {
        return Ok(());
    }
    let prefix = native::manifest_prefix(dataset, body);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut offset = 0u64;
    let mut chunks = 0u64;
    while let Some(row) = rows.next_row()? {
        (policy.check)()?;
        if !row.key().starts_with(&prefix) {
            break;
        }
        if native::offset(row.key(), &prefix)? != offset {
            return Err(Error::corruption("native Manifest continuity mismatch"));
        }
        let block = native::Block::decode(row.value())?;
        for ptr in &block.ptrs {
            ptr.validate()?;
            add(&mut offset, u64::from(ptr.raw_len))?;
            add(&mut chunks, 1)?;
        }
    }
    if offset != stage.logical || chunks != stage.chunks {
        return Err(Error::corruption(
            "native Manifest extent differs from stage",
        ));
    }
    Ok(())
}
