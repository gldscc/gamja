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

pub(super) fn mark_extent(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    ext: &volume::extent::ExtentRef,
) -> Result<()> {
    let total_key = gc_mark::segment_total(ext.address);
    let live_key = gc_mark::segment(ext.address);
    if volume::journal::is_segment_address(ext.address) {
        let total = if let Some(total) = marks.get_mark(&total_key)? {
            total
        } else {
            let size = source.journal_segment_bytes(ext.address)?;
            marks.add_mark(&total_key, size)?
        };
        if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::corruption(
                "extent payload bytes exceed segment capacity",
            ));
        }
        let live = if let Some(live) = marks.get_mark(&live_key)? {
            live
        } else {
            let size = source.journal_segment_bytes(ext.address)?;
            marks.add_mark(&live_key, size)?
        };
        if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::corruption(
                "live extent bytes exceed segment capacity",
            ));
        }
    } else {
        let total = marks.add_mark(&total_key, u64::from(ext.byte_len))?;
        if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::corruption(
                "extent payload bytes exceed segment capacity",
            ));
        }
        let live = marks.add_mark(&live_key, u64::from(ext.byte_len))?;
        if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::corruption(
                "live extent bytes exceed segment capacity",
            ));
        }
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
        for item in &block.entries[..block.count] {
            let location = native::read_locator(source, dataset, item.handle)?;
            if location.logical_bytes != item.length {
                return Err(Error::corruption("Manifest item and locator length differ"));
            }
            if policy.verify_payloads {
                let indexed = source
                    .get(&native::index(dataset, location.hash))?
                    .ok_or_else(|| Error::corruption("live chunk missing hash index"))?;
                if native::handle(&indexed)? != item.handle {
                    return Err(Error::corruption("live hash index points to another chunk"));
                }
            }
            if marks.insert_mark(&gc_mark::chunk(dataset, item.handle), 1)? {
                if policy.verify_payloads {
                    // Verify each unique physical chunk once, rather than rereading every logical duplicate.
                    native::chunk(source, location)?;
                }
                let live = marks.add_mark(
                    &gc_mark::segment(location.address),
                    u64::from(location.stored_bytes),
                )?;
                if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
                    return Err(Error::corruption(
                        "live chunk bytes exceed segment capacity",
                    ));
                }
                stats.record_marked_chunk()?;
            }
            add(&mut offset, u64::from(item.length))?;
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
