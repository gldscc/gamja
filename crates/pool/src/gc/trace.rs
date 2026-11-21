use super::*;
use crate::roots::{RootReason, RootReference};
use model::{DatasetId, OperationId};
use volume::device::Group;

pub(super) fn roots(
    source: &Snapshot,
    marks: &mut mark::Marks,
    group: &mut Group,
    stats: &mut Stats,
) -> Result<()> {
    let locator_prefix = native::kind_prefix(native::LOCATOR);
    let mut locators = source.try_clone()?.export(Some(&locator_prefix))?;
    while let Some(row) = locators.next_row()? {
        if !row.key().starts_with(&locator_prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let location = native::Locator::decode(dataset, handle, row.value())?;
        let key = mark::segment_total(location.address);
        let total = if volume::journal::is_segment_address(location.address) {
            if let Some(total) = marks.get(&key)? {
                total
            } else {
                let size = source.journal_segment_bytes(location.address)?;
                marks.add(group, &key, size)?
            }
        } else {
            marks.add(group, &key, u64::from(location.stored_bytes))?
        };
        if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(corrupt("indexed payload bytes exceed segment capacity"));
        }
    }
    drop(locators);
    crate::roots::visit_live_receipts(source, &mut |root| {
        operation(source, marks, group, root, stats)
    })?;
    let prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&prefix))?;
    while let Some(row) = stages.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, id) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if matches!(
            stage.kind,
            native::StageKind::Pending | native::StageKind::Prepared
        ) {
            if native::retired(source, dataset, id)?.is_some() {
                return Err(corrupt("pending/prepared operation is retired"));
            }
            mark_operation(source, marks, group, dataset, id, &stage, stats)?;
        }
    }
    Ok(())
}
fn operation(
    source: &Snapshot,
    marks: &mut mark::Marks,
    group: &mut Group,
    root: RootReference,
    stats: &mut Stats,
) -> Result<()> {
    let receipt = root.receipt;
    let dataset = receipt.dataset_id;
    let id = receipt.operation_id;
    if let Some(retired) = native::retired(source, dataset, id)? {
        if retired != receipt {
            return Err(corrupt("retired replay receipt differs"));
        }
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references collected body"))
        };
    }
    let stage = source.get(&native::stage(dataset, id))?;
    let Some(stage) = stage else {
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references missing native operation"))
        };
    };
    let stage = native::Stage::decode(&stage)?;
    if stage.kind == native::StageKind::Aborted {
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references aborted operation"))
        };
    }
    if stage.kind == native::StageKind::Pending || stage.receipt(dataset, id)? != receipt {
        return Err(corrupt(
            "root receipt differs from native prepared identity",
        ));
    }
    // Replay notifications alone never extend body retention. Pending/Prepared stages below do.
    if root.reason == RootReason::DecisionReplay {
        return Ok(());
    }
    mark_operation(source, marks, group, dataset, id, &stage, stats)
}
fn mark_operation(
    source: &Snapshot,
    marks: &mut mark::Marks,
    group: &mut Group,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    stats: &mut Stats,
) -> Result<()> {
    if !marks.insert(group, &mark::operation(dataset, id), 1)? {
        return Ok(());
    }
    add(&mut stats.marked_operations, 1)?;
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        // A header owns canonical blocks independently of the original operation's lifetime.
        // Check every referencing stage even when another alias already marked the same body.
        shared.check_stage(stage)?;
        if !marks.insert(group, &mark::manifest(dataset, body), 1)? {
            return Ok(());
        }
        add(&mut stats.marked_shared_manifests, 1)?;
    } else if stage.shared.is_some() {
        return Err(corrupt("live shared Manifest has no independent header"));
    }
    let prefix = native::manifest_prefix(dataset, body);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut offset = 0u64;
    let mut chunks = 0u64;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        if native::offset(row.key(), &prefix)? != offset {
            return Err(corrupt("native Manifest continuity mismatch"));
        }
        let block = native::Block::decode(row.value())?;
        for item in &block.entries[..block.count] {
            let location = native::read_locator(source, dataset, item.handle)?;
            if location.logical_bytes != item.length {
                return Err(corrupt("Manifest item and locator length differ"));
            }
            let indexed = source
                .get(&native::index(dataset, location.hash))?
                .ok_or_else(|| corrupt("live chunk missing hash index"))?;
            if native::handle(&indexed)? != item.handle {
                return Err(corrupt("live hash index points to another chunk"));
            }
            if marks.insert(group, &mark::chunk(dataset, item.handle), 1)? {
                // Verify each unique physical chunk once, rather than rereading every logical duplicate.
                native::chunk(source, location)?;
                let live = marks.add(
                    group,
                    &mark::segment(location.address),
                    u64::from(location.stored_bytes),
                )?;
                if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
                    return Err(corrupt("live chunk bytes exceed segment capacity"));
                }
                add(&mut stats.marked_chunks, 1)?;
            }
            add(&mut offset, u64::from(item.length))?;
            add(&mut chunks, 1)?;
        }
    }
    if offset != stage.logical || chunks != stage.chunks {
        return Err(corrupt("native Manifest extent differs from stage"));
    }
    Ok(())
}
pub(super) const CURSOR: &[u8] = b"\x80pool/gc/relocation-cursor";
fn identity(address: volume::Address) -> (u32, u64, u64) {
    (address.device, address.segment, address.generation)
}
pub(super) fn same_segment(left: volume::Address, right: volume::Address) -> bool {
    identity(left) == identity(right)
}
pub(super) fn candidate(
    source: &Snapshot,
    marks: &mark::Marks,
    percent: u8,
) -> Result<Option<volume::Address>> {
    if percent == 0 {
        return Ok(None);
    }
    let after = source
        .get(CURSOR)?
        .map(|value| volume::Address::decode(&value))
        .transpose()?;
    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut first = None;
    let mut following = None;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        if marks.get(&mark::chunk(dataset, handle))?.is_none() {
            continue;
        }
        let mut location = native::Locator::decode(dataset, handle, row.value())?;
        let live = marks
            .get(&mark::segment(location.address))?
            .ok_or_else(|| corrupt("marked chunk has no live segment count"))?;
        let total = marks
            .get(&mark::segment_total(location.address))?
            .ok_or_else(|| corrupt("segment has no total payload count"))?;
        if live >= total || live * 100 >= total * u64::from(percent) {
            continue;
        }
        location.address.offset = PAGE_BYTES as u32;
        let address = location.address;
        if first.is_none_or(|value| identity(address) < identity(value)) {
            first = Some(address);
        }
        if after.is_none_or(|value| identity(address) > identity(value))
            && following.is_none_or(|value| identity(address) < identity(value))
        {
            following = Some(address);
        }
    }
    Ok(following.or(first))
}
pub(super) fn copy_bound(
    source: &Snapshot,
    marks: &mark::Marks,
    candidate: Option<volume::Address>,
) -> Result<u64> {
    let Some(candidate) = candidate else {
        return Ok(0);
    };
    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut bytes = 0;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        if marks.get(&mark::chunk(dataset, handle))?.is_none() {
            continue;
        }
        let location = native::Locator::decode(dataset, handle, row.value())?;
        if same_segment(location.address, candidate) {
            add(
                &mut bytes,
                u64::from(location.stored_bytes) + PAGE_BYTES as u64,
            )?;
        }
    }
    Ok(bytes)
}
