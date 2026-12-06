use super::super::mark::MarkTable;
use super::super::*;
use super::mark::{mark_block_pin, mark_extent, mark_operation, mark_root_receipt};

pub(crate) struct TracePolicy<'a> {
    pub has_block_references: bool,
    pub verify_manifests: bool,
    pub check: &'a dyn Fn() -> Result<()>,
}

pub(crate) struct TraceOutcome {
    pub has_block_pins: bool,
}

/// Single authoritative live-set tracing pass shared by offline and online GC.
pub(crate) fn live_set(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    policy: TracePolicy<'_>,
    stats: &mut Stats,
) -> Result<TraceOutcome> {
    // 1. Trace all authoritative live receipts (Objects, Files, Protocol state, Branches, WORM).
    crate::roots::visit_live_receipts(source, &mut |root| {
        (policy.check)()?;
        mark_root_receipt(source, marks, root, &policy, stats)
    })?;

    // 2b. Retain committed slab-backed base stages created at or before active branch/WORM pins.
    let branch_pin = crate::branch::max_active_pin_generation(source)?;
    let worm_pin = crate::backup::max_worm_pin_generation(source)?;
    let max_pin_gen = match (branch_pin, worm_pin) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    if let Some(pin_gen) = max_pin_gen {
        let stage_prefix = native::kind_prefix(native::STAGE);
        if source.may_contain_prefix(&stage_prefix) {
            let mut pinned_scan = source.try_clone()?.export(Some(&stage_prefix))?;
            while let Some(row) = pinned_scan.next_row()? {
                (policy.check)()?;
                if !row.key().starts_with(&stage_prefix) {
                    break;
                }
                let (dataset, id) = native::decode_stage(row.key())?;
                let stage = native::Stage::decode(row.value())?;
                if stage.kind != native::StageKind::Committed
                    || stage.logical == 0
                    || native::retired(source, dataset, id)?.is_some()
                {
                    continue;
                }
                let body = stage.manifest_id(id);
                let first_key = native::manifest_prefix(dataset, body);
                let mut mscan = source.try_clone()?.export(Some(&first_key))?;
                if let Some(mrow) = mscan.next_row()?
                    && mrow.key().starts_with(&first_key)
                    && let Ok(block) = native::Block::decode(mrow.value())
                    && block.store_generation != 0
                    && block.store_generation <= pin_gen
                {
                    mark_operation(source, marks, dataset, id, &stage, &policy, stats)?;
                }
            }
        }
    }

    // 3. Retain in-flight Pending & Prepared blob stages.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = stages.next_row()? {
        (policy.check)()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, id) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if matches!(
            stage.kind,
            native::StageKind::Pending | native::StageKind::Prepared
        ) {
            if native::retired(source, dataset, id)?.is_some() {
                return Err(Error::corruption("pending/prepared operation is retired"));
            }
            mark_operation(source, marks, dataset, id, &stage, &policy, stats)?;
        }
    }
    drop(stages);

    // 4. Trace checkpointed block sector journal pins if present.
    let mut has_block_pins = false;
    if policy.has_block_references {
        let prefix = crate::block::approval::ROOT_PREFIX;
        let mut sectors = source.try_clone()?.export(Some(prefix))?;
        while let Some(row) = sectors.next_row()? {
            (policy.check)()?;
            if !row.key().starts_with(prefix) {
                break;
            }
            if let Some(address) =
                crate::block::approval::checkpointed_reference(row.key(), row.value())?
            {
                mark_block_pin(source, marks, address)?;
                has_block_pins = true;
            }
        }
    }

    // 5. Trace live 1-hop `\x82ext/` physical extent references.
    let ext_prefix = volume::extent::EXTENT_REF_PREFIX;
    let mut extents = source.try_clone()?.export(Some(ext_prefix))?;
    let mut ext_seen = 0u64;
    while let Some(row) = extents.next_row()? {
        if ext_seen.is_multiple_of(256) {
            (policy.check)()?;
        }
        ext_seen += 1;
        if !row.key().starts_with(ext_prefix) {
            break;
        }
        let ext = volume::extent::ExtentRef::decode(row.value())?;
        mark_extent(source, marks, &ext)?;
    }
    drop(extents);

    // 6. Trace live `\x82ext/` extents & checkpointed block pins inside active `\x82br/` overlays.
    crate::branch::visit_branch_live_extents(source, &mut |ext| {
        (policy.check)()?;
        mark_extent(source, marks, &ext)
    })?;
    crate::branch::visit_branch_block_references(source, &mut |address| {
        (policy.check)()?;
        mark_block_pin(source, marks, address)?;
        has_block_pins = true;
        Ok(())
    })?;

    Ok(TraceOutcome { has_block_pins })
}
