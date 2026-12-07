use super::super::mark::MarkTable;
use super::super::*;
use super::mark::{mark_block_pin, mark_operation, mark_root_receipt};
use contracts::slab::ExtentRootVisitor;
use std::sync::Arc;

pub(crate) struct TracePolicy<'a> {
    pub has_block_references: bool,
    pub verify_manifests: bool,
    pub extent_visitors: &'a [Arc<dyn ExtentRootVisitor>],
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

    // 5. Trace checkpointed block pins inside active `\x82br/` overlays.
    crate::branch::visit_branch_block_references(source, &mut |address| {
        (policy.check)()?;
        mark_block_pin(source, marks, address)?;
        has_block_pins = true;
        Ok(())
    })?;

    // 6. Trace registered external `ExtentRootVisitor` domains (Table, RDB, SQS, etc.)
    //    so GC and reverse-scrubbing validate 100% of live `SlabPort` `ExtentPtr` roots.
    let store_id = Some(source.id());
    for visitor in policy.extent_visitors {
        visitor.visit_extent_roots(store_id, &mut |root: contracts::slab::TracedExtentRoot| {
            (policy.check)()?;
            root.ptr.validate()?;
            stats.traced_extent_roots = stats.traced_extent_roots.saturating_add(1);
            Ok(())
        })?;
    }

    Ok(TraceOutcome { has_block_pins })
}
