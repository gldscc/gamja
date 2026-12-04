use super::super::mark::{self as gc_mark, MarkTable};
use super::super::*;
use super::mark::{mark_block_pin, mark_extent, mark_operation, mark_root_receipt};

pub(crate) struct TracePolicy<'a> {
    pub verify_payloads: bool,
    pub has_block_references: bool,
    pub check_every: u64,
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
    // 1. Accumulate total indexed payload bytes per segment across all locators.
    for_each_native_locator(
        source,
        policy.check_every,
        policy.check,
        |_, _, location| {
            let key = gc_mark::segment_total(location.address);
            let total = if volume::journal::is_segment_address(location.address) {
                if let Some(total) = marks.get_mark(&key)? {
                    total
                } else {
                    let size = source.journal_segment_bytes(location.address)?;
                    marks.add_mark(&key, size)?
                }
            } else {
                marks.add_mark(&key, u64::from(location.stored_bytes))?
            };
            if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
                return Err(Error::corruption(
                    "indexed payload bytes exceed segment capacity",
                ));
            }
            Ok(())
        },
    )?;

    // 2. Trace all authoritative live receipts (Objects, Files, Protocol state, Branches, WORM).
    crate::roots::visit_live_receipts(source, &mut |root| {
        (policy.check)()?;
        mark_root_receipt(source, marks, root, &policy, stats)
    })?;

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
