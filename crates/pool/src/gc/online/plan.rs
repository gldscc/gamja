//! Phase 1 non-blocking survey, root marking, and adaptive candidate segment selection.

use crate::{
    gc::{
        add, corrupt,
        mark::{self, OnlineMarks},
        native,
    },
    roots::{RootReason, RootReference},
};
use model::{DatasetId, OperationId, Result};
use std::collections::BTreeMap;
use volume::{PAGE_BYTES, SEGMENT_BYTES, SegmentRef, Snapshot};

#[derive(Default)]
pub(super) struct OnlineSurvey {
    pub(super) stages: u64,
    pub(super) shared_manifests: u64,
    pub(super) locators: u64,
    pub(super) block_references: u64,
    pub(super) extent_refs: u64,
    pub(super) branch_pins: u64,
    pub(super) branch_extents: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CandidateSegment {
    pub(super) segment: SegmentRef,
    live_bytes: u64,
    total_bytes: u64,
}

impl CandidateSegment {
    fn live_ratio_key(&self) -> (u128, SegmentRef) {
        // Order by exact rational `live / total` ascending (most garbage first), tie-breaking by SegmentRef.
        let scaled = if self.total_bytes == 0 {
            u128::MAX
        } else {
            (u128::from(self.live_bytes) * 1_000_000) / u128::from(self.total_bytes)
        };
        (scaled, self.segment)
    }
}

pub(super) fn survey_online(
    source: &Snapshot,
    check: &dyn Fn() -> Result<()>,
) -> Result<OnlineSurvey> {
    let mut survey = OnlineSurvey::default();
    let mut rows = source.try_clone()?.export(None)?;
    let mut seen = 0u64;
    while let Some(row) = rows.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if row.key().starts_with(volume::extent::EXTENT_REF_PREFIX) {
            add(&mut survey.extent_refs, 1)?;
        }
        if row
            .key()
            .starts_with(crate::branch::keys::BRANCH_PIN_PREFIX)
            || row.key().starts_with(crate::backup::WORM_PIN_PREFIX)
        {
            add(&mut survey.branch_pins, 1)?;
        }
        if row
            .key()
            .starts_with(crate::branch::keys::BRANCH_OVERLAY_PREFIX)
            && let Ok((_, user_key)) = crate::branch::keys::decode_branch_overlay_key(row.key())
            && user_key.starts_with(volume::extent::EXTENT_REF_PREFIX)
        {
            add(&mut survey.branch_extents, 1)?;
        }
        if let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        {
            match kind {
                native::SHARED_MANIFEST => add(&mut survey.shared_manifests, 1)?,
                native::STAGE => add(&mut survey.stages, 1)?,
                native::LOCATOR => add(&mut survey.locators, 1)?,
                _ => {}
            }
        }
    }
    Ok(survey)
}

pub(super) fn mark_roots_online(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    has_block_references: bool,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    // 1. Accumulate total indexed payload bytes per segment across all locators.
    let locator_prefix = native::kind_prefix(native::LOCATOR);
    let mut locators = source.try_clone()?.export(Some(&locator_prefix))?;
    let mut seen = 0u64;
    while let Some(row) = locators.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if !row.key().starts_with(&locator_prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let location = native::Locator::decode(dataset, handle, row.value())?;
        let key = mark::segment_total(location.address);
        if volume::journal::is_segment_address(location.address) {
            if marks.get(&key)?.is_none() {
                let size = source.journal_segment_bytes(location.address)?;
                marks.add(&key, size)?;
            }
        } else {
            let total = marks.add(&key, u64::from(location.stored_bytes))?;
            if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
                return Err(corrupt("indexed payload bytes exceed segment capacity"));
            }
        }
    }
    drop(locators);

    // 2. Trace all authoritative live receipts (Objects, Files, Protocol state).
    crate::roots::visit_live_receipts(source, &mut |root| {
        check()?;
        mark_root_receipt(source, marks, root, check)
    })?;

    // 3. Retain in-flight Pending & Prepared blob stages.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = stages.next_row()? {
        check()?;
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
                return Err(corrupt("pending/prepared operation is retired"));
            }
            mark_operation_online(source, marks, dataset, id, &stage, check)?;
        }
    }
    drop(stages);

    // 4. Trace checkpointed block sector journal pins if present.
    if has_block_references {
        let prefix = crate::block::approval::ROOT_PREFIX;
        let mut sectors = source.try_clone()?.export(Some(prefix))?;
        while let Some(row) = sectors.next_row()? {
            check()?;
            if !row.key().starts_with(prefix) {
                break;
            }
            if let Some(address) =
                crate::block::approval::checkpointed_reference(row.key(), row.value())?
            {
                let key = mark::pinned_block_segment(address);
                if marks.get(&key)?.is_none() {
                    let bytes = source.journal_segment_bytes(address)?;
                    marks.insert(&key, bytes)?;
                }
            }
        }
    }

    // 5. Trace live 1-hop `\x82ext/` physical extent references so Online Epoch GC protects
    //    referenced closed segments and reclaims them once deleted and all readers drop.
    let ext_prefix = volume::extent::EXTENT_REF_PREFIX;
    let mut extents = source.try_clone()?.export(Some(ext_prefix))?;
    let mut ext_seen = 0u64;
    while let Some(row) = extents.next_row()? {
        if ext_seen.is_multiple_of(256) {
            check()?;
        }
        ext_seen += 1;
        if !row.key().starts_with(ext_prefix) {
            break;
        }
        let ext = volume::extent::ExtentRef::decode(row.value())?;
        mark_extent_online(source, marks, &ext)?;
    }
    drop(extents);

    // 6. Trace live `\x82ext/` extents & checkpointed block pins inside active `\x82br/` branch overlays.
    crate::branch::visit_branch_live_extents(source, &mut |ext| {
        check()?;
        mark_extent_online(source, marks, &ext)
    })?;
    crate::branch::visit_branch_block_references(source, &mut |address| {
        check()?;
        let key = mark::pinned_block_segment(address);
        if marks.get(&key)?.is_none() {
            let bytes = source.journal_segment_bytes(address)?;
            marks.insert(&key, bytes)?;
        }
        Ok(())
    })?;
    Ok(())
}

fn mark_extent_online(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    ext: &volume::extent::ExtentRef,
) -> Result<()> {
    let total_key = mark::segment_total(ext.address);
    let live_key = mark::segment(ext.address);
    if volume::journal::is_segment_address(ext.address) {
        if marks.get(&total_key)?.is_none() {
            let size = source.journal_segment_bytes(ext.address)?;
            marks.add(&total_key, size)?;
        }
        if marks.get(&live_key)?.is_none() {
            let size = source.journal_segment_bytes(ext.address)?;
            marks.add(&live_key, size)?;
        }
    } else {
        let total = marks.add(&total_key, u64::from(ext.byte_len))?;
        if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(corrupt("extent payload bytes exceed segment capacity"));
        }
        let live = marks.add(&live_key, u64::from(ext.byte_len))?;
        if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(corrupt("live extent bytes exceed segment capacity"));
        }
    }
    Ok(())
}

fn mark_root_receipt(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    root: RootReference,
    check: &dyn Fn() -> Result<()>,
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
    let Some(stage_bytes) = source.get(&native::stage(dataset, id))? else {
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references missing native operation"))
        };
    };
    let stage = native::Stage::decode(&stage_bytes)?;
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
    if root.reason == RootReason::DecisionReplay {
        return Ok(());
    }
    mark_operation_online(source, marks, dataset, id, &stage, check)
}

fn mark_operation_online(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    if !marks.insert(&mark::operation(dataset, id), 1)? {
        return Ok(());
    }
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        shared.check_stage(stage)?;
        if !marks.insert(&mark::manifest(dataset, body), 1)? {
            return Ok(());
        }
    } else if stage.shared.is_some() {
        return Err(corrupt("live shared Manifest has no independent header"));
    }
    let prefix = native::manifest_prefix(dataset, body);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut offset = 0u64;
    let mut chunks = 0u64;
    while let Some(row) = rows.next_row()? {
        check()?;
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
            if marks.insert(&mark::chunk(dataset, item.handle), 1)? {
                let live = marks.add(
                    &mark::segment(location.address),
                    u64::from(location.stored_bytes),
                )?;
                if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
                    return Err(corrupt("live chunk bytes exceed segment capacity"));
                }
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

pub(super) struct CandidateSelectRequest<'a> {
    pub(super) g_mark: u64,
    pub(super) active_cursors: &'a [SegmentRef],
    pub(super) threshold_pct: u8,
    pub(super) has_block_references: bool,
    pub(super) limit: usize,
    pub(super) check: &'a dyn Fn() -> Result<()>,
}

/// Select up to `limit` closed payload segments strictly below `threshold_pct` live ratio,
/// ranked lowest live ratio first in bounded `O(limit)` memory.
pub(super) fn select_candidates(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    req: CandidateSelectRequest<'_>,
) -> Result<Vec<CandidateSegment>> {
    let CandidateSelectRequest {
        g_mark,
        active_cursors,
        threshold_pct,
        has_block_references,
        limit,
        check,
    } = req;
    if threshold_pct == 0 || limit == 0 {
        return Ok(Vec::new());
    }
    let branch_pin = crate::branch::max_active_pin_generation(source)?;
    let worm_pin = crate::backup::max_worm_pin_generation(source)?;
    let max_branch_pin = match (branch_pin, worm_pin) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let mut best: BTreeMap<SegmentRef, CandidateSegment> = BTreeMap::new();
    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut seen = 0u64;
    while let Some(row) = rows.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let loc = native::Locator::decode(dataset, handle, row.value())?;
        if volume::journal::is_segment_address(loc.address) {
            continue;
        }
        let seg = SegmentRef::from_address(loc.address);
        // Conservatively retain segments pinned by active branches, >= G_mark, and active write cursors.
        if seg.generation >= g_mark
            || max_branch_pin.is_some_and(|pin| seg.generation <= pin)
            || active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
        {
            continue;
        }
        if best.contains_key(&seg) {
            continue;
        }
        // Skip segments holding live B+Tree pages or block-pinned journal segments.
        if marks.get(&mark::tree_segment(loc.address))?.is_some() {
            continue;
        }
        if has_block_references
            && marks
                .get(&mark::pinned_block_segment(loc.address))?
                .is_some()
        {
            continue;
        }
        let total = marks.get(&mark::segment_total(loc.address))?.unwrap_or(0);
        if total == 0 {
            continue;
        }
        let live = marks.get(&mark::segment(loc.address))?.unwrap_or(0);
        if live >= total || live * 100 >= total * u64::from(threshold_pct) {
            continue;
        }
        let candidate = CandidateSegment {
            segment: seg,
            live_bytes: live,
            total_bytes: total,
        };
        if best.len() < limit {
            best.insert(seg, candidate);
        } else if let Some((&worst_seg, worst)) =
            best.iter().max_by_key(|(_, entry)| entry.live_ratio_key())
            && candidate.live_ratio_key() < worst.live_ratio_key()
        {
            best.remove(&worst_seg);
            best.insert(seg, candidate);
        }
    }
    let mut ranked: Vec<CandidateSegment> = best.into_values().collect();
    ranked.sort_by_key(CandidateSegment::live_ratio_key);
    Ok(ranked)
}
