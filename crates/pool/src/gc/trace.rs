use super::*;
use crate::roots::RootReference;
use mark::{MarkRead, MarkTable};
use model::{DatasetId, OperationId};

pub(super) const CURSOR: &[u8] = b"\x80pool/gc/relocation-cursor";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SurveyMode {
    StrictOffline,
    FastOnline,
}

#[derive(Default)]
pub(super) struct Survey {
    pub rows: u64,
    pub stages: u64,
    pub shared_manifests: u64,
    pub locators: u64,
    pub block_references: u64,
    pub extent_refs: u64,
    pub branch_pins: u64,
    pub branch_extents: u64,
    pub estimate: BulkEstimate,
}

impl Survey {
    pub(super) fn mark_bound(&self, slack: u64) -> Result<u64> {
        self.locators
            .checked_mul(4)
            .and_then(|c| c.checked_add(self.stages))
            .and_then(|c| c.checked_add(self.shared_manifests))
            .and_then(|c| c.checked_add(self.block_references))
            .and_then(|c| c.checked_add(self.extent_refs.saturating_mul(2)))
            .and_then(|c| c.checked_add(self.branch_pins))
            .and_then(|c| c.checked_add(self.branch_extents.saturating_mul(2)))
            .and_then(|c| c.checked_add(slack))
            .ok_or(Error::InvalidArgument("GC mark bound overflow".into()))
    }
}

pub(super) struct TracePolicy<'a> {
    pub verify_payloads: bool,
    pub has_block_references: bool,
    pub check_every: u64,
    pub check: &'a dyn Fn() -> Result<()>,
}

pub(super) struct TraceOutcome {
    pub has_block_pins: bool,
}

/// Single authoritative snapshot survey shared by offline and online GC.
pub(super) fn survey_snapshot(
    source: &Snapshot,
    mode: SurveyMode,
    check: &dyn Fn() -> Result<()>,
) -> Result<Survey> {
    let mut survey = Survey::default();
    let mut rows = source.try_clone()?.export(None)?;
    let strict = mode == SurveyMode::StrictOffline;
    while let Some(row) = rows.next_row()? {
        if survey.rows.is_multiple_of(256) {
            check()?;
        }
        add(&mut survey.rows, 1)?;
        if strict {
            survey.estimate.add(row.key().len(), row.value().len())?;
        }
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if row.key().starts_with(volume::extent::EXTENT_REF_PREFIX) {
            if strict {
                volume::extent::ExtentRef::decode(row.value())?;
            }
            add(&mut survey.extent_refs, 1)?;
        }
        if row.key().starts_with(branch::keys::PIN)
            || row.key().starts_with(crate::backup::WORM_PIN_PREFIX)
        {
            add(&mut survey.branch_pins, 1)?;
        }
        if row.key().starts_with(branch::keys::OVERLAY)
            && let Ok((_, user_key)) = branch::keys::decode_branch_overlay_key(row.key())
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
                native::SHARED_MANIFEST => {
                    if strict {
                        native::decode_shared_manifest_key(row.key())?;
                        native::SharedManifest::decode(row.value())?;
                    }
                    add(&mut survey.shared_manifests, 1)?;
                }
                native::STAGE => {
                    add(&mut survey.stages, 1)?;
                    if strict {
                        let (dataset, operation) = native::decode_stage(row.key())?;
                        let stage = native::Stage::decode(row.value())?;
                        if stage.kind == native::StageKind::Committed
                            && native::retired(source, dataset, operation)?.is_none()
                        {
                            survey
                                .estimate
                                .add(native::retired_key(dataset, operation).len(), 41)?;
                        }
                    }
                }
                native::LOCATOR => {
                    if strict {
                        let (dataset, handle) = native::decode_locator(row.key())?;
                        native::Locator::decode(dataset, handle, row.value())?;
                    }
                    add(&mut survey.locators, 1)?;
                }
                native::INDEX if strict => {
                    native::decode_index_key(row.key())?;
                    native::handle(row.value())?;
                }
                native::MANIFEST if strict => {
                    native::decode_manifest_key(row.key())?;
                    native::Block::decode(row.value())?;
                }
                b'v' if strict => {
                    if row.key().len() != native::PREFIX.len() + 1 || row.value() != native::SCHEMA
                    {
                        return Err(Error::corruption("invalid native Blob schema"));
                    }
                }
                b'o' if strict => {
                    if row.key().len() != native::PREFIX.len() + 1 || row.value().len() != 16 {
                        return Err(Error::corruption("invalid native operation counter"));
                    }
                }
                b'h' if strict => {
                    if row.key().len() != native::PREFIX.len() + 9 {
                        return Err(Error::corruption("invalid native handle counter key"));
                    }
                    native::handle(row.value())?;
                }
                _ if strict => {
                    return Err(Error::corruption(
                        "unknown native Blob physical-reference record",
                    ));
                }
                _ => {}
            }
        } else if strict && row.key().starts_with(native::RETIRED) {
            let (dataset, operation) = native::decode_retired_key(row.key())?;
            let receipt = native::decode_retired(dataset, operation, row.value())?;
            let stage = source
                .get(&native::stage(dataset, operation))?
                .ok_or_else(|| Error::corruption("retired body has no immutable stage identity"))?;
            let stage = native::Stage::decode(&stage)?;
            if stage.kind != native::StageKind::Committed
                || stage.receipt(dataset, operation)? != receipt
            {
                return Err(Error::corruption(
                    "retired body identity differs from committed stage",
                ));
            }
        }
    }
    if strict && source.get(CURSOR)?.is_none() {
        survey
            .estimate
            .add(CURSOR.len(), volume::Address::ENCODED_BYTES)?;
    }
    Ok(survey)
}

/// Return the highest generation pinned by active COW branches or WORM locks.
pub(super) fn max_pinned_generation(source: &Snapshot) -> Result<Option<u64>> {
    let branch_pin = crate::branch::max_active_pin_generation(source)?;
    let worm_pin = crate::backup::max_worm_pin_generation(source)?;
    Ok(match (branch_pin, worm_pin) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    })
}

/// Single authoritative live-set tracing pass shared by offline and online GC.
pub(super) fn live_set(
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
            let key = mark::segment_total(location.address);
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

fn mark_block_pin(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    address: volume::Address,
) -> Result<()> {
    let key = mark::pinned_block_segment(address);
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

fn mark_extent(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    ext: &volume::extent::ExtentRef,
) -> Result<()> {
    let total_key = mark::segment_total(ext.address);
    let live_key = mark::segment(ext.address);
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

fn mark_root_receipt(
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

fn mark_operation(
    source: &Snapshot,
    marks: &mut impl MarkTable,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    policy: &TracePolicy<'_>,
    stats: &mut Stats,
) -> Result<()> {
    if !marks.insert_mark(&mark::operation(dataset, id), 1)? {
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
        if !marks.insert_mark(&mark::manifest(dataset, body), 1)? {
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
            if marks.insert_mark(&mark::chunk(dataset, item.handle), 1)? {
                if policy.verify_payloads {
                    // Verify each unique physical chunk once, rather than rereading every logical duplicate.
                    native::chunk(source, location)?;
                }
                let live = marks.add_mark(
                    &mark::segment(location.address),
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

/// Evaluate shared segment relocation eligibility against pin rules and `threshold_pct`.
/// Returns `Some((live_bytes, total_bytes))` if the segment qualifies for relocation.
pub(super) fn segment_relocation_stats(
    marks: &mut impl MarkRead,
    address: volume::Address,
    threshold_pct: u8,
    max_pin: Option<u64>,
    has_block_pins: bool,
    require_live_mark: bool,
) -> Result<Option<(u64, u64)>> {
    if max_pin.is_some_and(|pin| address.generation <= pin) {
        return Ok(None);
    }
    if has_block_pins
        && volume::journal::is_segment_address(address)
        && marks
            .get_mark(&mark::pinned_block_segment(address))?
            .is_some()
    {
        // The Blob relocator cannot change Block tree references.
        return Ok(None);
    }
    let live = match marks.get_mark(&mark::segment(address))? {
        Some(live) => live,
        None if !require_live_mark => 0,
        None => return Err(Error::corruption("marked chunk has no live segment count")),
    };
    let total = match marks.get_mark(&mark::segment_total(address))? {
        Some(total) if total > 0 => total,
        Some(_) => return Ok(None),
        None if !require_live_mark => return Ok(None),
        None => return Err(Error::corruption("segment has no total payload count")),
    };
    if live >= total || live * 100 >= total * u64::from(threshold_pct) {
        return Ok(None);
    }
    Ok(Some((live, total)))
}

fn identity(address: volume::Address) -> (u32, u64, u64) {
    (address.device, address.segment, address.generation)
}

pub(super) fn same_segment(left: volume::Address, right: volume::Address) -> bool {
    identity(left) == identity(right)
}

pub(super) struct Relocation {
    pub address: volume::Address,
    pub copy_bound: u64,
}

fn consider(best: &mut Option<Relocation>, address: volume::Address, bytes: u64) -> Result<()> {
    let best = best.get_or_insert(Relocation {
        address,
        copy_bound: 0,
    });
    match identity(address).cmp(&identity(best.address)) {
        std::cmp::Ordering::Greater => return Ok(()),
        std::cmp::Ordering::Equal => {}
        std::cmp::Ordering::Less => {
            // Segment eligibility is fixed for this walk. A new minimum has
            // not appeared before, so no earlier live locator was missed.
            best.address = address;
            best.copy_bound = 0;
        }
    }
    add(&mut best.copy_bound, bytes)
}

/// Offline single-segment relocation selector using persistent cursor wraparound.
pub(super) fn candidate(
    source: &Snapshot,
    marks: &mut impl MarkRead,
    percent: u8,
    has_block_pins: bool,
) -> Result<Option<Relocation>> {
    if percent == 0 {
        return Ok(None);
    }
    let after = source
        .get(CURSOR)?
        .map(|value| volume::Address::decode(&value))
        .transpose()?;
    let max_branch_pin = max_pinned_generation(source)?;
    let mut wrapped = None;
    let mut following = None;
    for_each_native_locator(source, 0, &|| Ok(()), |dataset, handle, mut location| {
        if marks.get_mark(&mark::chunk(dataset, handle))?.is_none() {
            return Ok(());
        }
        if segment_relocation_stats(
            marks,
            location.address,
            percent,
            max_branch_pin,
            has_block_pins,
            true,
        )?
        .is_none()
        {
            return Ok(());
        }
        location.address.offset = PAGE_BYTES as u32;
        let address = location.address;
        let bytes = u64::from(location.stored_bytes) + PAGE_BYTES as u64;
        if after.is_none_or(|value| identity(address) > identity(value)) {
            consider(&mut following, address, bytes)?;
        } else {
            consider(&mut wrapped, address, bytes)?;
        }
        Ok(())
    })?;
    Ok(following.or(wrapped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_segment_keeps_each_interleaved_copy_charge() -> Result<()> {
        let address = |device, segment, generation| volume::Address {
            device,
            segment,
            generation,
            offset: PAGE_BYTES as u32,
        };
        let chosen = address(0, 7, 3);
        let visits = [
            (address(1, 0, 1), 1),
            (address(0, 8, 1), 2),
            (chosen, 3),
            (address(0, 7, 4), 4),
            (chosen, 5),
            (address(2, 0, 1), 6),
            (chosen, 7),
        ];
        for rotating_start in 0..visits.len() {
            let mut best = None;
            for &(address, bytes) in visits
                .iter()
                .cycle()
                .skip(rotating_start)
                .take(visits.len())
            {
                consider(&mut best, address, bytes)?;
            }
            let best = best.unwrap();
            assert_eq!(best.address, chosen);
            assert_eq!(best.copy_bound, 15);
        }
        Ok(())
    }
}
