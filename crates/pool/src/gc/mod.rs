//! Offline and non-blocking online epoch-guarded GC, sparse relocation, and reclamation.
mod mark;
pub mod online;
pub use online::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot};
mod repack;
pub use repack::repack_indexed;
mod rewrite;
mod trace;
use crate::{Pool, blob::gc as native};
use model::{Error, Result};
use volume::{PAGE_BYTES, SEGMENT_BYTES, Snapshot, tree::BulkEstimate};

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub max_mark_pages: u64,
    pub max_probes: u64,
    /// Relocate payload extents with less than this percentage of live stored chunk bytes.
    pub relocate_below_percent: u8,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            max_mark_pages: 262_144,
            max_probes: 4096,
            relocate_below_percent: 50,
        }
    }
}
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub source_generation: u64,
    pub published_generation: u64,
    pub input_rows: u64,
    pub output_rows: u64,
    pub marked_operations: u64,
    pub marked_shared_manifests: u64,
    pub marked_chunks: u64,
    pub scratch_pages: u64,
    pub pruned_manifest_blocks: u64,
    pub pruned_shared_manifests: u64,
    pub pruned_locators: u64,
    pub pruned_hash_entries: u64,
    pub retired_operations: u64,
    pub copied_chunks: u64,
    pub copied_bytes: u64,
    pub reclaimed_journal_segments: u64,
    pub physical: volume::device::CollectionStats,
}
#[derive(Default)]
struct Survey {
    rows: u64,
    stages: u64,
    shared_manifests: u64,
    locators: u64,
    block_references: u64,
    extent_refs: u64,
    estimate: BulkEstimate,
}
fn add(target: &mut u64, value: u64) -> Result<()> {
    *target = target
        .checked_add(value)
        .ok_or(Error::InvalidArgument("GC counter overflow"))?;
    Ok(())
}
fn corrupt(message: &str) -> Error {
    Error::Corruption(message.into())
}

/// Prefix-scan all native blob `LOCATOR` rows in `source`, invoking `check` every `check_every`
/// rows (when `check_every > 0`) and passing each decoded `(dataset, handle, locator)` to `visit`.
pub(super) fn for_each_native_locator(
    source: &Snapshot,
    check_every: u64,
    check: &dyn Fn() -> Result<()>,
    mut visit: impl FnMut(model::DatasetId, u64, native::Locator) -> Result<()>,
) -> Result<()> {
    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut seen = 0u64;
    while let Some(row) = rows.next_row()? {
        if check_every > 0 && seen.is_multiple_of(check_every) {
            check()?;
        }
        seen += 1;
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let location = native::Locator::decode(dataset, handle, row.value())?;
        visit(dataset, handle, location)?;
    }
    Ok(())
}

/// Validate a root receipt against native blob stage/retired state and classify whether it retains
/// its operation body (`Some`) or is a non-retaining [`crate::roots::RootReason::DecisionReplay`]
/// entry (`None`).
pub(super) fn resolve_live_root_stage(
    source: &Snapshot,
    root: crate::roots::RootReference,
) -> Result<Option<(model::DatasetId, model::OperationId, native::Stage)>> {
    let receipt = root.receipt;
    let dataset = receipt.dataset_id;
    let id = receipt.operation_id;
    if let Some(retired) = native::retired(source, dataset, id)? {
        if retired != receipt {
            return Err(corrupt("retired replay receipt differs"));
        }
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(corrupt("live root references collected body"))
        };
    }
    let Some(stage_bytes) = source.get(&native::stage(dataset, id))? else {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(corrupt("live root references missing native operation"))
        };
    };
    let stage = native::Stage::decode(&stage_bytes)?;
    if stage.kind == native::StageKind::Aborted {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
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
    if root.reason == crate::roots::RootReason::DecisionReplay {
        return Ok(None);
    }
    Ok(Some((dataset, id, stage)))
}

/// Requires successful Pool::drain and closed protocol admission. The owner remains drained.
/// Any failure before root publication rolls back unacknowledged output; ambiguous I/O fences it.
pub fn collect(pool: &Pool, options: Options) -> Result<Stats> {
    model::io::with_class(model::io::Class::Background, || {
        collect_with_publish_hook(pool, options, |_| Ok(()))
    })
}
pub(crate) fn collect_with_publish_hook(
    pool: &Pool,
    options: Options,
    before_publish: impl FnOnce(&mut volume::device::Group) -> Result<()>,
) -> Result<Stats> {
    collect_marked(pool, options, before_publish, |_, _| Ok(0))
}

pub(crate) fn collect_shared<F, D, const SLOTS: usize>(
    pool: &Pool,
    executor: &mut volume::journal::approval::Executor<F, D, SLOTS>,
    options: Options,
    timeout: std::time::Duration,
) -> Result<Stats> {
    validate_options(options)?;
    executor.drain(timeout)?;
    model::io::with_class(model::io::Class::Background, || {
        collect_marked(
            pool,
            options,
            |_| Ok(()),
            |maintenance, keep| executor.reclaim_segments(maintenance, keep),
        )
    })
}

pub(crate) fn validate_options(options: Options) -> Result<()> {
    if options.max_mark_pages == 0
        || options.max_probes == 0
        || options.relocate_below_percent > 100
    {
        return Err(Error::InvalidArgument("invalid GC limits"));
    }
    Ok(())
}

fn collect_marked(
    pool: &Pool,
    options: Options,
    before_publish: impl FnOnce(&mut volume::device::Group) -> Result<()>,
    reclaim: impl FnOnce(
        &volume::Maintenance<'_>,
        &mut dyn FnMut(volume::Address) -> Result<bool>,
    ) -> Result<u64>,
) -> Result<Stats> {
    validate_options(options)?;
    sweep_indexed(pool)?;
    pool.raw_store().maintenance(|session| {
        let _memory = session.reserve_memory(6 * 1024 * 1024)?;
        let source = session.snapshot()?;
        let survey = survey(&source)?;
        let maximum = survey
            .locators
            .checked_mul(3)
            .and_then(|count| count.checked_add(survey.stages))
            .and_then(|count| count.checked_add(survey.shared_manifests))
            .and_then(|count| count.checked_add(survey.block_references))
            .and_then(|count| count.checked_add(survey.extent_refs.saturating_mul(2)))
            .ok_or(Error::InvalidArgument("GC mark bound overflow"))?;
        let pages = mark::Marks::pages_for(maximum)?;
        if pages > options.max_mark_pages {
            return Err(Error::ResourceExhausted(
                "GC mark scratch limit exceeded".into(),
            ));
        }
        let tree_pages = survey.estimate.pages_upper_bound()?;
        let per_segment = (SEGMENT_BYTES - PAGE_BYTES as u64) / PAGE_BYTES as u64;
        let metadata_segments = tree_pages.div_ceil(per_segment);
        let scratch_segments = pages.div_ceil(per_segment);
        let available = session
            .group()
            .empty_segment_capacity((SEGMENT_BYTES - PAGE_BYTES as u64) as usize)?;
        if available
            < metadata_segments
                .checked_add(scratch_segments)
                .ok_or(Error::InvalidArgument("GC space bound overflow"))?
        {
            return Err(Error::ResourceExhausted(
                "insufficient empty extents for GC scratch and root rewrite; grow or reclaim first"
                    .into(),
            ));
        }
        let mut marks = mark::Marks::create(session.group(), pages, options.max_probes)?;
        let mut stats = Stats {
            source_generation: source.generation(),
            input_rows: survey.rows,
            scratch_pages: pages,
            ..Default::default()
        };
        trace::roots(&source, &mut marks, session.group(), &mut stats)?;
        let has_block_references = survey.block_references != 0;
        if has_block_references {
            trace::block_segments(&source, &mut marks, session.group())?;
        }
        let relocation = trace::candidate(
            &source,
            &marks,
            options.relocate_below_percent,
            has_block_references,
        )?;
        let copy_bound = relocation.as_ref().map_or(0, |plan| plan.copy_bound);
        let candidate = relocation.map(|plan| plan.address);
        // Scratch gets its own extents. No temporary mark page may share a final tree extent.
        session.group().seal_metadata_segments()?;
        if let Some(candidate) = candidate
            && !volume::journal::is_segment_address(candidate)
        {
            session.group().retire_data_segment(candidate)?;
        }
        let available = session
            .group()
            .empty_segment_capacity((SEGMENT_BYTES - PAGE_BYTES as u64) as usize)?;
        let data_segments =
            copy_bound.div_ceil(SEGMENT_BYTES - PAGE_BYTES as u64 - model::cdc::MAX_BYTES as u64);
        if available
            < metadata_segments
                .checked_add(data_segments)
                .ok_or(Error::InvalidArgument("GC space bound overflow"))?
        {
            return Err(Error::ResourceExhausted(
                "insufficient empty extents for GC relocation and root rewrite".into(),
            ));
        }
        let root = rewrite::run(&source, &marks, session.group(), candidate, &mut stats)?;
        drop(source);
        before_publish(session.group())?;
        stats.published_generation = session.group().commit(root.root())?;
        stats.reclaimed_journal_segments = reclaim(session, &mut |address| {
            if has_block_references && marks.get(&mark::pinned_block_segment(address))?.is_some() {
                return Ok(true);
            }
            if candidate.is_some_and(|chosen| trace::same_segment(chosen, address)) {
                return Ok(false);
            }
            Ok(marks.get(&mark::segment(address))?.is_some())
        })?;
        drop(marks);
        stats.physical = session
            .group()
            .collect_segments(|reader, emit| visit_group_payloads(reader, reader.root(), emit))?;
        Ok(stats)
    })
}
fn survey(source: &Snapshot) -> Result<Survey> {
    let mut survey = Survey::default();
    let mut rows = source.try_clone()?.export(None)?;
    while let Some(row) = rows.next_row()? {
        add(&mut survey.rows, 1)?;
        survey.estimate.add(row.key().len(), row.value().len())?;
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        {
            match kind {
                native::SHARED_MANIFEST => {
                    native::decode_shared_manifest_key(row.key())?;
                    native::SharedManifest::decode(row.value())?;
                    add(&mut survey.shared_manifests, 1)?;
                }
                native::STAGE => {
                    let (dataset, operation) = native::decode_stage(row.key())?;
                    let stage = native::Stage::decode(row.value())?;
                    add(&mut survey.stages, 1)?;
                    if stage.kind == native::StageKind::Committed
                        && native::retired(source, dataset, operation)?.is_none()
                    {
                        survey
                            .estimate
                            .add(native::retired_key(dataset, operation).len(), 41)?;
                    }
                }
                native::LOCATOR => {
                    let (dataset, handle) = native::decode_locator(row.key())?;
                    native::Locator::decode(dataset, handle, row.value())?;
                    add(&mut survey.locators, 1)?;
                }
                native::INDEX => {
                    native::decode_index_key(row.key())?;
                    native::handle(row.value())?;
                }
                native::MANIFEST => {
                    native::decode_manifest_key(row.key())?;
                    native::Block::decode(row.value())?;
                }
                b'v' => {
                    if row.key().len() != native::PREFIX.len() + 1 || row.value() != native::SCHEMA
                    {
                        return Err(corrupt("invalid native Blob schema"));
                    }
                }
                b'o' => {
                    if row.key().len() != native::PREFIX.len() + 1 || row.value().len() != 16 {
                        return Err(corrupt("invalid native operation counter"));
                    }
                }
                b'h' => {
                    if row.key().len() != native::PREFIX.len() + 9 {
                        return Err(corrupt("invalid native handle counter key"));
                    }
                    native::handle(row.value())?;
                }
                _ => return Err(corrupt("unknown native Blob physical-reference record")),
            }
        } else if row.key().starts_with(volume::extent::EXTENT_REF_PREFIX) {
            volume::extent::ExtentRef::decode(row.value())?;
            add(&mut survey.extent_refs, 1)?;
        } else if row.key().starts_with(native::RETIRED) {
            let (dataset, operation) = native::decode_retired_key(row.key())?;
            let receipt = native::decode_retired(dataset, operation, row.value())?;
            let stage = source
                .get(&native::stage(dataset, operation))?
                .ok_or_else(|| corrupt("retired body has no immutable stage identity"))?;
            let stage = native::Stage::decode(&stage)?;
            if stage.kind != native::StageKind::Committed
                || stage.receipt(dataset, operation)? != receipt
            {
                return Err(corrupt(
                    "retired body identity differs from committed stage",
                ));
            }
        }
    }
    if source.get(trace::CURSOR)?.is_none() {
        survey
            .estimate
            .add(trace::CURSOR.len(), volume::Address::ENCODED_BYTES)?;
    }
    Ok(survey)
}

/// Allocation-free conservative sweep for low-space recovery. Keeps every currently indexed
/// payload and current raw KV root; it only reclaims obsolete COW/unindexed physical extents.
pub fn sweep_indexed(pool: &Pool) -> Result<volume::device::CollectionStats> {
    pool.raw_store()
        .collect_segments(|source, emit| visit_group_payloads(source, source.root(), emit))
}

pub fn try_sweep_indexed(
    store: &volume::Store,
    mark_time: std::time::Duration,
) -> Result<Option<volume::device::CollectionStats>> {
    store.try_collect_segments(mark_time, |source, emit, check| {
        visit_group_payloads_checked(source, source.root(), check, emit)
    })
}

fn visit_group_payloads(
    reader: &impl volume::page::PageRead,
    root: Option<volume::Address>,
    emit: &mut dyn FnMut(volume::Address, usize) -> Result<()>,
) -> Result<()> {
    visit_group_payloads_checked(reader, root, &|| Ok(()), emit)
}

pub(crate) fn visit_group_payloads_checked(
    reader: &impl volume::page::PageRead,
    root: Option<volume::Address>,
    check: &dyn Fn() -> Result<()>,
    emit: &mut dyn FnMut(volume::Address, usize) -> Result<()>,
) -> Result<()> {
    crate::blob::references::visit_checked(reader, root, check, &mut |address, bytes| {
        if !volume::journal::is_segment_address(address) {
            emit(address, bytes)?;
        }
        Ok(())
    })?;
    volume::extent::visit_extent_refs_checked(reader, root, check, emit)
}

#[cfg(test)]
mod tests;
