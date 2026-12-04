//! Offline and non-blocking online epoch-guarded GC, sparse relocation, and reclamation.
mod mark;
pub mod online;
pub use online::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot};
mod prune;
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

impl Stats {
    pub(super) fn record_marked_operation(&mut self) -> Result<()> {
        add(&mut self.marked_operations, 1)
    }

    pub(super) fn record_marked_shared_manifest(&mut self) -> Result<()> {
        add(&mut self.marked_shared_manifests, 1)
    }

    pub(super) fn record_marked_chunk(&mut self) -> Result<()> {
        add(&mut self.marked_chunks, 1)
    }

    pub(super) fn record_retired_operation(&mut self) -> Result<()> {
        add(&mut self.retired_operations, 1)
    }

    pub(super) fn record_pruned_shared_manifest(&mut self) -> Result<()> {
        add(&mut self.pruned_shared_manifests, 1)
    }

    pub(super) fn record_pruned_manifest_block(&mut self) -> Result<()> {
        add(&mut self.pruned_manifest_blocks, 1)
    }

    pub(super) fn record_pruned_locator(&mut self) -> Result<()> {
        add(&mut self.pruned_locators, 1)
    }

    pub(super) fn record_pruned_hash_entry(&mut self) -> Result<()> {
        add(&mut self.pruned_hash_entries, 1)
    }

    pub(super) fn record_copied_chunk(&mut self, bytes: u64) -> Result<()> {
        add(&mut self.copied_chunks, 1)?;
        add(&mut self.copied_bytes, bytes)
    }

    pub(super) fn record_output_row(&mut self) -> Result<()> {
        add(&mut self.output_rows, 1)
    }
}

pub(super) fn add(target: &mut u64, value: u64) -> Result<()> {
    *target = target
        .checked_add(value)
        .ok_or(Error::InvalidArgument("GC counter overflow".into()))?;
    Ok(())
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
            return Err(Error::corruption("retired replay receipt differs"));
        }
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption("live root references collected body"))
        };
    }
    let Some(stage_bytes) = source.get(&native::stage(dataset, id))? else {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption(
                "live root references missing native operation",
            ))
        };
    };
    let stage = native::Stage::decode(&stage_bytes)?;
    if stage.kind == native::StageKind::Aborted {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption("live root references aborted operation"))
        };
    }
    if stage.kind == native::StageKind::Pending || stage.receipt(dataset, id)? != receipt {
        return Err(Error::corruption(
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
        return Err(Error::InvalidArgument("invalid GC limits".into()));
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
        let survey = trace::survey_snapshot(&source, trace::SurveyMode::StrictOffline, &|| Ok(()))?;
        let maximum = survey.mark_bound(0)?;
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
                .ok_or(Error::InvalidArgument("GC space bound overflow".into()))?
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
        let trace_outcome = {
            let mut offline_marks = mark::OfflineMarks {
                marks: &mut marks,
                group: session.group(),
            };
            trace::live_set(
                &source,
                &mut offline_marks,
                trace::TracePolicy {
                    verify_payloads: true,
                    has_block_references: survey.block_references != 0,
                    check_every: 0,
                    check: &|| Ok(()),
                },
                &mut stats,
            )?
        };
        let relocation = {
            let mut ro_marks = mark::ReadOnlyMarks(&marks);
            trace::candidate(
                &source,
                &mut ro_marks,
                options.relocate_below_percent,
                trace_outcome.has_block_pins,
            )?
        };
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
                .ok_or(Error::InvalidArgument("GC space bound overflow".into()))?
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
            if trace_outcome.has_block_pins
                && marks.get(&mark::pinned_block_segment(address))?.is_some()
            {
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
