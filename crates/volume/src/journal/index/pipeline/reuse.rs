//! Retire a bounded prefix of a fixed-size pipeline journal.
use super::{Error, Extent, PAGE_BYTES, PREFIX, PipelinePageIndex, Result, corrupt, decode, live};
use crate::journal::Record;
use crate::journal::pipeline::{PayloadLayout, PipelineReuseReader};
use crate::{
    Snapshot, Store,
    budget::{BACKEND_WORKING_BYTES, MemoryLease},
    tree::{CURSOR_WORKING_BYTES, Mutation, Tree},
};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_KEY: usize = PREFIX.len() + 16 + live::KEY_BYTES;
const MAX_BATCH: usize = 24;
const FALLBACK_BATCH: usize = 16;
const REUSE_LOCATOR_BYTES: usize = 192 * 1024;

struct Replacement {
    candidate: Candidate,
    body: [u8; PAGE_BYTES],
}

#[derive(Clone, Copy)]
struct Candidate {
    key: [u8; MAX_KEY],
    key_len: usize,
    extent: Extent,
}

impl Candidate {
    fn key(&self) -> &[u8] {
        &self.key[..self.key_len]
    }
}

#[derive(Default)]
struct ReuseTiming {
    matched_ns: u64,
    loaded_ns: u64,
    prepared: bool,
}

struct ReuseBatch {
    through: u64,
    records: usize,
    pages: usize,
    candidates: Option<[Candidate; MAX_BATCH]>,
}

impl ReuseBatch {
    fn push(&mut self, candidate: Candidate) -> Result<()> {
        let candidates = self
            .candidates
            .get_or_insert_with(|| [candidate; MAX_BATCH]);
        let slot = candidates
            .get_mut(self.pages)
            .ok_or_else(|| corrupt("pipeline reuse candidates exceed the page bound"))?;
        *slot = candidate;
        self.pages += 1;
        Ok(())
    }
}

struct ReuseLocator {
    sequence: u64,
    candidate: Candidate,
}

struct ReuseLocators {
    entries: Vec<ReuseLocator>,
    end: u64,
    memory: MemoryLease,
}

impl ReuseLocators {
    fn push(&mut self, locator: ReuseLocator) -> bool {
        let entries = &mut self.entries;
        if entries.len() == entries.capacity() {
            let capacity = (entries.len() * 2)
                .max(MAX_BATCH)
                .min(REUSE_LOCATOR_BYTES / size_of::<ReuseLocator>());
            let bytes = capacity * size_of::<ReuseLocator>();
            // Growth may briefly have both old and new allocations.
            if capacity == entries.len()
                || self.memory.resize(self.memory.bytes() + bytes).is_err()
                || entries.try_reserve_exact(capacity - entries.len()).is_err()
            {
                return false;
            }
            self.memory
                .resize(bytes)
                .expect("shrinking reuse locator lease");
        }
        entries.push(locator);
        true
    }
}

pub struct PipelineReusePlan {
    journal: PipelineReuseReader,
    store: Arc<Store>,
    window: Arc<PipelineReuseWindow>,
    prefix: [u8; PREFIX.len() + 16],
    floor: u64,
    batch: usize,
}

pub struct PipelinePreparedReuse {
    window: Arc<PipelineReuseWindow>,
    floor: u64,
    through: u64,
    records: usize,
    replacements: Vec<Replacement>,
    _memory: MemoryLease,
}

impl PipelineReusePlan {
    /// Verify live-body candidates off the request lane. Publication still needs the current index.
    pub fn read(self) -> Result<PipelinePreparedReuse> {
        crate::device::JournalPhase::BlockRollover.observe_store(|| {
            let plan = match self.window.locator_plan(self.floor, self.batch)? {
                Some(plan) => plan,
                None => {
                    plan_reuse_batch(&self.prefix, &self.window, self.floor, self.batch, |seq| {
                        self.journal.retained_record(seq)
                    })?
                }
            };
            let mut candidates = plan.candidates;
            let candidates = candidates
                .as_mut()
                .map_or(&mut [][..], |c| &mut c[..plan.pages]);
            candidates.sort_unstable_by(|a, b| a.key().cmp(b.key()));
            let (replacements, memory) =
                load_replacements(&self.store, candidates.iter().copied(), |extent, body| {
                    self.journal.read_payload(extent, body)
                })?;
            Ok(PipelinePreparedReuse {
                window: self.window,
                floor: self.floor,
                through: plan.through,
                records: plan.records,
                replacements,
                _memory: memory,
            })
        })
    }
}

/// Conservative set of live record slots from one checkpointed window.
/// Later changes can replace references from this window but only create newer ones.
pub struct PipelineReuseWindow {
    first: u64,
    end: u64,
    live: Vec<u64>,
    locators: Option<ReuseLocators>,
    _memory: MemoryLease,
}

impl PipelineReuseWindow {
    fn new(store: &Store, floor: u64, end: u64) -> Result<Self> {
        let words = usize::try_from((end - floor).div_ceil(64)).map_err(|_| {
            Error::ResourceExhausted("pipeline reuse map exceeds address space".into())
        })?;
        let bytes = words.checked_mul(size_of::<u64>()).ok_or_else(|| {
            Error::ResourceExhausted("pipeline reuse map exceeds address space".into())
        })?;
        let memory = store.reserve_memory(bytes + size_of::<Self>() + 2 * size_of::<usize>())?;
        let mut live = Vec::new();
        live.try_reserve_exact(words)
            .map_err(|_| Error::ResourceExhausted("pipeline reuse map allocation failed".into()))?;
        live.resize(words, 0);
        Ok(Self {
            first: floor + 1,
            end,
            live,
            locators: None,
            _memory: memory,
        })
    }

    fn mark(&mut self, sequence: u64) -> Result<()> {
        if !(self.first..=self.end).contains(&sequence) {
            return Err(corrupt(
                "pipeline reference lies outside the checkpointed reuse window",
            ));
        }
        let slot = (sequence - self.first) as usize;
        self.live[slot / 64] |= 1 << (slot % 64);
        Ok(())
    }

    fn locator_plan(&self, floor: u64, batch: usize) -> Result<Option<ReuseBatch>> {
        let Some(locators) = &self.locators else {
            return Ok(None);
        };
        let start = locators
            .entries
            .partition_point(|entry| entry.sequence <= floor);
        let remaining = &locators.entries[start..];
        if remaining.is_empty() {
            return Ok(None);
        }
        let first_uncovered = || self.retained_after(locators.end).next();
        if remaining.len() < batch && first_uncovered().is_some() {
            return Ok(None);
        }
        let mut groups = remaining
            .chunk_by(|a, b| a.sequence == b.sequence)
            .peekable();
        let mut plan = ReuseBatch {
            through: self.end,
            records: 0,
            pages: 0,
            candidates: None,
        };
        while plan.records < MAX_BATCH && plan.pages < batch {
            let Some(group) = groups.next() else { break };
            if plan.pages != 0 && plan.pages + group.len() > batch {
                plan.through = group[0].sequence - 1;
                return Ok(Some(plan));
            }
            plan.records += 1;
            for entry in group {
                plan.push(entry.candidate)?;
            }
        }
        plan.through = groups
            .peek()
            .map(|group| group[0].sequence)
            .or_else(first_uncovered)
            .map_or(self.end, |next| next - 1);
        Ok(Some(plan))
    }

    fn retained_after(&self, floor: u64) -> impl Iterator<Item = u64> + '_ {
        let skipped = floor.min(self.end).saturating_sub(self.first - 1);
        let first_word = (skipped / 64) as usize;
        let first_mask = u64::MAX << (skipped % 64);
        self.live
            .iter()
            .copied()
            .enumerate()
            .skip(first_word)
            .flat_map(move |(word, mut bits)| {
                if word == first_word {
                    bits &= first_mask;
                }
                std::iter::from_fn(move || {
                    if bits == 0 {
                        return None;
                    }
                    let bit = bits.trailing_zeros();
                    bits &= bits - 1;
                    Some(self.first + word as u64 * 64 + u64::from(bit))
                })
            })
    }
}

pub struct PipelineReuseScan {
    snapshot: Snapshot,
    layout: PayloadLayout,
    prefix: [u8; PREFIX.len() + 16],
    window: PipelineReuseWindow,
}

impl PipelineReuseScan {
    pub fn scan(mut self) -> Result<PipelineReuseWindow> {
        let _working = self
            .snapshot
            .reserve_memory(CURSOR_WORKING_BYTES + BACKEND_WORKING_BYTES)?;
        let mut cursor = Tree::new(self.snapshot.root()).cursor(Some(&self.prefix))?;
        while !cursor.visit_prefix_value_headers(
            &self.snapshot,
            &self.prefix,
            |key, length, inline| {
                if key.len() > MAX_KEY {
                    return Err(corrupt("pipeline reuse key exceeds bound"));
                }
                if length != PAGE_BYTES {
                    let extent = Extent::decode(
                        inline.ok_or_else(|| corrupt("invalid external pipeline page"))?,
                    )?;
                    let sequence = self.layout.sequence(extent)?;
                    self.window.mark(sequence)?;
                    if let Some(locators) = &mut self.window.locators
                        && sequence <= locators.end
                    {
                        let mut buffer = [0; MAX_KEY];
                        buffer[..key.len()].copy_from_slice(key);
                        if !locators.push(ReuseLocator {
                            sequence,
                            candidate: Candidate {
                                key: buffer,
                                key_len: key.len(),
                                extent,
                            },
                        }) {
                            self.window.locators = None;
                        }
                    }
                }
                Ok(true)
            },
        )? {}
        if let Some(locators) = &mut self.window.locators {
            locators
                .entries
                .sort_unstable_by_key(|entry| entry.sequence);
        }
        Ok(self.window)
    }
}

impl PipelinePageIndex {
    pub fn reuse_scan_due(&self) -> bool {
        self.journal.reuse_scan_due()
            && self
                .reuse_window
                .as_ref()
                .is_none_or(|map| self.journal.reuse_cut() == map.end)
    }

    pub fn prepare_reuse_scan(&self) -> Result<Option<PipelineReuseScan>> {
        if !self.reuse_scan_due() {
            return Ok(None);
        }
        self.healthy()?;
        let mut scan = self.capture_reuse_scan()?;
        scan.window.locators = self
            .store
            .reserve_memory(0)
            .ok()
            .map(|memory| ReuseLocators {
                entries: Vec::new(),
                end: scan.window.end.min(
                    self.journal
                        .reuse_cut()
                        .saturating_add((REUSE_LOCATOR_BYTES / size_of::<ReuseLocator>()) as u64),
                ),
                memory,
            });
        Ok((scan.window.first <= scan.window.end).then_some(scan))
    }

    pub fn install_reuse_window(&mut self, window: PipelineReuseWindow) {
        let floor = self.journal.reuse_cut();
        if window.first == floor + 1
            && window.end <= self.journal.checkpointed_sequence()
            && self
                .reuse_window
                .as_ref()
                .is_none_or(|current| floor == current.end)
        {
            self.reuse_window = Some(Arc::new(window));
            self.reuse_status.prepared_windows += 1;
        }
    }

    pub fn reuse_read_due(&self) -> bool {
        self.journal.reuse_scan_due()
            && self.prepared_reuse.is_none()
            && self
                .reuse_window
                .as_ref()
                .is_some_and(|window| self.journal.reuse_cut() < window.end)
    }

    pub fn prepare_reuse_read(&self) -> Result<Option<PipelineReusePlan>> {
        if !self.reuse_read_due() {
            return Ok(None);
        }
        self.healthy()?;
        let window = self.reuse_window.as_ref().unwrap().clone();
        Ok(Some(PipelineReusePlan {
            journal: self.journal.reuse_reader(window.end),
            store: self.store.clone(),
            window,
            prefix: self.prefix,
            floor: self.journal.reuse_cut(),
            batch: self.reuse_batch_capacity()?,
        }))
    }

    pub fn install_reuse_read(&mut self, prepared: PipelinePreparedReuse) {
        if self.prepared_reuse.is_none()
            && prepared.floor == self.journal.reuse_cut()
            && self
                .reuse_window
                .as_ref()
                .is_some_and(|window| Arc::ptr_eq(window, &prepared.window))
        {
            self.prepared_reuse = Some(prepared);
        }
    }

    fn reuse_batch_capacity(&self) -> Result<usize> {
        let limits = self.store.limits();
        let batch = MAX_BATCH
            .min(limits.max_write_operations)
            .min(limits.max_write_bytes / (PAGE_BYTES + MAX_KEY));
        if batch == 0 {
            return Err(Error::ResourceExhausted(
                "Store budget cannot materialize a pipeline page".into(),
            ));
        }
        Ok(batch)
    }

    fn capture_reuse_scan(&self) -> Result<PipelineReuseScan> {
        let floor = self.journal.reuse_cut();
        let snapshot = self.store.snapshot()?;
        let end = self.journal.checkpoint_in(&snapshot)?;
        if end < floor {
            return Err(corrupt("pipeline reuse floor is ahead of the snapshot cut"));
        }
        Ok(PipelineReuseScan {
            snapshot,
            prefix: self.prefix,
            layout: self.journal.payload_layout(),
            window: PipelineReuseWindow::new(&self.store, floor, end)?,
        })
    }

    pub(super) fn reuse_cycle(&mut self) -> Result<()> {
        let checkpoints = self.journal.checkpoints();
        let start = Instant::now();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let due_ns = (self.journal.grouped() && model::io::trace::joint_cow_probe_enabled())
            .then(model::io::trace::monotonic_ns);
        let _turn = checkpoints.lock()?;
        let turn_ns = due_ns.map(|_| model::io::trace::monotonic_ns());
        let floor = self.journal.reuse_cut();
        // An already checkpointed prefix is enough to reopen the ring. Leave
        // later approvals to the ordinary checkpoint cadence.
        if self
            .reuse_window
            .as_ref()
            .is_none_or(|window| floor == window.end)
        {
            while self.checkpoint_observed("reuse", 1)? != 0 {}
        }
        let drained_ns = due_ns.map(|_| model::io::trace::monotonic_ns());
        let checkpoint = self.journal.checkpointed_sequence();
        if self
            .reuse_window
            .as_ref()
            .is_none_or(|window| floor == window.end)
        {
            self.reuse_window = None;
            self.reuse_window = Some(Arc::new(self.capture_reuse_scan()?.scan()?));
        }
        let scan_done_ns = due_ns.map(|_| model::io::trace::monotonic_ns());
        let batch = self.reuse_batch_capacity()?;
        let mut timing = due_ns.map(|_| ReuseTiming::default());
        let (through, count, moved_pages, planned_ns) = crate::device::JournalPhase::BlockRollover
            .observe_store(|| {
                let window = self.reuse_window.as_ref().unwrap();
                if let Some(mut prepared) = self.prepared_reuse.take()
                    && prepared.floor == floor
                    && Arc::ptr_eq(window, &prepared.window)
                {
                    let planned_ns = due_ns.map(|_| model::io::trace::monotonic_ns());
                    let (through, count) = (prepared.through, prepared.records);
                    let matches = self.current_reuse_matches(
                        prepared.replacements.iter().map(|r| &r.candidate),
                    )?;
                    if let Some(timing) = &mut timing {
                        timing.matched_ns = model::io::trace::monotonic_ns();
                        timing.loaded_ns = timing.matched_ns;
                        timing.prepared = true;
                    }
                    let mut matches = matches.into_iter();
                    prepared
                        .replacements
                        .retain(|_| matches.next().unwrap_or(false));
                    self.commit_reuse_replacements(through, batch, &prepared.replacements)?;
                    return Ok((through, count, prepared.replacements.len(), planned_ns));
                }
                let plan = plan_reuse_batch(&self.prefix, window, floor, batch, |seq| {
                    self.journal.retained_record(seq)
                })?;
                let (through, count) = (plan.through, plan.records);
                let planned_ns = due_ns.map(|_| model::io::trace::monotonic_ns());
                let moved_pages = self.materialize_and_grant(plan, batch, &mut timing)?;
                Ok::<_, Error>((through, count, moved_pages, planned_ns))
            })?;
        if self
            .reuse_window
            .as_ref()
            .is_some_and(|window| window.end == through)
        {
            self.reuse_window = None;
        } else if let Some(window) = self.reuse_window.as_mut().and_then(Arc::get_mut)
            && window
                .locators
                .as_ref()
                .is_some_and(|locators| locators.end <= through)
        {
            window.locators = None;
        }
        self.reuse_status.grants += 1;
        self.reuse_status.last_start_unix_ns = wall.as_nanos().min(u128::from(u64::MAX)) as u64;
        self.reuse_status.last_elapsed_ns =
            start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.reuse_status.last_moved_pages = moved_pages;
        if let (
            Some(due_ns),
            Some(turn_ns),
            Some(drained_ns),
            Some(scan_done_ns),
            Some(planned_ns),
            Some(timing),
        ) = (
            due_ns,
            turn_ns,
            drained_ns,
            scan_done_ns,
            planned_ns,
            timing,
        ) {
            let done_ns = model::io::trace::monotonic_ns();
            let request = model::io::trace::current().map_or(0, |trace| trace.id());
            eprintln!(
                "block_pipeline_reuse pid={} pool={:032x} incarnation={:032x} request={request} floor={floor} through={through} checkpoint={checkpoint} records={count} moved_pages={moved_pages} due_ns={due_ns} turn_ns={turn_ns} drained_ns={drained_ns} scan_done_ns={scan_done_ns} planned_ns={planned_ns} matched_ns={} loaded_ns={} prepared={} done_ns={done_ns}",
                std::process::id(),
                u128::from_be_bytes(self.store.id()),
                u128::from_be_bytes(self.journal.incarnation()),
                timing.matched_ns,
                timing.loaded_ns,
                u8::from(timing.prepared),
            );
        }
        Ok(())
    }

    fn materialize_and_grant(
        &mut self,
        plan: ReuseBatch,
        batch: usize,
        timing: &mut Option<ReuseTiming>,
    ) -> Result<usize> {
        let through = plan.through;
        let count = plan.pages;
        let Some(mut candidates) = plan.candidates else {
            self.journal.authorize_reuse_through(through)?;
            return Ok(0);
        };
        let candidates = &mut candidates[..count];
        candidates.sort_unstable_by(|a, b| a.key().cmp(b.key()));
        let matches = self.current_reuse_matches(candidates.iter())?;
        if let Some(timing) = timing {
            timing.matched_ns = model::io::trace::monotonic_ns();
        }
        let live = candidates
            .iter()
            .copied()
            .zip(matches)
            .filter_map(|(candidate, matched)| matched.then_some(candidate));
        let (replacements, _memory) = load_replacements(&self.store, live, |extent, body| {
            self.journal.read_payload(extent, body)
        })?;
        if let Some(timing) = timing {
            timing.loaded_ns = model::io::trace::monotonic_ns();
        }
        self.commit_reuse_replacements(through, batch, &replacements)?;
        Ok(replacements.len())
    }

    fn current_reuse_matches<'a>(
        &self,
        mut pages: impl ExactSizeIterator<Item = &'a Candidate>,
    ) -> Result<[bool; MAX_BATCH]> {
        let mut matches = [false; MAX_BATCH];
        let count = pages.len();
        let Some(first) = pages.next() else {
            return Ok(matches);
        };
        let mut candidates = [first; MAX_BATCH];
        for (entry, candidate) in candidates[1..count].iter_mut().zip(pages) {
            *entry = candidate;
        }
        let mut keys = [&[][..]; MAX_BATCH];
        for (key, candidate) in keys[..count].iter_mut().zip(&candidates[..count]) {
            *key = candidate.key();
        }
        self.store.snapshot()?.matches_sorted(
            &keys[..count],
            |i| candidates[i].extent.encode(),
            &mut matches[..count],
        )?;
        Ok(matches)
    }

    fn commit_reuse_replacements(
        &mut self,
        through: u64,
        batch: usize,
        replacements: &[Replacement],
    ) -> Result<()> {
        let mut batches = replacements.chunks(batch);
        let final_batch = batches.next_back().unwrap_or_default();
        for batch in batches {
            self.materialize_replacements(batch)?;
        }
        self.grant_with_replacements(through, final_batch)
    }

    fn grant_with_replacements(
        &mut self,
        through: u64,
        replacements: &[Replacement],
    ) -> Result<()> {
        if replacements.is_empty() {
            return self.journal.authorize_reuse_through(through);
        }
        let mut final_batch = replacements;
        while let Err(error) = self.grant_sorted(through, final_batch) {
            if !matches!(error, Error::ResourceExhausted(_)) || self.store.is_fenced() {
                return Err(error);
            }
            if final_batch.len() <= FALLBACK_BATCH {
                self.materialize_replacements(final_batch)?;
                return self.journal.authorize_reuse_through(through);
            }
            let (first, rest) = final_batch.split_at(FALLBACK_BATCH);
            self.materialize_replacements(first)?;
            final_batch = rest;
        }
        Ok(())
    }

    fn grant_sorted(&mut self, through: u64, replacements: &[Replacement]) -> Result<()> {
        self.journal
            .authorize_reuse_with(through, |store, key, marker, check| {
                let mut edits = [Mutation {
                    key: &[],
                    value: None,
                }; MAX_BATCH + 1];
                // The journal marker sorts before the typed index keys.
                edits[0] = Mutation {
                    key,
                    value: Some(marker),
                };
                for (edit, entry) in edits[1..].iter_mut().zip(replacements) {
                    *edit = replacement_edit(entry);
                }
                store
                    .begin_write_wait(Duration::from_secs(2))?
                    .commit_sorted_with_check(&edits[..=replacements.len()], |read| {
                        check.validate(read)
                    })?;
                Ok(())
            })
    }

    fn materialize_replacements(&self, replacements: &[Replacement]) -> Result<()> {
        let mut edits = [Mutation {
            key: &[],
            value: None,
        }; MAX_BATCH];
        for (edit, entry) in edits.iter_mut().zip(replacements) {
            *edit = replacement_edit(entry);
        }
        let edits = &edits[..replacements.len()];
        let writer = self.store.begin_write_wait(Duration::from_secs(2))?;
        match writer.commit_sorted(edits) {
            Err(Error::ResourceExhausted(_))
                if edits.len() > FALLBACK_BATCH && !self.store.is_fenced() =>
            {
                for chunk in edits.chunks(FALLBACK_BATCH) {
                    self.store
                        .begin_write_wait(Duration::from_secs(2))?
                        .commit_sorted(chunk)?;
                }
            }
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        Ok(())
    }
}

fn plan_reuse_batch(
    prefix: &[u8; PREFIX.len() + 16],
    window: &PipelineReuseWindow,
    floor: u64,
    batch: usize,
    mut retained_record: impl FnMut(u64) -> Result<Record>,
) -> Result<ReuseBatch> {
    let mut plan = ReuseBatch {
        through: window.end,
        records: 0,
        pages: 0,
        candidates: None,
    };
    let mut retained = window.retained_after(floor);
    while plan.records < MAX_BATCH && plan.pages < batch {
        let Some(sequence) = retained.next() else {
            return Ok(plan);
        };
        let record = retained_record(sequence)?;
        let entries = decode(&record)?;
        let pages = entries
            .iter()
            .flatten()
            .filter(|(_, extent)| extent.is_some())
            .count();
        // Keep a proof intact. A two-page first proof can use the
        // existing split materialization when the writer fits one page.
        if plan.pages != 0 && plan.pages + pages > batch {
            plan.through = sequence - 1;
            return Ok(plan);
        }
        plan.records += 1;
        for (key, extent) in entries.into_iter().flatten() {
            let Some(extent) = extent else { continue };
            let (key, key_len) = PipelinePageIndex::checked_scoped(prefix, key)?;
            let candidate = Candidate {
                key,
                key_len,
                extent,
            };
            plan.push(candidate)?;
        }
    }
    plan.through = retained.next().map_or(window.end, |sequence| sequence - 1);
    Ok(plan)
}

fn load_replacements(
    store: &Store,
    candidates: impl Iterator<Item = Candidate> + Clone,
    mut read_payload: impl FnMut(Extent, &mut [u8; PAGE_BYTES]) -> Result<()>,
) -> Result<(Vec<Replacement>, MemoryLease)> {
    let count = candidates.clone().count();
    let memory = store.reserve_memory(count * size_of::<Replacement>())?;
    let mut replacements = Vec::new();
    replacements
        .try_reserve_exact(count)
        .map_err(|_| Error::ResourceExhausted("pipeline reuse buffer allocation failed".into()))?;
    for candidate in candidates {
        let mut replacement = Replacement {
            candidate,
            body: [0; PAGE_BYTES],
        };
        read_payload(candidate.extent, &mut replacement.body)?;
        replacements.push(replacement);
    }
    Ok((replacements, memory))
}

fn replacement_edit(entry: &Replacement) -> Mutation<'_> {
    Mutation {
        key: entry.candidate.key(),
        value: Some(&entry.body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, Store,
        device::{FaultAction, FaultInjection, Group},
        journal::PipelineShard,
    };
    use model::io::PairApproval;
    use std::{path::Path, sync::Arc};

    fn reopen(root: &Path) -> Result<(Arc<Store>, PipelinePageIndex)> {
        let store = Arc::new(Store::new(
            Group::open(&[root.join("pool")])?,
            Limits::default(),
        )?);
        let index = PipelinePageIndex::open(&root.join("journal"), store.clone(), 3)?;
        Ok((store, index))
    }

    fn append(index: &mut PipelinePageIndex, key: &[u8], byte: u8) -> Result<()> {
        assert!(index.reserve_approvals(1)?);
        index.stage(key, &[byte; PAGE_BYTES])?;
        index.finish()
    }

    #[test]
    fn grouped_rollover_fills_the_page_budget_with_singleton_proofs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image_with_packed_tree_pages(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            32,
        )?)?;
        for value in 1..=32 {
            append(&mut index, &[value], value)?;
        }
        assert_eq!(index.checkpoint()?, 32);
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.journal.reuse_cut(), MAX_BATCH as u64);
        index.stage(b"new", &[33; PAGE_BYTES])?;
        index.finish()?;
        drop((index, store));

        let (_, index) = reopen(root)?;
        let mut page = [0; PAGE_BYTES];
        for value in 1..=32 {
            index.read_page(&[value], &mut page)?;
            assert_eq!(page, [value; PAGE_BYTES]);
        }
        index.read_page(b"new", &mut page)?;
        assert_eq!(page, [33; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn reuse_window_yields_only_marked_slots_after_every_cut() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("pool"), 16 << 20)?,
            Limits::default(),
        )?;
        let start = 987;
        let end = start + 262;
        let mut window = PipelineReuseWindow::new(&store, start, end)?;
        let marked = [1, 2, 63, 64, 65, 128, 193, 257, 262].map(|offset| start + offset);
        for slot in marked {
            window.mark(slot)?;
        }
        assert!(window.mark(start).is_err());
        assert!(window.mark(end + 1).is_err());
        for cut in start - 1..=end + 1 {
            assert!(
                window
                    .retained_after(cut)
                    .eq(marked.into_iter().filter(|&slot| slot > cut)),
                "cut {cut}"
            );
        }
        assert!(window.retained_after(u64::MAX).next().is_none());
        assert!(
            PipelineReuseWindow::new(&store, end, end)?
                .retained_after(end)
                .next()
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn detached_scan_reuses_a_certified_prefix_without_checkpointing_later_approvals() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image_with_packed_tree_pages(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            8,
        )?)?;
        for (key, data) in [(b"anchor".as_slice(), 1), (b"b", 2), (b"c", 3), (b"d", 4)] {
            append(&mut index, key, data)?;
        }
        assert_eq!(index.checkpoint()?, 4);
        let scan = index.prepare_reuse_scan()?.expect("near-boundary scan");
        for (key, data) in [(b"b".as_slice(), 12), (b"c", 13), (b"d", 14), (b"e", 15)] {
            append(&mut index, key, data)?;
        }
        index.install_reuse_window(scan.scan()?);
        let before = store.telemetry().commit.root_publish.count;
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.journal.checkpointed_sequence(), 4);
        assert_eq!(store.telemetry().commit.root_publish.count - before, 1);
        index.stage(b"b", &[22; PAGE_BYTES])?;
        index.finish()?;
        drop((index, store));

        let (_, index) = reopen(root)?;
        let mut page = [0; PAGE_BYTES];
        for (key, data) in [
            (b"anchor".as_slice(), 1),
            (b"b", 22),
            (b"c", 13),
            (b"e", 15),
        ] {
            index.read_page(key, &mut page)?;
            assert_eq!(page, [data; PAGE_BYTES]);
        }
        Ok(())
    }

    #[test]
    fn prepared_reuse_cannot_replace_a_newer_checkpointed_extent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image_with_packed_tree_pages(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            4,
        )?)?;
        append(&mut index, b"anchor", 7)?;
        append(&mut index, b"updated", 1)?;
        assert_eq!(index.checkpoint()?, 2);
        let window = index.prepare_reuse_scan()?.unwrap().scan()?;
        assert_eq!(window.locator_plan(0, 2)?.unwrap().pages, 2);
        index.install_reuse_window(window);
        let prepared = index.prepare_reuse_read()?.unwrap().read()?;
        let delayed = index.prepare_reuse_read()?.unwrap();
        append(&mut index, b"updated", 2)?;
        append(&mut index, b"tail", 3)?;
        assert_eq!(index.checkpoint()?, 2);
        index.install_reuse_read(prepared);
        assert!(index.prepared_reuse.is_some());
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.reuse_status().last_moved_pages, 1);
        assert!(delayed.read().is_ok_and(|late| {
            index.install_reuse_read(late);
            index.prepared_reuse.is_none()
        }));
        append(&mut index, b"first-reused", 4)?;
        drop((index, store));

        let (_, index) = reopen(root)?;
        let mut body = [0; PAGE_BYTES];
        for (key, byte) in [
            (b"anchor".as_slice(), 7),
            (b"updated", 2),
            (b"first-reused", 4),
        ] {
            index.read_page(key, &mut body)?;
            assert_eq!(body, [byte; PAGE_BYTES]);
        }
        Ok(())
    }

    #[test]
    fn fused_reuse_recovers_the_marker_and_surviving_pages_together() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let path = root.join("pool");
        let seed = root.join("seed");
        let store = Arc::new(Store::new(
            Group::create_image(&path, 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            2,
        )?)?;
        append(&mut index, b"anchor", 7)?;
        append(&mut index, b"tail", 8)?;
        assert_eq!(index.checkpoint()?, 2);
        drop((index, store));
        std::fs::copy(&path, &seed)?;

        let restore = || {
            std::fs::copy(&seed, &path)?;
            reopen(root)
        };
        let inject = |store: &Store, event| {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection {
                event,
                action: FaultAction::FailBefore,
            }))?;
            tx.abort()
        };
        let (store, mut index) = restore()?;
        inject(&store, usize::MAX)?;
        let before = store.telemetry().commit.io;
        let generation = store.generation()?;
        assert!(index.reserve_approvals(1)?);
        assert_eq!(store.generation()? - generation, 1);
        let after = store.telemetry().commit.io;
        let events = (after.write_calls + after.flush_calls
            - before.write_calls
            - before.flush_calls) as usize;
        let fused_flushes = after.flush_calls - before.flush_calls;
        drop((index, store));

        let (store, mut index) = restore()?;
        let (anchor, anchor_len) = index.key(b"anchor")?;
        let (tail, tail_len) = index.key(b"tail")?;
        let before = store.telemetry().commit.io.flush_calls;
        index.materialize_replacements(&[
            Replacement {
                candidate: Candidate {
                    key: anchor,
                    key_len: anchor_len,
                    extent: index.journal.retained_record(1)?.extent(),
                },
                body: [7; PAGE_BYTES],
            },
            Replacement {
                candidate: Candidate {
                    key: tail,
                    key_len: tail_len,
                    extent: index.journal.retained_record(2)?.extent(),
                },
                body: [8; PAGE_BYTES],
            },
        ])?;
        index.journal.authorize_reuse_through(2)?;
        let separate_flushes = store.telemetry().commit.io.flush_calls - before;
        assert_eq!((separate_flushes, fused_flushes), (6, 3));
        drop((index, store));

        for (event, granted) in [(1, false), (events - 1, true)] {
            let (store, mut index) = restore()?;
            inject(&store, event)?;
            assert!(index.reserve_approvals(1).is_err());
            drop((index, store));

            let (store, mut index) = reopen(root)?;
            assert_eq!(index.journal.reuse_cut(), if granted { 2 } else { 0 });
            let mut data = [0; PAGE_BYTES];
            for (key, byte) in [(b"anchor".as_slice(), 7), (b"tail".as_slice(), 8)] {
                let (scoped, len) = index.key(key)?;
                assert_eq!(
                    store.get(&scoped[..len])?.unwrap().len(),
                    if granted {
                        PAGE_BYTES
                    } else {
                        Extent::ENCODED_BYTES
                    }
                );
                index.read_page(key, &mut data)?;
                assert_eq!(data, [byte; PAGE_BYTES]);
            }
            // Only the final arm overwrites a physical slot in this fixture.
            if granted {
                append(&mut index, b"next", 9)?;
                index.read_page(b"anchor", &mut data)?;
                assert_eq!(data, [7; PAGE_BYTES]);
            }
        }
        Ok(())
    }

    #[test]
    fn oldest_live_slot_after_the_first_scan_page_survives_reuse() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            2,
        )?)?;
        append(&mut index, &[u8::MAX], 7)?;
        append(&mut index, &[200], 8)?;
        assert_eq!(index.checkpoint()?, 2);
        store.transaction(|tx| {
            for key in 0..160 {
                let (key, len) = index.key(&[key])?;
                tx.put(&key[..len], &[1; PAGE_BYTES])?;
            }
            Ok(())
        })?;
        append(&mut index, b"new", 9)?;
        let mut output = [0; PAGE_BYTES];
        index.read_page(&[u8::MAX], &mut output)?;
        assert_eq!(output, [7; PAGE_BYTES]);
        drop((index, store));
        let (_, index) = reopen(root)?;
        index.read_page(&[u8::MAX], &mut output)?;
        assert_eq!(output, [7; PAGE_BYTES]);
        index.read_page(b"new", &mut output)?;
        assert_eq!(output, [9; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn reuse_first_grant_materializes_only_one_borrowed_batch() -> Result<()> {
        check_reuse_commits(
            Limits {
                memory_bytes: 8 << 20,
                max_result_bytes: 8 << 20,
                max_read_views: 1,
                ..Limits::default()
            },
            1,
        )
    }

    #[test]
    fn reuse_falls_back_when_a_larger_batch_exceeds_the_physical_write_budget() -> Result<()> {
        let limits = Limits {
            max_write_bytes: 99 * 1024,
            ..Limits::default()
        };
        check_reuse_commits(limits, 2)
    }

    #[test]
    fn reuse_skips_dead_slots_and_retains_later_pages_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            60,
        )?)?;
        append(&mut index, b"old-anchor", 7)?;
        for byte in 2..=32 {
            append(&mut index, b"hot", byte)?;
        }
        for key in 33..=60 {
            append(&mut index, &[key], key)?;
        }
        assert!(index.reserve_approvals(1)?);
        // Twenty-four survivor slots were copied across 30 dead slots.
        assert_eq!(index.journal.reuse_cut(), 54);
        let reuse = index.reuse_status();
        assert_eq!(
            (
                reuse.cycles,
                reuse.grants,
                reuse.retired_through,
                reuse.last_moved_pages
            ),
            (1, 1, 54, 24)
        );
        let (tail, len) = index.key(&[60])?;
        assert_eq!(
            store.get(&tail[..len])?.unwrap().len(),
            Extent::ENCODED_BYTES
        );
        // Overwrite a later key after the scan; retaining a stale set bit must not resurrect it.
        append(&mut index, &[60], 61)?;
        for byte in 62..=114 {
            append(&mut index, b"hot", byte)?;
        }
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.journal.reuse_cut(), 60);
        assert_eq!(index.reuse_status().grants, 2);
        append(&mut index, b"new", 115)?;
        drop((index, store));

        let (_, index) = reopen(root)?;
        let reuse = index.reuse_status();
        assert_eq!(
            (reuse.cycles, reuse.grants, reuse.retired_through),
            (1, 0, 60)
        );
        let mut output = [0; PAGE_BYTES];
        for (key, byte) in [
            (b"old-anchor".as_slice(), 7),
            (&[55], 55),
            (&[60], 61),
            (b"hot", 114),
            (b"new", 115),
        ] {
            index.read_page(key, &mut output)?;
            assert_eq!(output, [byte; PAGE_BYTES]);
        }
        Ok(())
    }

    fn check_reuse_commits(limits: Limits, generation_delta: u64) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image_with_packed_tree_pages(root.join("pool"), 64 << 20)?,
            limits,
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            48,
        )?)?;
        for key in 0..48 {
            assert!(index.reserve_approvals(1)?);
            let page = [key; PAGE_BYTES];
            index.put_pair([(&[key, 0], &page), (&[key, 1], &page)])?;
        }
        assert_eq!(index.checkpoint()?, 48);
        let before = store.generation()?;
        assert!(index.reserve_approvals(1)?);
        assert_eq!(store.generation()? - before, generation_delta);
        assert_eq!(index.reuse_count(), 1);
        drop((index, store));

        let (_store, index) = reopen(root)?;
        let mut page = [0; PAGE_BYTES];
        for key in 0..48 {
            for suffix in [0, 1] {
                index.read_page(&[key, suffix], &mut page)?;
                assert_eq!(page, [key; PAGE_BYTES]);
            }
        }
        Ok(())
    }

    #[test]
    fn grouped_extents_survive_reopen_checkpoint_and_slot_reuse() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create_grouped(
            &root.join("journal"),
            store.clone(),
            3,
            2,
        )?)?;
        assert!(index.reserve_approvals(1)?);
        index.put_pair([(b"left", &[7; PAGE_BYTES]), (b"right", &[9; PAGE_BYTES])])?;
        drop((index, store));
        let (store, mut index) = reopen(root)?;
        append(&mut index, b"other", 10)?;
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.reuse_count(), 1);
        index.put_pair([(b"new-a", &[11; PAGE_BYTES]), (b"new-b", &[12; PAGE_BYTES])])?;
        drop((index, store));
        let (_store, index) = reopen(root)?;
        let mut data = [0; PAGE_BYTES];
        for (key, byte) in [
            (b"left".as_slice(), 7),
            (b"right".as_slice(), 9),
            (b"other".as_slice(), 10),
            (b"new-a".as_slice(), 11),
            (b"new-b".as_slice(), 12),
        ] {
            index.read_page(key, &mut data)?;
            assert_eq!(data, [byte; PAGE_BYTES]);
        }
        Ok(())
    }

    #[test]
    fn interrupted_evacuation_and_reuse_cut_preserve_live_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let store = Arc::new(Store::new(
            Group::create_image(root.join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let mut index = PipelinePageIndex::new(PipelineShard::create(
            &root.join("journal"),
            store.clone(),
            3,
            2,
        )?)?;
        append(&mut index, b"cold", 7)?;
        assert!(matches!(
            index.approve_pair(
                [
                    (b"rejected-first", &[3; PAGE_BYTES]),
                    (b"rejected-second", &[4; PAGE_BYTES])
                ],
                || panic!("a declined pair cannot approve its first page"),
            )?,
            PairApproval::Declined
        ));
        append(&mut index, b"hot", 9)?;
        assert_eq!(index.checkpoint()?, 2);
        // The first batch of an interrupted evacuation is already durable.
        let (cold, end) = index.key(b"cold")?;
        store.transaction(|tx| tx.put(&cold[..end], &[7; PAGE_BYTES]))?;
        drop((index, store));

        let (store, mut index) = reopen(root)?;
        {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            }))?;
            tx.abort()?;
        }
        assert!(index.reserve_approvals(1).is_err());
        drop((index, store));

        let (store, mut index) = reopen(root)?;
        assert_eq!(index.reuse_count(), 0);
        let mut data = [0; PAGE_BYTES];
        index.read_page(b"hot", &mut data)?;
        assert_eq!(data, [9; PAGE_BYTES]);
        assert!(index.reserve_approvals(1)?);
        assert_eq!(index.reuse_count(), 1);
        // A crash after the permission but before overwriting the first slot.
        drop((index, store));
        let (store, mut index) = reopen(root)?;
        assert_eq!(index.reuse_count(), 1);
        append(&mut index, b"hot", 11)?;
        append(&mut index, b"hot", 12)?;
        append(&mut index, b"hot", 13)?;
        assert_eq!(index.reuse_count(), 2);
        drop((index, store));

        let (_store, index) = reopen(root)?;
        index.read_page(b"cold", &mut data)?;
        assert_eq!(data, [7; PAGE_BYTES]);
        index.read_page(b"hot", &mut data)?;
        assert_eq!(data, [13; PAGE_BYTES]);
        Ok(())
    }
}
