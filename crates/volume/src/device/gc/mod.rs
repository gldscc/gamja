//! Quiescent and online epoch-deferred segment collection.
use super::*;
use crate::{space, tree::Tree};
use std::collections::BTreeSet;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CollectionStats {
    /// Previously allocated extents reusable after this sweep; excludes virgin capacity.
    pub free_segments: u64,
    /// Extents retained by the traced tree and payload graph.
    pub retained_segments: u64,
    pub generation: u64,
}

/// Outcome of an online epoch-deferred physical segment reclamation swap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OnlineReclaimStats {
    /// Closed segments newly released to the reusable free-segment bank in this swap.
    pub reclaimed_segments: u64,
    /// Physical bytes corresponding to `reclaimed_segments`.
    pub reclaimed_bytes: u64,
    /// Published root generation after the atomic bank swap (`0` if nothing was reclaimed).
    pub generation: u64,
}

impl Group {
    /// Caller must enumerate every non-tree physical reference in the current application root.
    /// The callback cannot retain a reader: every direct reader pin must drop before publication.
    pub fn collect_segments(
        &mut self,
        visit: impl FnOnce(&SnapshotReader, &mut dyn FnMut(Address, usize) -> Result<()>) -> Result<()>,
    ) -> Result<CollectionStats> {
        self.collect_segments_checked(visit, &|| Ok(()))
    }

    pub(crate) fn collect_segments_checked(
        &mut self,
        visit: impl FnOnce(&SnapshotReader, &mut dyn FnMut(Address, usize) -> Result<()>) -> Result<()>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<CollectionStats> {
        check()?;
        self.healthy()?;
        self.clear_reader()?;
        self.no_readers()?;
        self.rollback_uncommitted()?;
        let epoch = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("GC epoch exhausted".into()))?;
        for index in 0..self.devices.len() {
            self.initialize_bank(index, 2, epoch)?;
        }
        let source = self.snapshot_reader()?;
        let mut mark = |address: Address, length: usize| -> Result<()> {
            check()?;
            source.validate_read(address, length)?;
            let index = self
                .devices
                .iter()
                .position(|d| d.header.id == address.device)
                .ok_or_else(|| Error::Corruption("GC device missing".into()))?;
            let page = (address.segment / space::BITS_PER_PAGE) as usize;
            let mut p = [0; PAGE_BYTES];
            io::read(
                &self.devices[index].physical.file,
                space::offset(2, page)?,
                &mut p,
            )?;
            if space::verify(&p, address.device, 2, page)? != epoch {
                return Err(Error::Corruption("stale GC live bitmap epoch".into()));
            }
            if !space::bit(&p, address.segment % space::BITS_PER_PAGE) {
                space::set(&mut p, address.segment % space::BITS_PER_PAGE, true);
                space::seal(&mut p);
                self.write_page(index, space::offset(2, page)?, &p)?;
            }
            Ok(())
        };
        Tree::new(source.root()).visit_pages(&source, &mut |a| mark(a, PAGE_BYTES))?;
        visit(&source, &mut mark)?;
        drop(source);
        self.clear_reader()?;
        self.no_readers()?;
        // Once cursor retirement begins, finish publication even if the mark deadline passes.
        check()?;
        // Dead active extents can be retired without sacrificing unused space in live cursors.
        for i in 0..self.devices.len() {
            for metadata in [false, true] {
                let c = if metadata {
                    self.devices[i].metadata.clone()
                } else {
                    self.devices[i].data.clone()
                };
                if let Some(c) = c {
                    let page = (c.segment / space::BITS_PER_PAGE) as usize;
                    let mut p = [0; PAGE_BYTES];
                    io::read(
                        &self.devices[i].physical.file,
                        space::offset(2, page)?,
                        &mut p,
                    )?;
                    if space::verify(&p, self.devices[i].header.id, 2, page)? != epoch {
                        return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                    }
                    if !space::bit(&p, c.segment % space::BITS_PER_PAGE) {
                        if metadata {
                            self.devices[i].metadata = None
                        } else {
                            self.devices[i].data = None
                        }
                    }
                }
            }
        }
        // Both recovery slots now name this graph and the old inventory. No old graph can revive.
        self.commit(self.root())?;
        self.commit(self.root())?;
        let mut stats = CollectionStats::default();
        for i in 0..self.devices.len() {
            let bank = 1 - self.devices[i].bank;
            let high = (self.devices[i].tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let mut digest = blake3::Hasher::new();
            for page in 0..format::BANK_PAGES {
                let mut live = [0; PAGE_BYTES];
                io::read(
                    &self.devices[i].physical.file,
                    space::offset(2, page)?,
                    &mut live,
                )?;
                if space::verify(&live, self.devices[i].header.id, 2, page)? != epoch {
                    return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                }
                let mut free = space::blank(self.devices[i].header.id, bank, epoch, page);
                let begin = page as u64 * space::BITS_PER_PAGE;
                let end = (begin + space::BITS_PER_PAGE).min(high);
                for segment in begin..end {
                    let yes = space::bit(&live, segment - begin);
                    if yes {
                        stats.retained_segments += 1
                    } else {
                        stats.free_segments += 1;
                        space::set(&mut free, segment - begin, true);
                    }
                }
                space::seal(&mut free);
                digest.update(&free);
                self.write_page(i, space::offset(bank, page)?, &free)?;
            }
            self.devices[i].bank = bank;
            self.devices[i].bank_digest = *digest.finalize().as_bytes();
            self.devices[i].free_cursor = 0;
        }
        self.metadata_headroom = None;
        stats.generation = self.commit(self.root())?;
        Ok(stats)
    }
    pub(super) fn clear_reader(&self) -> Result<()> {
        *self
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))? = None;
        Ok(())
    }
    pub(super) fn no_readers(&self) -> Result<()> {
        if self.pins.load(Ordering::Acquire) != 0 {
            Err(Error::ResourceExhausted(
                "physical collection requires all direct readers to drop".into(),
            ))
        } else {
            Ok(())
        }
    }

    /// Close open payload append cursors without requiring drained maintenance mode.
    /// Existing committed bytes remain readable; subsequent payload appends open fresh segments.
    pub(crate) fn seal_active_data_segments(&mut self) -> Result<bool> {
        self.healthy()?;
        self.flush_pending()?;
        let mut closed_any = false;
        for d in &mut self.devices {
            if d.data.take().is_some() {
                closed_any = true;
            }
        }
        Ok(closed_any)
    }

    /// Atomically mark verified, closed, epoch-safe segments as reusable in the alternate
    /// allocation bank without draining concurrent readers or writers.
    ///
    /// Caller (`Store::reclaim_eligible_segments`) MUST ensure:
    /// 1. Every segment in `segments` was verified unreachable at `G_retire` and no active
    ///    un-revoked reader holds a generation `<= G_retire`.
    /// 2. No active un-revoked reader holds a generation `< self.last_bank_swap_gen()` so
    ///    overwriting `1 - current_bank` cannot disturb any live snapshot reader.
    /// 3. `needs_pre_reclaim_commit(max_retired_at)` is already satisfied so both recovery root
    ///    slots reference `current_bank` and generations `>= max_retired_at`.
    pub(crate) fn reclaim_closed_segments_online(
        &mut self,
        segments: &[SegmentRef],
    ) -> Result<OnlineReclaimStats> {
        self.healthy()?;
        self.rollback_uncommitted()?;
        if segments.is_empty() {
            return Ok(OnlineReclaimStats::default());
        }

        // Verify per-device closed segments against current bounds, cursors, free bitmap, and
        // on-disk segment header identity before mutating the alternate bank.
        let mut per_device: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); self.devices.len()];
        let mut reclaimed_segments = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut header_page = AlignedPage::zeroed();

        for &seg in segments {
            let Some(dev_idx) = self.devices.iter().position(|d| d.header.id == seg.device) else {
                continue;
            };
            let d = &self.devices[dev_idx];
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            if seg.segment >= high || per_device[dev_idx].contains(&seg.segment) {
                continue;
            }
            if d.data.as_ref().is_some_and(|c| c.segment == seg.segment)
                || d.metadata
                    .as_ref()
                    .is_some_and(|c| c.segment == seg.segment)
            {
                continue;
            }
            // Skip segments already marked free in the active bank.
            if seg.segment >= d.free_cursor {
                let ordinal = (seg.segment / space::BITS_PER_PAGE) as usize;
                let mut existing = [0; PAGE_BYTES];
                io::read(
                    &d.physical.file,
                    space::offset(d.bank, ordinal)?,
                    &mut existing,
                )?;
                space::verify(&existing, d.header.id, d.bank, ordinal)?;
                if space::bit(&existing, seg.segment % space::BITS_PER_PAGE) {
                    continue;
                }
            }
            // Defense-in-depth: confirm on-disk segment generation matches `seg.generation` so a
            // segment already reused at a newer generation can never be freed by a stale entry.
            let base = format::DATA_START + seg.segment * SEGMENT_BYTES;
            io::read(&d.physical.file, base, header_page.as_mut_slice())?;
            if format::check_segment(&header_page, &d.header, seg.segment, seg.generation).is_err()
            {
                continue;
            }
            per_device[dev_idx].insert(seg.segment);
            reclaimed_segments = reclaimed_segments.saturating_add(1);
            let length = SEGMENT_BYTES.min(d.capacity.saturating_sub(base));
            reclaimed_bytes = reclaimed_bytes.saturating_add(length);
        }

        if reclaimed_segments == 0 {
            return Ok(OnlineReclaimStats::default());
        }

        let epoch = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("GC epoch exhausted".into()))?;

        for (i, newly_free) in per_device.iter().enumerate() {
            if newly_free.is_empty() {
                continue;
            }
            let old_bank = self.devices[i].bank;
            let new_bank = 1 - old_bank;
            let dev_id = self.devices[i].header.id;
            let high = (self.devices[i].tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free_cursor = self.devices[i].free_cursor;
            let active_data = self.devices[i].data.as_ref().map(|c| c.segment);
            let active_meta = self.devices[i].metadata.as_ref().map(|c| c.segment);
            let mut digest = blake3::Hasher::new();

            for page in 0..format::BANK_PAGES {
                let mut old_page = [0; PAGE_BYTES];
                io::read(
                    &self.devices[i].physical.file,
                    space::offset(old_bank, page)?,
                    &mut old_page,
                )?;
                space::verify(&old_page, dev_id, old_bank, page)?;

                let mut free = space::blank(dev_id, new_bank, epoch, page);
                let begin = page as u64 * space::BITS_PER_PAGE;
                let end = (begin + space::BITS_PER_PAGE).min(high);

                if begin < end {
                    // Preserve unconsumed free bits from the current bank.
                    for segment in begin.max(free_cursor)..end {
                        if Some(segment) == active_data || Some(segment) == active_meta {
                            continue;
                        }
                        if space::bit(&old_page, segment - begin) {
                            space::set(&mut free, segment - begin, true);
                        }
                    }
                    // Mark newly verified unreachable closed segments as reusable.
                    for &segment in newly_free.range(begin..end) {
                        space::set(&mut free, segment - begin, true);
                    }
                }

                space::seal(&mut free);
                digest.update(&free);
                self.write_page(i, space::offset(new_bank, page)?, &free)?;
            }

            self.devices[i].bank = new_bank;
            self.devices[i].bank_digest = *digest.finalize().as_bytes();
            self.devices[i].free_cursor = 0;
        }

        self.metadata_headroom = None;
        let generation = self.commit(self.root())?;
        Ok(OnlineReclaimStats {
            reclaimed_segments,
            reclaimed_bytes,
            generation,
        })
    }
}
