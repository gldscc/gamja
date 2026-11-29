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
        let mut bank2: Vec<Vec<[u8; PAGE_BYTES]>> = self
            .devices
            .iter()
            .map(|d| {
                (0..format::BANK_PAGES)
                    .map(|page| space::blank(d.header.id, 2, epoch, page))
                    .collect()
            })
            .collect();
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
            space::offset(2, page)?;
            let p = &mut bank2[index][page];
            let within = address.segment % space::BITS_PER_PAGE;
            if !space::bit(p, within) {
                space::set(p, within, true);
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
        for (i, pages) in bank2.iter_mut().enumerate() {
            let dev_id = self.devices[i].header.id;
            for (page, live) in pages.iter_mut().enumerate() {
                space::seal(live);
                if space::verify(live, dev_id, 2, page)? != epoch {
                    return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                }
            }
            self.write_pages(i, space::offset(2, 0)?, pages.as_flattened())?;
        }
        // Dead active extents can be retired without sacrificing unused space in live cursors.
        for (dev, pages) in self.devices.iter_mut().zip(&bank2) {
            for metadata in [false, true] {
                let c = if metadata { &dev.metadata } else { &dev.data };
                if let Some(c) = c {
                    let page = (c.segment / space::BITS_PER_PAGE) as usize;
                    space::offset(2, page)?;
                    let p = &pages[page];
                    if space::verify(p, dev.header.id, 2, page)? != epoch {
                        return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                    }
                    if !space::bit(p, c.segment % space::BITS_PER_PAGE) {
                        if metadata {
                            dev.metadata = None
                        } else {
                            dev.data = None
                        }
                    }
                }
            }
        }
        // Both recovery slots now name this graph and the old inventory. No old graph can revive.
        self.commit(self.root())?;
        self.commit(self.root())?;
        let mut stats = CollectionStats::default();
        let mut free_pages: Vec<[u8; PAGE_BYTES]> = Vec::with_capacity(format::BANK_PAGES);
        for (i, live_pages) in bank2.iter().enumerate() {
            let bank = 1 - self.devices[i].bank;
            let high = (self.devices[i].tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let mut digest = blake3::Hasher::new();
            free_pages.clear();
            for (page, live) in live_pages.iter().enumerate() {
                if space::verify(live, self.devices[i].header.id, 2, page)? != epoch {
                    return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                }
                let mut free = space::blank(self.devices[i].header.id, bank, epoch, page);
                let begin = page as u64 * space::BITS_PER_PAGE;
                let end = (begin + space::BITS_PER_PAGE).min(high);
                for segment in begin..end {
                    let yes = space::bit(live, segment - begin);
                    if yes {
                        stats.retained_segments += 1
                    } else {
                        stats.free_segments += 1;
                        space::set(&mut free, segment - begin, true);
                    }
                }
                space::seal(&mut free);
                digest.update(&free);
                free_pages.push(free);
            }
            if !free_pages.is_empty() {
                self.write_pages(i, space::offset(bank, 0)?, free_pages.as_flattened())?;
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
        // Sort by `(device, segment)` so the 1-slot bank-page cache reads each bitmap page at most
        // once and segment header verification reads sequential on-disk offsets per device.
        let mut sorted_segments = segments.to_vec();
        sorted_segments.sort_unstable_by_key(|seg| (seg.device, seg.segment));

        let mut per_device: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); self.devices.len()];
        let mut reclaimed_segments = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut header_page = AlignedPage::zeroed();
        let mut cached_bank_page: Option<(usize, usize, [u8; PAGE_BYTES])> = None;

        for &seg in &sorted_segments {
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
                let existing = match &cached_bank_page {
                    Some((cached_dev, cached_ord, page))
                        if *cached_dev == dev_idx && *cached_ord == ordinal =>
                    {
                        page
                    }
                    _ => {
                        let mut page = [0; PAGE_BYTES];
                        io::read(&d.physical.file, space::offset(d.bank, ordinal)?, &mut page)?;
                        space::verify(&page, d.header.id, d.bank, ordinal)?;
                        let (_, _, cached) = cached_bank_page.insert((dev_idx, ordinal, page));
                        cached
                    }
                };
                if space::bit(existing, seg.segment % space::BITS_PER_PAGE) {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn seed_segment_on(
        group: &mut Group,
        dev_idx: usize,
        seg: u64,
        generation: u64,
        fill: u8,
    ) -> Result<Address> {
        let base = format::DATA_START + seg * SEGMENT_BYTES;
        let header = format::segment(&group.devices[dev_idx].header, seg, generation);
        group.write_page(dev_idx, base, &header)?;
        let mut payload = [0u8; PAGE_BYTES];
        payload.fill(fill);
        let payload_offset = base + PAGE_BYTES as u64;
        group.write_page(dev_idx, payload_offset, &payload)?;
        group.devices[dev_idx].tail = group.devices[dev_idx]
            .tail
            .max(base + 2 * PAGE_BYTES as u64);
        Ok(Address {
            device: group.devices[dev_idx].header.id,
            segment: seg,
            generation,
            offset: PAGE_BYTES as u32,
        })
    }

    fn seed_segment(group: &mut Group, seg: u64, generation: u64, fill: u8) -> Result<Address> {
        seed_segment_on(group, 0, seg, generation, fill)
    }

    #[test]
    fn gc_bank2_bitmap_mark_flush_across_page_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("gc-bank2-pages.img");
        let capacity = format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES;
        let mut group = Group::create_image(&path, capacity)?;

        let seg_p0_live = 0;
        let seg_p0_dead = space::BITS_PER_PAGE - 1;
        let seg_p1_live = space::BITS_PER_PAGE;
        let seg_p1_dead = space::BITS_PER_PAGE + 1;

        let live0 = seed_segment(&mut group, seg_p0_live, 2, 0x11)?;
        let dead0 = seed_segment(&mut group, seg_p0_dead, 2, 0x22)?;
        let live1 = seed_segment(&mut group, seg_p1_live, 2, 0x33)?;
        let dead1 = seed_segment(&mut group, seg_p1_dead, 2, 0x44)?;
        group.commit(None)?;

        let stats = group.collect_segments(|_, mark| {
            mark(live0, PAGE_BYTES)?;
            mark(live1, PAGE_BYTES)
        })?;
        assert_eq!(stats.retained_segments, 2);
        assert_eq!(stats.free_segments, space::BITS_PER_PAGE);

        // Verify both bank-2 pages on disk are sealed with the exact epoch and live bits.
        let dev_id = group.devices[0].header.id;
        let mut bank2_p0 = [0u8; PAGE_BYTES];
        let mut bank2_p1 = [0u8; PAGE_BYTES];
        io::read(
            &group.devices[0].physical.file,
            space::offset(2, 0)?,
            &mut bank2_p0,
        )?;
        io::read(
            &group.devices[0].physical.file,
            space::offset(2, 1)?,
            &mut bank2_p1,
        )?;
        let e0 = space::verify(&bank2_p0, dev_id, 2, 0)?;
        let e1 = space::verify(&bank2_p1, dev_id, 2, 1)?;
        assert_eq!(e0, e1);
        assert!(space::bit(&bank2_p0, seg_p0_live));
        assert!(!space::bit(&bank2_p0, seg_p0_dead));
        assert!(space::bit(&bank2_p1, 0));
        assert!(!space::bit(&bank2_p1, 1));

        drop(group);
        let reopened = Group::open(&[path])?;
        assert_eq!(reopened.read_page(live0)?, [0x11; PAGE_BYTES]);
        assert_eq!(reopened.read_page(live1)?, [0x33; PAGE_BYTES]);
        assert!(reopened.read_page(dead0).is_err());
        assert!(reopened.read_page(dead1).is_err());
        Ok(())
    }

    #[test]
    fn online_reclaim_bank_page_cache_across_page_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("gc-online-cache.img");
        let capacity = format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES;
        let mut group = Group::create_image(&path, capacity)?;

        let s0 = seed_segment(&mut group, 0, 2, 1)?;
        let s1 = seed_segment(&mut group, 1, 2, 2)?;
        let s2 = seed_segment(&mut group, 2, 2, 3)?;
        let sp1_0 = seed_segment(&mut group, space::BITS_PER_PAGE, 2, 4)?;
        let sp1_1 = seed_segment(&mut group, space::BITS_PER_PAGE + 1, 2, 5)?;
        let keep = seed_segment(&mut group, space::BITS_PER_PAGE + 2, 2, 6)?;
        group.commit(None)?;

        // First mark s1 already free in the active bank by reclaiming just s1.
        let pre = group.reclaim_closed_segments_online(&[SegmentRef::from_address(s1)])?;
        assert_eq!(pre.reclaimed_segments, 1);

        // Now reclaim adjacent segments across page 0 and page 1 (including already-free s1):
        // 3 segments on ordinal 0 + 2 segments on ordinal 1 = 5 segment header reads,
        // while the 1-slot verified bank-page cache reads ordinal 0 ONCE and ordinal 1 ONCE.
        let refs = [
            SegmentRef::from_address(s0),
            SegmentRef::from_address(s1),
            SegmentRef::from_address(s2),
            SegmentRef::from_address(sp1_0),
            SegmentRef::from_address(sp1_1),
        ];
        let reads_before = crate::device::read_syscalls();
        let stats = group.reclaim_closed_segments_online(&refs)?;
        let reads_during = crate::device::read_syscalls() - reads_before;

        assert_eq!(stats.reclaimed_segments, 4);
        assert_eq!(stats.reclaimed_bytes, 4 * SEGMENT_BYTES);
        // Validation reads: 2 bank pages (ord 0, ord 1) + 4 non-free segment headers = 6.
        // Rewrite loop reads: BANK_PAGES (33) old-bank pages sequentially = 33.
        // Total = 39 (without cache it would be 2 extra bank-page reads -> 41).
        assert_eq!(reads_during, 2 + 4 + format::BANK_PAGES);

        drop(group);
        let reopened = Group::open(&[path])?;
        assert_eq!(reopened.read_page(keep)?, [6; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn online_reclaim_sorts_interleaved_segments_across_devices_and_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path0 = dir.path().join("gc-online-dev0.img");
        let path1 = dir.path().join("gc-online-dev1.img");
        let capacity = format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES;
        let mut group = Group::create_image(&path0, capacity)?;
        group.join_image(&path1, capacity)?;

        let d0_p0_a = seed_segment_on(&mut group, 0, 0, 2, 0x10)?;
        let d0_p0_free = seed_segment_on(&mut group, 0, 1, 2, 0x11)?;
        let d0_p0_b = seed_segment_on(&mut group, 0, 2, 2, 0x12)?;
        let d0_p1_a = seed_segment_on(&mut group, 0, space::BITS_PER_PAGE, 2, 0x13)?;
        let d0_p1_b = seed_segment_on(&mut group, 0, space::BITS_PER_PAGE + 1, 2, 0x14)?;
        let d0_keep = seed_segment_on(&mut group, 0, space::BITS_PER_PAGE + 2, 2, 0x15)?;

        let d1_p0_a = seed_segment_on(&mut group, 1, 0, 2, 0x20)?;
        let d1_p0_b = seed_segment_on(&mut group, 1, 3, 2, 0x21)?;
        let d1_p1_a = seed_segment_on(&mut group, 1, space::BITS_PER_PAGE, 2, 0x22)?;
        let d1_p1_free = seed_segment_on(&mut group, 1, space::BITS_PER_PAGE + 1, 2, 0x23)?;
        let d1_p1_b = seed_segment_on(&mut group, 1, space::BITS_PER_PAGE + 2, 2, 0x24)?;
        let d1_keep = seed_segment_on(&mut group, 1, space::BITS_PER_PAGE + 3, 2, 0x25)?;
        group.commit(None)?;

        // Pre-mark one segment on each device as already free in its active bank.
        let pre = group.reclaim_closed_segments_online(&[
            SegmentRef::from_address(d1_p1_free),
            SegmentRef::from_address(d0_p0_free),
        ])?;
        assert_eq!(pre.reclaimed_segments, 2);

        // Deliberately unsorted, interleaved across devices and bitmap pages, with duplicates
        // and already-free segments included.
        let refs = [
            SegmentRef::from_address(d1_p1_b),
            SegmentRef::from_address(d0_p0_b),
            SegmentRef::from_address(d1_p0_a),
            SegmentRef::from_address(d0_p1_a),
            SegmentRef::from_address(d1_p1_free),
            SegmentRef::from_address(d0_p0_free),
            SegmentRef::from_address(d0_p1_b),
            SegmentRef::from_address(d1_p0_b),
            SegmentRef::from_address(d0_p0_a),
            SegmentRef::from_address(d1_p1_a),
            SegmentRef::from_address(d0_p0_a),
            SegmentRef::from_address(d1_p1_b),
        ];

        let reads_before = crate::device::read_syscalls();
        let stats = group.reclaim_closed_segments_online(&refs)?;
        let reads_during = crate::device::read_syscalls() - reads_before;

        assert_eq!(stats.reclaimed_segments, 8);
        assert_eq!(stats.reclaimed_bytes, 8 * SEGMENT_BYTES);
        assert!(stats.generation > pre.generation);
        // Sorting by (device, segment) keeps the 1-slot bank-page cache at exactly 4 bank-page
        // reads (2 pages * 2 devices) + 8 unique non-free segment header reads + 2 * BANK_PAGES
        // sequential old-bank reads during rewrite.
        assert_eq!(reads_during, 4 + 8 + 2 * format::BANK_PAGES);

        // Verify active bank bitmaps on disk for both devices and both page ordinals.
        for (dev_idx, expected_p0, expected_p1, keep_seg_p1) in [
            (0usize, &[0u64, 1, 2][..], &[0u64, 1][..], 2u64),
            (1usize, &[0u64, 3][..], &[0u64, 1, 2][..], 3u64),
        ] {
            let dev = &group.devices[dev_idx];
            let mut p0 = [0u8; PAGE_BYTES];
            let mut p1 = [0u8; PAGE_BYTES];
            io::read(&dev.physical.file, space::offset(dev.bank, 0)?, &mut p0)?;
            io::read(&dev.physical.file, space::offset(dev.bank, 1)?, &mut p1)?;
            let e0 = space::verify(&p0, dev.header.id, dev.bank, 0)?;
            let e1 = space::verify(&p1, dev.header.id, dev.bank, 1)?;
            assert_eq!(e0, e1);
            for &within in expected_p0 {
                assert!(space::bit(&p0, within));
            }
            for &within in expected_p1 {
                assert!(space::bit(&p1, within));
            }
            assert!(!space::bit(&p1, keep_seg_p1));
        }

        // Re-running with the same list must reclaim nothing (no skipped or double-counted segments).
        let repeat = group.reclaim_closed_segments_online(&refs)?;
        assert_eq!(repeat, OnlineReclaimStats::default());

        drop(group);
        let reopened = Group::open(&[path0, path1])?;
        assert_eq!(reopened.read_page(d0_keep)?, [0x15; PAGE_BYTES]);
        assert_eq!(reopened.read_page(d1_keep)?, [0x25; PAGE_BYTES]);
        for reclaimed in [
            d0_p0_a, d0_p0_b, d0_p1_a, d0_p1_b, d1_p0_a, d1_p0_b, d1_p1_a, d1_p1_b,
        ] {
            assert!(reopened.read_page(reclaimed).is_err());
        }
        Ok(())
    }

    #[test]
    fn online_reclaim_unsorted_stale_generation_does_not_block_valid_ref() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("gc-online-stale-gen.img");
        let capacity = format::DATA_START + 8 * SEGMENT_BYTES;
        let mut group = Group::create_image(&path, capacity)?;

        let s0 = seed_segment_on(&mut group, 0, 0, 2, 0x31)?;
        let s1 = seed_segment_on(&mut group, 0, 1, 2, 0x32)?;
        group.commit(None)?;

        let valid_s0 = SegmentRef::from_address(s0);
        let stale_s0 = SegmentRef {
            generation: valid_s0.generation + 1,
            ..valid_s0
        };
        let valid_s1 = SegmentRef::from_address(s1);
        let stale_s1 = SegmentRef {
            generation: valid_s1.generation + 1,
            ..valid_s1
        };
        let unknown_dev = SegmentRef {
            device: u32::MAX,
            segment: 0,
            generation: 2,
        };

        let stats = group.reclaim_closed_segments_online(&[
            unknown_dev,
            valid_s1,
            stale_s0,
            stale_s1,
            valid_s0,
        ])?;
        assert_eq!(stats.reclaimed_segments, 2);
        assert_eq!(stats.reclaimed_bytes, 2 * SEGMENT_BYTES);
        Ok(())
    }

    #[test]
    fn gc_free_bitmap_write_is_batched_across_all_bank_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("gc-free-batch.img");
        let capacity = format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES;
        let mut group = Group::create_image(&path, capacity)?;

        let live0 = seed_segment(&mut group, 0, 2, 0x51)?;
        let dead0 = seed_segment(&mut group, 1, 2, 0x52)?;
        let live1 = seed_segment(&mut group, space::BITS_PER_PAGE, 2, 0x53)?;
        let dead1 = seed_segment(&mut group, space::BITS_PER_PAGE + 1, 2, 0x54)?;
        group.commit(None)?;

        let writes_before = io::write_syscalls();
        let stats = group.collect_segments(|_, mark| {
            mark(live0, PAGE_BYTES)?;
            mark(live1, PAGE_BYTES)
        })?;
        let writes_during = io::write_syscalls() - writes_before;

        assert_eq!(stats.retained_segments, 2);
        assert_eq!(stats.free_segments, space::BITS_PER_PAGE);
        // Both bank2 and the active free bank must flush in single write_pages batches rather than
        // issuing BANK_PAGES (33) individual write_page syscalls.
        assert!(
            writes_during < format::BANK_PAGES,
            "expected batched free bitmap write (< {} syscalls), got {writes_during}",
            format::BANK_PAGES
        );

        let dev = &group.devices[0];
        let mut digest = blake3::Hasher::new();
        let mut first_epoch = None;
        for page in 0..format::BANK_PAGES {
            let mut buf = [0u8; PAGE_BYTES];
            io::read(&dev.physical.file, space::offset(dev.bank, page)?, &mut buf)?;
            let page_epoch = space::verify(&buf, dev.header.id, dev.bank, page)?;
            if let Some(expected) = first_epoch {
                assert_eq!(page_epoch, expected);
            } else {
                first_epoch = Some(page_epoch);
            }
            if page == 0 || page == 1 {
                assert!(!space::bit(&buf, 0));
                assert!(space::bit(&buf, 1));
            }
            digest.update(&buf);
        }
        assert_eq!(*digest.finalize().as_bytes(), dev.bank_digest);

        drop(group);
        let reopened = Group::open(&[path])?;
        assert_eq!(reopened.read_page(live0)?, [0x51; PAGE_BYTES]);
        assert_eq!(reopened.read_page(live1)?, [0x53; PAGE_BYTES]);
        assert!(reopened.read_page(dead0).is_err());
        assert!(reopened.read_page(dead1).is_err());
        Ok(())
    }
}
