//! Quiescent and online epoch-deferred segment collection.

mod compact;
mod scan;

use super::*;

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
        let mut bank2 = self.mark_live_bank2(epoch, visit, check)?;
        self.clear_reader()?;
        self.no_readers()?;
        // Once cursor retirement begins, finish publication even if the mark deadline passes.
        check()?;
        self.persist_live_bank2(epoch, &mut bank2)?;
        self.retire_dead_active_cursors(epoch, &bank2)?;
        // Both recovery slots now name this graph and the old inventory. No old graph can revive.
        self.commit(self.root())?;
        self.commit(self.root())?;
        self.rebuild_free_banks(epoch, &bank2)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::space;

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
        let capacity = (format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES) * 8;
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
        let capacity = (format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES) * 8;
        let mut group = Group::create_image(&path, capacity)?;

        let s0 = seed_segment(&mut group, 0, 2, 1)?;
        let s1 = seed_segment(&mut group, 1, 2, 2)?;
        let s2 = seed_segment(&mut group, 2, 2, 3)?;
        let sp1_0 = seed_segment(&mut group, space::BITS_PER_PAGE, 2, 4)?;
        let sp1_1 = seed_segment(&mut group, space::BITS_PER_PAGE + 1, 2, 5)?;
        let keep = seed_segment(&mut group, space::BITS_PER_PAGE + 2, 2, 6)?;
        group.commit(None)?;

        // First mark s1 already free in the active bank by reclaiming just s1.
        let pre = group.reclaim_closed_segments_online(&mut [SegmentRef::from_address(s1)])?;
        assert_eq!(pre.reclaimed_segments, 1);

        // Now reclaim adjacent segments across page 0 and page 1 (including already-free s1):
        // 3 segments on ordinal 0 + 2 segments on ordinal 1 = 5 segment header reads,
        // while the 1-slot verified bank-page cache reads ordinal 0 ONCE and ordinal 1 ONCE.
        let mut refs = [
            SegmentRef::from_address(s0),
            SegmentRef::from_address(s1),
            SegmentRef::from_address(s2),
            SegmentRef::from_address(sp1_0),
            SegmentRef::from_address(sp1_1),
        ];
        let reads_before = crate::device::read_syscalls();
        let stats = group.reclaim_closed_segments_online(&mut refs)?;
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
        let capacity = (format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES) * 8;
        let mut group = Group::create_image(&path0, capacity)?;
        group.join_image(
            &path1,
            format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES,
        )?;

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
        let pre = group.reclaim_closed_segments_online(&mut [
            SegmentRef::from_address(d1_p1_free),
            SegmentRef::from_address(d0_p0_free),
        ])?;
        assert_eq!(pre.reclaimed_segments, 2);

        // Deliberately unsorted, interleaved across devices and bitmap pages, with duplicates
        // and already-free segments included.
        let mut refs = [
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
        let stats = group.reclaim_closed_segments_online(&mut refs)?;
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
        let repeat = group.reclaim_closed_segments_online(&mut refs)?;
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
        let capacity = (format::DATA_START + 8 * SEGMENT_BYTES) * 8;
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

        let stats = group.reclaim_closed_segments_online(&mut [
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
        let capacity = (format::DATA_START + (space::BITS_PER_PAGE + 4) * SEGMENT_BYTES) * 8;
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
