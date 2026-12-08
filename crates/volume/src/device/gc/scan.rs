use super::super::*;
use crate::{space, tree::Tree};
use std::collections::BTreeSet;

impl Group {
    pub(super) fn mark_live_bank2(
        &self,
        epoch: u64,
        visit: impl FnOnce(&SnapshotReader, &mut dyn FnMut(Address, usize) -> Result<()>) -> Result<()>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Vec<Vec<[u8; PAGE_BYTES]>>> {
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
        Ok(bank2)
    }

    pub(super) fn persist_live_bank2(
        &mut self,
        epoch: u64,
        bank2: &mut [Vec<[u8; PAGE_BYTES]>],
    ) -> Result<()> {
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
        Ok(())
    }

    pub(super) fn retire_dead_active_cursors(
        &mut self,
        epoch: u64,
        bank2: &[Vec<[u8; PAGE_BYTES]>],
    ) -> Result<()> {
        // Dead active extents can be retired without sacrificing unused space in live cursors.
        for (dev, pages) in self.devices.iter_mut().zip(bank2) {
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
                            dev.metadata = None;
                        } else {
                            dev.data = None;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn collect_reclaimable_segments(
        &self,
        segments: &mut [SegmentRef],
    ) -> Result<(Vec<BTreeSet<u64>>, u64, u64)> {
        // Verify per-device closed segments against current bounds, cursors, free bitmap, and
        // on-disk segment header identity before mutating the alternate bank.
        // Ensure `(device, segment)` ordering so the 1-slot bank-page cache reads each bitmap page
        // at most once and segment header verification reads sequential on-disk offsets per device.
        // Callers passing pre-ordered batches (such as `BTreeMap` pending-free slices) skip sorting
        // with zero scratch cloning; unsorted callers sort in place without cloning.
        if !segments.is_sorted_by_key(|seg| (seg.device, seg.segment)) {
            segments.sort_unstable_by_key(|seg| (seg.device, seg.segment));
        }

        let mut per_device: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); self.devices.len()];
        let mut reclaimed_segments = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut header_page = AlignedPage::zeroed();
        let mut cached_bank_page: Option<(usize, usize, [u8; PAGE_BYTES])> = None;

        for &seg in segments.iter() {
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

        Ok((per_device, reclaimed_segments, reclaimed_bytes))
    }

    pub(in crate::device) fn clear_reader(&self) -> Result<()> {
        *self
            .readers
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))? = None;
        Ok(())
    }

    pub(in crate::device) fn no_readers(&self) -> Result<()> {
        if self.readers.pins.load(Ordering::Acquire) != 0 {
            Err(Error::ResourceExhausted(
                "physical collection requires all direct readers to drop".into(),
            ))
        } else {
            Ok(())
        }
    }
}
