//! Fully quiescent segment collection. Never an online collector.
use super::*;
use crate::{space, tree::Tree};

#[derive(Debug, Default, Clone, Copy)]
pub struct CollectionStats {
    /// Previously allocated extents reusable after this sweep; excludes virgin capacity.
    pub free_segments: u64,
    /// Extents retained by the traced tree and payload graph.
    pub retained_segments: u64,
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
}
