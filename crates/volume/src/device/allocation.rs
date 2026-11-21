use super::*;
use crate::space;

impl Group {
    pub(super) fn initialize_bank(
        &mut self,
        index: usize,
        bank: u8,
        epoch: u64,
    ) -> Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        for page in 0..format::BANK_PAGES {
            let p = space::blank(self.devices[index].header.id, bank, epoch, page);
            hash.update(&p);
            self.write_page(index, space::offset(bank, page)?, &p)?;
        }
        Ok(*hash.finalize().as_bytes())
    }
    pub(super) fn verify_bank(&self, index: usize) -> Result<()> {
        let d = &self.devices[index];
        let mut hash = blake3::Hasher::new();
        let mut epoch = None;
        for page in 0..format::BANK_PAGES {
            let mut p = [0; PAGE_BYTES];
            io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
            let e = space::verify(&p, d.header.id, d.bank, page)?;
            if e > self.generation() || epoch.is_some_and(|v| v != e) {
                return Err(Error::Corruption("mixed allocation bank epochs".into()));
            }
            epoch = Some(e);
            hash.update(&p);
        }
        if hash.finalize().as_bytes() != &d.bank_digest {
            return Err(Error::Corruption(
                "allocation inventory digest mismatch".into(),
            ));
        }
        Ok(())
    }
    fn separate_classes(&self) -> bool {
        self.devices
            .iter()
            .filter(|d| Some(d.header.id) != self.excluded)
            .map(|d| (d.capacity - format::DATA_START) / SEGMENT_BYTES)
            .sum::<u64>()
            >= 4
    }
    pub(super) fn allocation(&mut self, length: usize, metadata: bool) -> Result<(usize, u64)> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument(
                "append must fit in one segment payload",
            ));
        }
        let class = metadata && (self.separate_classes() || self.maintenance);
        // Complete the old buffered page before switching segment/class, so cursor bounds are stable.
        if metadata {
            self.flush_pending()?;
        }
        for i in 0..self.devices.len() {
            let d = &self.devices[i];
            if Some(d.header.id) == self.excluded {
                continue;
            }
            let active = if class {
                d.metadata.as_ref()
            } else {
                d.data.as_ref()
            };
            if let Some(c) = active {
                let base = format::DATA_START + c.segment * SEGMENT_BYTES;
                let offset = if metadata {
                    align(base + c.used as u64)?
                } else {
                    base + c.used as u64
                };
                if offset
                    .checked_add(length as u64)
                    .is_some_and(|end| end <= base.saturating_add(SEGMENT_BYTES).min(d.capacity))
                {
                    return Ok((i, offset));
                }
            }
        }
        self.flush_pending()?;
        self.flush_metadata_pair()?;
        if self.separate_classes() && !self.maintenance {
            let reserve = if class { 1 } else { 2 };
            if self.empty_segment_capacity(length)? <= reserve {
                return Err(Error::ResourceExhausted(
                    "emergency collection segment reserve reached; drain/collect or grow".into(),
                ));
            }
        }
        let mut order: [usize; format::MAX_DEVICES] = std::array::from_fn(|i| i);
        let order = &mut order[..self.devices.len()];
        if !metadata && !self.maintenance && order.len() > 1 {
            // Balance newly opened payload segments by the initialized fraction of each member.
            // Existing payload and the metadata placement order stay stable.
            order.sort_unstable_by(|&left, &right| {
                let a = &self.devices[left];
                let b = &self.devices[right];
                let weighted = |used: u64, capacity: u64| {
                    u128::from(used - format::DATA_START)
                        * u128::from(capacity - format::DATA_START)
                };
                weighted(a.tail, b.capacity)
                    .cmp(&weighted(b.tail, a.capacity))
                    .then_with(|| a.header.id.cmp(&b.header.id))
            });
        }
        for &i in order.iter() {
            let d = &self.devices[i];
            if Some(d.header.id) == self.excluded {
                continue;
            }
            let mut free = None;
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let mut segment = d.free_cursor;
            while segment < high {
                let page = (segment / space::BITS_PER_PAGE) as usize;
                let mut p = [0; PAGE_BYTES];
                io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
                space::verify(&p, d.header.id, d.bank, page)?;
                let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
                while segment < stop {
                    if space::bit(&p, segment % space::BITS_PER_PAGE) {
                        let base = format::DATA_START + segment * SEGMENT_BYTES;
                        if base + PAGE_BYTES as u64 + length as u64
                            <= d.capacity.min(base + SEGMENT_BYTES)
                        {
                            free = Some(segment);
                            break;
                        }
                    }
                    segment += 1;
                }
                if free.is_some() {
                    break;
                }
            }
            let candidate = free.unwrap_or(high);
            let base = format::DATA_START + candidate * SEGMENT_BYTES;
            if candidate >= format::MAX_SEGMENTS
                || base
                    .checked_add(PAGE_BYTES as u64 + length as u64)
                    .is_none_or(|end| end > d.capacity || end > base + SEGMENT_BYTES)
            {
                continue;
            }
            let generation = self
                .visible_generation()
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("segment generations exhausted".into()))?;
            let p = format::segment(&d.header, candidate, generation);
            self.write_page(i, base, &p)?;
            let d = &mut self.devices[i];
            d.free_cursor = if free.is_some() {
                candidate + 1
            } else {
                d.free_cursor.max(high)
            };
            let cursor = Some(Cursor {
                segment: candidate,
                used: PAGE_BYTES as u32,
                generation,
            });
            if class {
                d.metadata = cursor
            } else {
                d.data = cursor
            };
            d.tail = d.tail.max(base + PAGE_BYTES as u64);
            d.cache
                .lock()
                .map_err(|_| Error::Corruption("segment cache poisoned".into()))?
                .insert((candidate, generation));
            return Ok((i, base + PAGE_BYTES as u64));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "no segment capacity; drain and collect or grow",
        )
        .into())
    }
    pub(super) fn start_allocation(
        &mut self,
        index: usize,
        offset: u64,
        _metadata: bool,
    ) -> Result<Address> {
        let segment = (offset - format::DATA_START) / SEGMENT_BYTES;
        let base = format::DATA_START + segment * SEGMENT_BYTES;
        let d = &self.devices[index];
        let cursor = [d.data.as_ref(), d.metadata.as_ref()]
            .into_iter()
            .flatten()
            .find(|c| c.segment == segment)
            .ok_or_else(|| Error::Corruption("allocation cursor missing".into()))?;
        let address = Address {
            device: d.header.id,
            segment,
            generation: cursor.generation,
            offset: (offset - base) as u32,
        };
        check_header(&Access::device(d), address)?;
        Ok(address)
    }
    pub(super) fn finish_allocation(&mut self, index: usize, end: u64) {
        let d = &mut self.devices[index];
        d.tail = d.tail.max(end);
        let segment = (end - 1 - format::DATA_START) / SEGMENT_BYTES;
        let used = (end - (format::DATA_START + segment * SEGMENT_BYTES)) as u32;
        for c in [&mut d.data, &mut d.metadata].into_iter().flatten() {
            if c.segment == segment {
                c.used = c.used.max(used);
            }
        }
    }
    /// Empty extents available for a bounded allocation, excluding live append cursors.
    pub fn empty_segment_capacity(&self, length: usize) -> Result<u64> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument("invalid capacity query size"));
        }
        let mut total = 0;
        for d in &self.devices {
            if Some(d.header.id) == self.excluded {
                continue;
            }
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let capacity = (d.capacity - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let full = (d.capacity - format::DATA_START) / SEGMENT_BYTES;
            total += full.saturating_sub(high);
            if capacity > full
                && full >= high
                && format::DATA_START + full * SEGMENT_BYTES + PAGE_BYTES as u64 + length as u64
                    <= d.capacity
            {
                total += 1;
            }
            let mut segment = d.free_cursor;
            while segment < high {
                let page = (segment / space::BITS_PER_PAGE) as usize;
                let mut p = [0; PAGE_BYTES];
                io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
                space::verify(&p, d.header.id, d.bank, page)?;
                let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
                while segment < stop {
                    if space::bit(&p, segment % space::BITS_PER_PAGE) {
                        let base = format::DATA_START + segment * SEGMENT_BYTES;
                        if base + PAGE_BYTES as u64 + length as u64
                            <= d.capacity.min(base + SEGMENT_BYTES)
                        {
                            total += 1;
                        }
                    }
                    segment += 1;
                }
            }
        }
        Ok(total)
    }
    /// Separate temporary/old metadata from the rebuilt root without closing live payload tails.
    pub fn seal_metadata_segments(&mut self) -> Result<()> {
        self.healthy()?;
        if !self.maintenance {
            return Err(Error::Conflict(
                "sealing metadata requires drained maintenance capability".into(),
            ));
        }
        self.flush_pending()?;
        for d in &mut self.devices {
            d.metadata = None;
        }
        Ok(())
    }
    /// Retire only the selected payload extent. Other live data cursors remain appendable.
    pub fn retire_data_segment(&mut self, address: Address) -> Result<bool> {
        self.healthy()?;
        if !self.maintenance {
            return Err(Error::Conflict(
                "retiring data requires drained maintenance capability".into(),
            ));
        }
        self.flush_pending()?;
        let d = self
            .devices
            .iter_mut()
            .find(|d| d.header.id == address.device)
            .ok_or(Error::NotFound)?;
        if d.data
            .as_ref()
            .is_some_and(|c| c.segment == address.segment && c.generation == address.generation)
        {
            d.data = None;
            return Ok(true);
        }
        Ok(false)
    }
    /// Retire append cursors before a full metadata/payload relocation. Uncommitted until commit.
    pub fn seal_active_segments(&mut self) -> Result<()> {
        self.healthy()?;
        if !self.maintenance {
            return Err(Error::Conflict(
                "sealing segments requires drained maintenance capability".into(),
            ));
        }
        self.flush_pending()?;
        for d in &mut self.devices {
            d.data = None;
            d.metadata = None;
        }
        Ok(())
    }
    pub(crate) fn allocation_signature(&self, id: u32, committed: bool) -> Option<[u8; 32]> {
        let (tail, bank, digest, cursor, data, metadata) = if committed {
            let m = self.committed.members.iter().find(|m| m.id == id)?;
            (
                m.tail,
                m.bank,
                &m.bank_digest,
                m.free_cursor,
                m.data.as_ref(),
                m.metadata.as_ref(),
            )
        } else {
            let d = self.devices.iter().find(|d| d.header.id == id)?;
            (
                d.tail,
                d.bank,
                &d.bank_digest,
                d.free_cursor,
                d.data.as_ref(),
                d.metadata.as_ref(),
            )
        };
        let mut hash = blake3::Hasher::new();
        hash.update(&tail.to_be_bytes());
        hash.update(&[bank]);
        hash.update(digest);
        hash.update(&cursor.to_be_bytes());
        for cursor in [data, metadata] {
            if let Some(c) = cursor {
                hash.update(&[1]);
                hash.update(&c.segment.to_be_bytes());
                hash.update(&c.used.to_be_bytes());
                hash.update(&c.generation.to_be_bytes());
            } else {
                hash.update(&[0]);
            }
        }
        Some(*hash.finalize().as_bytes())
    }
    pub(crate) fn maintenance_mode(&mut self, value: bool) {
        self.maintenance = value;
        if !value {
            self.excluded = None;
        }
    }
}
