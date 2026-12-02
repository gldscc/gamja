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
            .filter(|d| Some(d.header.id) != self.mode.excluded)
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
        let kind = AllocationKind::from_metadata_flag(metadata);
        let plan = AllocationPlan::resolve(AllocationContext {
            kind,
            maintenance: self.mode.maintenance,
            separate_classes: self.separate_classes(),
            writer_revocation: self.mode.writer_revocation,
        });
        if plan.requires_metadata_headroom && !self.has_metadata_headroom()? {
            return Err(Error::segment_reserve_exhausted());
        }
        // Complete the old buffered page before switching segment/class, so cursor bounds are stable.
        if plan.kind == AllocationKind::Metadata {
            self.flush_pending()?;
        }
        if let Some(found) = self.try_allocate_from_active_cursor(ActiveCursorRequest {
            length,
            kind: plan.kind,
            class: plan.class,
        })? {
            return Ok(found);
        }
        self.flush_pending()?;
        self.flush_metadata_pair()?;
        let full_extent_policy = self.check_segment_reserve(ReservationCheckRequest {
            length,
            policy: plan.reserve_policy,
        })?;
        let (order, len) = self.ordered_device_indices(plan.kind);
        for &i in &order[..len] {
            let d = &self.devices[i];
            if Some(d.header.id) == self.mode.excluded {
                continue;
            }
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free = match find_reusable_free_segment(d, high, length, full_extent_policy)? {
                FreeSearch::Found(seg) => Some(seg),
                FreeSearch::None => None,
                FreeSearch::SkipMember => continue,
            };
            let (candidate, source) = match free {
                Some(seg) => (seg, SegmentSource::ReusableFree),
                None => (high, SegmentSource::FreshHigh { high }),
            };
            if !segment_fits_device(d, candidate, length, full_extent_policy) {
                continue;
            }
            return self.open_segment_cursor(OpenSegmentRequest {
                device_index: i,
                candidate,
                source,
                class: plan.class,
            });
        }
        if full_extent_policy == FullExtentPolicy::PreserveLastFullExtent {
            return Err(Error::segment_reserve_exhausted());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "no segment capacity; drain and collect or grow",
        )
        .into())
    }

    fn try_allocate_from_active_cursor(
        &self,
        req: ActiveCursorRequest,
    ) -> Result<Option<(usize, u64)>> {
        for (i, d) in self.devices.iter().enumerate() {
            if Some(d.header.id) == self.mode.excluded {
                continue;
            }
            let active = match req.class {
                SegmentClass::Metadata => d.metadata.as_ref(),
                SegmentClass::Data => d.data.as_ref(),
            };
            let Some(c) = active else {
                continue;
            };
            let base = format::DATA_START + c.segment * SEGMENT_BYTES;
            let offset = match req.kind {
                AllocationKind::Metadata => align(base + c.used as u64)?,
                AllocationKind::Data => base + c.used as u64,
            };
            if offset
                .checked_add(req.length as u64)
                .is_some_and(|end| end <= base.saturating_add(SEGMENT_BYTES).min(d.capacity))
            {
                return Ok(Some((i, offset)));
            }
        }
        Ok(None)
    }

    fn check_segment_reserve(&self, req: ReservationCheckRequest) -> Result<FullExtentPolicy> {
        let reserve = match req.policy {
            ReservePolicy::Unrestricted => return Ok(FullExtentPolicy::AllowFullExtent),
            ReservePolicy::Standard => 2,
            ReservePolicy::WriterRevocation => 1,
        };
        if self.count_empty_extents(req.length, reserve + 1)? <= reserve {
            return Err(Error::segment_reserve_exhausted());
        }
        if req.policy == ReservePolicy::WriterRevocation
            && self.count_empty_extents(SEGMENT_BYTES as usize - PAGE_BYTES, 2)? == 1
        {
            Ok(FullExtentPolicy::PreserveLastFullExtent)
        } else {
            Ok(FullExtentPolicy::AllowFullExtent)
        }
    }

    fn ordered_device_indices(
        &self,
        kind: AllocationKind,
    ) -> ([usize; format::MAX_DEVICES], usize) {
        let mut order: [usize; format::MAX_DEVICES] = std::array::from_fn(|i| i);
        let len = self.devices.len();
        if kind == AllocationKind::Data && !self.mode.maintenance && len > 1 {
            // Balance newly opened payload segments by the initialized fraction of each member.
            // Existing payload and the metadata placement order stay stable.
            order[..len].sort_unstable_by(|&left, &right| {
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
        (order, len)
    }

    fn open_segment_cursor(&mut self, req: OpenSegmentRequest) -> Result<(usize, u64)> {
        let base = format::DATA_START + req.candidate * SEGMENT_BYTES;
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("segment generations exhausted".into()))?;
        let p = format::segment(
            &self.devices[req.device_index].header,
            req.candidate,
            generation,
        );
        self.write_page(req.device_index, base, &p)?;
        let d = &mut self.devices[req.device_index];
        d.free_cursor = match req.source {
            SegmentSource::ReusableFree => req.candidate + 1,
            SegmentSource::FreshHigh { high } => d.free_cursor.max(high),
        };
        let cursor = Some(Cursor {
            segment: req.candidate,
            used: PAGE_BYTES as u32,
            generation,
        });
        match req.class {
            SegmentClass::Metadata => d.metadata = cursor,
            SegmentClass::Data => d.data = cursor,
        }
        d.tail = d.tail.max(base + PAGE_BYTES as u64);
        d.cache
            .lock()
            .map_err(|_| Error::Corruption("segment cache poisoned".into()))?
            .insert((req.candidate, generation));
        self.mode.metadata_headroom = None;
        Ok((req.device_index, base + PAGE_BYTES as u64))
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
    // A revoke can open the penultimate extent. Even after reopen, ordinary writes
    // cannot borrow that cursor while only the collector's reserve remains.
    fn has_metadata_headroom(&mut self) -> Result<bool> {
        if let Some(ready) = self.mode.metadata_headroom {
            return Ok(ready);
        }
        let ready = self.count_empty_extents(PAGE_BYTES, 2)? == 2;
        self.mode.metadata_headroom = Some(ready);
        Ok(ready)
    }

    /// Empty extents available for a bounded allocation, excluding live append cursors.
    pub fn empty_segment_capacity(&self, length: usize) -> Result<u64> {
        self.count_empty_extents(length, u64::MAX)
    }

    fn count_empty_extents(&self, length: usize, cap: u64) -> Result<u64> {
        if length == 0 || length as u64 > SEGMENT_BYTES - PAGE_BYTES as u64 {
            return Err(Error::InvalidArgument("invalid capacity query size"));
        }
        let mut total = 0;
        for d in &self.devices {
            if Some(d.header.id) == self.mode.excluded {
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
            if total >= cap {
                return Ok(cap);
            }
            let mut segment = d.free_cursor;
            while segment < high {
                let page = (segment / space::BITS_PER_PAGE) as usize;
                let p = read_verified_bank_page(d, page)?;
                let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
                while segment < stop {
                    if space::bit(&p, segment % space::BITS_PER_PAGE) {
                        let base = format::DATA_START + segment * SEGMENT_BYTES;
                        if base + PAGE_BYTES as u64 + length as u64
                            <= d.capacity.min(base + SEGMENT_BYTES)
                        {
                            total += 1;
                            if total >= cap {
                                return Ok(cap);
                            }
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
        if !self.mode.maintenance {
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
        if !self.mode.maintenance {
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
        if !self.mode.maintenance {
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
    pub(crate) fn writer_revocation(&mut self, enabled: bool) {
        self.mode.writer_revocation = enabled;
    }

    pub(crate) fn maintenance_mode(&mut self, value: bool) {
        self.mode.metadata_headroom = None;
        self.mode.maintenance = value;
        if !value {
            self.mode.excluded = None;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllocationKind {
    Data,
    Metadata,
}

impl AllocationKind {
    fn from_metadata_flag(metadata: bool) -> Self {
        if metadata { Self::Metadata } else { Self::Data }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentClass {
    Data,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReservePolicy {
    Unrestricted,
    Standard,
    WriterRevocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FullExtentPolicy {
    AllowFullExtent,
    PreserveLastFullExtent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllocationContext {
    kind: AllocationKind,
    maintenance: bool,
    separate_classes: bool,
    writer_revocation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllocationPlan {
    kind: AllocationKind,
    class: SegmentClass,
    reserve_policy: ReservePolicy,
    requires_metadata_headroom: bool,
}

impl AllocationPlan {
    fn resolve(ctx: AllocationContext) -> Self {
        let separated_metadata =
            ctx.kind == AllocationKind::Metadata && !ctx.maintenance && ctx.separate_classes;
        let class =
            if ctx.kind == AllocationKind::Metadata && (separated_metadata || ctx.maintenance) {
                SegmentClass::Metadata
            } else {
                SegmentClass::Data
            };
        let revoking = ctx.kind == AllocationKind::Metadata && ctx.writer_revocation;
        let reserve_policy = if ctx.maintenance || !ctx.separate_classes {
            ReservePolicy::Unrestricted
        } else if revoking {
            ReservePolicy::WriterRevocation
        } else {
            ReservePolicy::Standard
        };
        Self {
            kind: ctx.kind,
            class,
            reserve_policy,
            requires_metadata_headroom: separated_metadata && !revoking,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveCursorRequest {
    length: usize,
    kind: AllocationKind,
    class: SegmentClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReservationCheckRequest {
    length: usize,
    policy: ReservePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentSource {
    ReusableFree,
    FreshHigh { high: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenSegmentRequest {
    device_index: usize,
    candidate: u64,
    source: SegmentSource,
    class: SegmentClass,
}

enum FreeSearch {
    Found(u64),
    None,
    SkipMember,
}

fn read_verified_bank_page(d: &Device, page: usize) -> Result<[u8; PAGE_BYTES]> {
    let mut p = [0; PAGE_BYTES];
    io::read(&d.physical.file, space::offset(d.bank, page)?, &mut p)?;
    space::verify(&p, d.header.id, d.bank, page)?;
    Ok(p)
}

fn find_reusable_free_segment(
    d: &Device,
    high: u64,
    length: usize,
    full_extent_policy: FullExtentPolicy,
) -> Result<FreeSearch> {
    let preserve_last_full = full_extent_policy == FullExtentPolicy::PreserveLastFullExtent;
    let mut segment = d.free_cursor;
    while segment < high {
        let page = (segment / space::BITS_PER_PAGE) as usize;
        let p = read_verified_bank_page(d, page)?;
        let stop = ((page as u64 + 1) * space::BITS_PER_PAGE).min(high);
        while segment < stop {
            if space::bit(&p, segment % space::BITS_PER_PAGE) {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                if base + PAGE_BYTES as u64 + length as u64 <= d.capacity.min(base + SEGMENT_BYTES)
                {
                    // Advancing free_cursor past a skipped free extent loses it
                    // from the durable free inventory, even if it was never used.
                    if preserve_last_full && base + SEGMENT_BYTES <= d.capacity {
                        return Ok(FreeSearch::SkipMember);
                    }
                    return Ok(FreeSearch::Found(segment));
                }
            }
            segment += 1;
        }
    }
    Ok(FreeSearch::None)
}

fn segment_fits_device(
    d: &Device,
    candidate: u64,
    length: usize,
    full_extent_policy: FullExtentPolicy,
) -> bool {
    let preserve_last_full = full_extent_policy == FullExtentPolicy::PreserveLastFullExtent;
    let base = format::DATA_START + candidate * SEGMENT_BYTES;
    candidate < format::MAX_SEGMENTS
        && !(preserve_last_full && base + SEGMENT_BYTES <= d.capacity)
        && base
            .checked_add(PAGE_BYTES as u64 + length as u64)
            .is_some_and(|end| end <= d.capacity && end <= base + SEGMENT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_revocation_preserves_last_full_reusable_extent_and_uses_partial_member() -> Result<()>
    {
        use std::collections::BTreeMap;

        // 1. Writer revocation does not skip the last full reusable extent.
        {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("group.img");
            let mut group = Group::create_image(
                &path,
                format::DATA_START + 4 * SEGMENT_BYTES + 2 * PAGE_BYTES as u64,
            )?;
            let mut live = BTreeMap::new();
            loop {
                match group.append_page(&[0; PAGE_BYTES]) {
                    Ok(addr) => {
                        live.entry(addr.segment).or_insert(addr);
                    }
                    Err(error) if error.is_segment_reserve_exhausted() => break,
                    Err(error) => return Err(error),
                }
            }
            assert_eq!(live.len(), 3);
            group.maintenance_mode(true);
            group.append_page(&[0; PAGE_BYTES])?;
            group.maintenance_mode(false);
            group.commit(None)?;
            assert_eq!(
                group
                    .collect_segments(|_, mark| {
                        for address in live.values() {
                            mark(*address, PAGE_BYTES)?;
                        }
                        Ok(())
                    })?
                    .free_segments,
                1
            );
            assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
            group.writer_revocation(true);
            assert!(
                group
                    .append_page(&[0; PAGE_BYTES])
                    .unwrap_err()
                    .is_segment_reserve_exhausted()
            );
            group.writer_revocation(false);
            drop(group);

            let reopened = Group::open(&[path])?;
            assert_eq!(reopened.empty_segment_capacity(PAGE_BYTES)?, 2);
            assert_eq!(
                reopened.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
                1
            );
        }

        // 2. Writer revocation allocates from a partial member without spending the last full extent.
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.img");
        let mut group = Group::create_image(&path, format::DATA_START + 4 * SEGMENT_BYTES)?;
        let partial = group.join_image(directory.path().join("partial.img"), 16 << 20)?;
        loop {
            match group.append_page(&[0; PAGE_BYTES]) {
                Ok(_) => {}
                Err(error) if error.is_segment_reserve_exhausted() => break,
                Err(error) => return Err(error),
            }
        }
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
        assert_eq!(
            group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
            1
        );
        group.writer_revocation(true);
        assert_eq!(group.append_page(&[0; PAGE_BYTES])?.device, partial);
        group.writer_revocation(false);
        assert_eq!(
            group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
            1
        );
        assert!(
            group
                .append_page(&[0; PAGE_BYTES])
                .unwrap_err()
                .is_segment_reserve_exhausted()
        );
        Ok(())
    }

    #[test]
    fn allocation_plan_resolves_class_and_reserve_policy_matrix() {
        assert_eq!(
            AllocationPlan::resolve(AllocationContext {
                kind: AllocationKind::Data,
                maintenance: false,
                separate_classes: true,
                writer_revocation: true,
            }),
            AllocationPlan {
                kind: AllocationKind::Data,
                class: SegmentClass::Data,
                reserve_policy: ReservePolicy::Standard,
                requires_metadata_headroom: false,
            }
        );
        assert_eq!(
            AllocationPlan::resolve(AllocationContext {
                kind: AllocationKind::Metadata,
                maintenance: false,
                separate_classes: true,
                writer_revocation: false,
            }),
            AllocationPlan {
                kind: AllocationKind::Metadata,
                class: SegmentClass::Metadata,
                reserve_policy: ReservePolicy::Standard,
                requires_metadata_headroom: true,
            }
        );
        assert_eq!(
            AllocationPlan::resolve(AllocationContext {
                kind: AllocationKind::Metadata,
                maintenance: false,
                separate_classes: true,
                writer_revocation: true,
            }),
            AllocationPlan {
                kind: AllocationKind::Metadata,
                class: SegmentClass::Metadata,
                reserve_policy: ReservePolicy::WriterRevocation,
                requires_metadata_headroom: false,
            }
        );
        assert_eq!(
            AllocationPlan::resolve(AllocationContext {
                kind: AllocationKind::Metadata,
                maintenance: true,
                separate_classes: true,
                writer_revocation: true,
            }),
            AllocationPlan {
                kind: AllocationKind::Metadata,
                class: SegmentClass::Metadata,
                reserve_policy: ReservePolicy::Unrestricted,
                requires_metadata_headroom: false,
            }
        );
        assert_eq!(
            AllocationPlan::resolve(AllocationContext {
                kind: AllocationKind::Metadata,
                maintenance: false,
                separate_classes: false,
                writer_revocation: false,
            }),
            AllocationPlan {
                kind: AllocationKind::Metadata,
                class: SegmentClass::Data,
                reserve_policy: ReservePolicy::Unrestricted,
                requires_metadata_headroom: false,
            }
        );
    }
}
