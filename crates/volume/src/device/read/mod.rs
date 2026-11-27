mod access;
#[cfg(all(test, unix))]
mod tests;

use super::*;
pub(super) use access::{Access, check_header, validate_range};

impl Group {
    pub fn probe_stats(&self) -> Stats {
        let mut stats = self.stats();
        for (stat, device) in stats.devices.iter_mut().zip(&self.devices) {
            match device.physical.observed_capacity() {
                Ok(capacity) => stat.observed_capacity = capacity,
                Err(error) => {
                    stat.observed_capacity = 0;
                    stat.probe_error = Some(error.to_string().chars().take(512).collect());
                }
            }
        }
        stats
    }
    pub fn snapshot_reader(&self) -> Result<SnapshotReader> {
        self.healthy()?;
        let mut cached = self
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))?;
        if let Some(reader) = cached.as_ref() {
            return Ok(reader.clone());
        }
        let reader = self.reader_for_root(self.committed.clone());
        *cached = Some(reader.clone());
        Ok(reader)
    }

    pub(super) fn reader_for_root(&self, root: Root) -> SnapshotReader {
        let devices = self
            .devices
            .iter()
            .zip(&root.members)
            .map(|(d, m)| ReadDevice {
                file: d.physical.file.clone(),
                header: d.header.clone(),
                capacity: m.capacity,
                tail: m.tail,
                cache: Mutex::new(HeaderEntries::default()),
                bank: m.bank,
                free_cursor: m.free_cursor,
                data: m.data.clone(),
                metadata: m.metadata.clone(),
                bank_digest: m.bank_digest,
                inventory: d.inventory.clone(),
            })
            .collect();
        self.pins.fetch_add(1, Ordering::AcqRel);
        SnapshotReader {
            pins: self.pins.clone(),
            inner: Arc::new(Snapshot { root, devices }),
        }
    }
    pub(crate) fn control_device_info(&self) -> (&Path, bool, [u8; 16]) {
        let control = &self.devices[0];
        (
            &control.physical.path,
            control.physical.image,
            self.committed.group,
        )
    }

    pub fn stats(&self) -> Stats {
        Stats {
            id: self.id(),
            generation: self.generation(),
            app_root: self.root(),
            devices: self
                .devices
                .iter()
                .map(|d| DeviceStats {
                    path: d.physical.path.clone(),
                    probe_error: None,
                    id: d.header.id,
                    uuid: d.header.uuid,
                    capacity: d.capacity,
                    observed_capacity: d.physical.capacity,
                    committed_tail: self
                        .committed
                        .members
                        .iter()
                        .find(|m| m.id == d.header.id)
                        .map_or(format::DATA_START, |m| m.tail),
                    append_tail: d.tail,
                    logical_sector: d.physical.logical_sector,
                    physical_sector: d.physical.physical_sector,
                    image: d.physical.image,
                })
                .collect(),
            append_only: false,
            buffered_io: cfg!(not(target_os = "linux")),
            fenced: self.poisoned,
        }
    }

    /// Count committed free segments across all devices without mutating I/O fault counters.
    pub fn pending_free_segments(&self) -> Result<u64> {
        let mut total = 0u64;
        for m in &self.committed.members {
            let Some(d) = self.devices.iter().find(|d| d.header.id == m.id) else {
                continue;
            };
            let high = (m.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free = d.inventory.count_free_segments(
                &d.physical.file,
                m.id,
                m.bank,
                m.bank_digest,
                m.free_cursor,
                high,
            )?;
            total = total.saturating_add(free);
        }
        Ok(total)
    }

    /// Active append cursor segments (both data and metadata) currently open across all devices.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        let mut active = Vec::new();
        for d in &self.devices {
            for cursor in [d.data.as_ref(), d.metadata.as_ref()].into_iter().flatten() {
                active.push(SegmentRef {
                    device: d.header.id,
                    segment: cursor.segment,
                    generation: cursor.generation,
                });
            }
        }
        active
    }

    pub(crate) fn last_bank_swap_gen(&self) -> u64 {
        self.last_bank_swap_gen
    }

    /// True when the inactive recovery root slot may still reference the opposite allocation bank
    /// or an older root prior to `max_retired_at`, requiring a root-same checkpoint commit first.
    pub(crate) fn needs_pre_reclaim_commit(&self, max_retired_at: u64) -> bool {
        self.prev_root_slot_bank_differs
            || self.prev_root_slot_gen < max_retired_at
            || self.generation() <= max_retired_at
    }
}

impl SnapshotReader {
    /// Explicit analysis only. Streams fixed inventory pages from this protected generation.
    pub fn space_stats(&self) -> Result<SpaceStats> {
        let mut stats = SpaceStats::default();
        for d in &self.inner.devices {
            stats.reserved_bytes += format::DATA_START;
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let allocated_end = (format::DATA_START + high * SEGMENT_BYTES).min(d.capacity);
            stats.unallocated_extent_bytes += d.capacity - allocated_end;
            let mut page: Option<(usize, [u8; PAGE_BYTES])> = None;
            for segment in 0..high {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                let length = SEGMENT_BYTES.min(d.capacity - base);
                let free = if segment < d.free_cursor {
                    false
                } else {
                    let ordinal = (segment / crate::space::BITS_PER_PAGE) as usize;
                    let cached = match page.as_ref() {
                        Some((i, bytes)) if *i == ordinal => bytes,
                        _ => {
                            let bytes = d.inventory.read(
                                &d.file,
                                d.header.id,
                                d.bank,
                                d.bank_digest,
                                ordinal,
                            )?;
                            &page.insert((ordinal, bytes)).1
                        }
                    };
                    crate::space::bit(cached, segment % crate::space::BITS_PER_PAGE)
                };
                if free {
                    stats.reusable_extent_bytes += length;
                } else {
                    stats.allocated_extent_bytes += length;
                }
            }
        }
        Ok(stats)
    }
    /// Count previously allocated segments currently available for reuse across all devices.
    pub fn pending_free_segments(&self) -> Result<u64> {
        let mut total = 0u64;
        for d in &self.inner.devices {
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free = d.inventory.count_free_segments(
                &d.file,
                d.header.id,
                d.bank,
                d.bank_digest,
                d.free_cursor,
                high,
            )?;
            total = total.saturating_add(free);
        }
        Ok(total)
    }

    /// Active append cursor segments (both data and metadata) captured by this immutable snapshot.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        let mut active = Vec::new();
        for d in &self.inner.devices {
            for cursor in [d.data.as_ref(), d.metadata.as_ref()].into_iter().flatten() {
                active.push(SegmentRef {
                    device: d.header.id,
                    segment: cursor.segment,
                    generation: cursor.generation,
                });
            }
        }
        active
    }

    /// Enumerate allocated, non-free, closed physical segments whose on-disk allocation generation
    /// is strictly less than `allocated_before_gen` (excludes active write cursors and free extents).
    pub fn allocated_closed_segments(&self, allocated_before_gen: u64) -> Result<Vec<SegmentRef>> {
        let mut closed = Vec::new();
        let mut header_page = AlignedPage::zeroed();
        for d in &self.inner.devices {
            let high = (d.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let mut page_cache: Option<(usize, [u8; PAGE_BYTES])> = None;
            for segment in 0..high {
                if d.data.as_ref().is_some_and(|c| c.segment == segment)
                    || d.metadata.as_ref().is_some_and(|c| c.segment == segment)
                {
                    continue;
                }
                if segment >= d.free_cursor {
                    let ordinal = (segment / crate::space::BITS_PER_PAGE) as usize;
                    let cached = match page_cache.as_ref() {
                        Some((i, bytes)) if *i == ordinal => bytes,
                        _ => {
                            let bytes = d.inventory.read(
                                &d.file,
                                d.header.id,
                                d.bank,
                                d.bank_digest,
                                ordinal,
                            )?;
                            &page_cache.insert((ordinal, bytes)).1
                        }
                    };
                    if crate::space::bit(cached, segment % crate::space::BITS_PER_PAGE) {
                        continue;
                    }
                }
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                io::read(&d.file, base, header_page.as_mut_slice())?;
                let generation =
                    format::decode_segment_generation(&header_page, &d.header, segment)?;
                if generation < allocated_before_gen {
                    closed.push(SegmentRef {
                        device: d.header.id,
                        segment,
                        generation,
                    });
                }
            }
        }
        Ok(closed)
    }

    /// Return the exact readable payload byte length (`[PAGE_BYTES .. seg_end)`) of a closed,
    /// allocated, non-free physical segment captured by this immutable snapshot.
    pub fn closed_segment_payload_len(&self, seg: SegmentRef) -> Result<u64> {
        let device = self
            .inner
            .devices
            .iter()
            .find(|d| d.header.id == seg.device)
            .ok_or(Error::NotFound)?;
        let high = (device.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
        if seg.segment >= high {
            return Err(Error::NotFound);
        }
        if device
            .data
            .as_ref()
            .is_some_and(|c| c.segment == seg.segment)
            || device
                .metadata
                .as_ref()
                .is_some_and(|c| c.segment == seg.segment)
        {
            return Err(Error::Conflict(
                "segment is still an active append cursor".into(),
            ));
        }
        if seg.segment >= device.free_cursor {
            let ordinal = (seg.segment / crate::space::BITS_PER_PAGE) as usize;
            let page = device.inventory.read(
                &device.file,
                device.header.id,
                device.bank,
                device.bank_digest,
                ordinal,
            )?;
            if crate::space::bit(&page, seg.segment % crate::space::BITS_PER_PAGE) {
                return Err(Error::NotFound);
            }
        }
        let access = Access {
            file: &device.file,
            header: &device.header,
            capacity: device.capacity,
            tail: device.tail,
            cache: &device.cache,
            bank: device.bank,
            free_cursor: device.free_cursor,
            data: device.data.as_ref(),
            metadata: device.metadata.as_ref(),
            epoch: self.inner.root.generation,
            bank_digest: device.bank_digest,
            inventory: &device.inventory,
        };
        let header_addr = Address {
            device: seg.device,
            segment: seg.segment,
            generation: seg.generation,
            offset: PAGE_BYTES as u32,
        };
        check_header(&access, header_addr)?;
        let base = format::DATA_START
            .checked_add(
                seg.segment
                    .checked_mul(SEGMENT_BYTES)
                    .ok_or(Error::InvalidArgument("segment offset overflow"))?,
            )
            .ok_or(Error::InvalidArgument("segment offset overflow"))?;
        let seg_end = base
            .saturating_add(SEGMENT_BYTES)
            .min(device.tail)
            .min(device.capacity);
        let payload_start = base.saturating_add(PAGE_BYTES as u64);
        Ok(seg_end.saturating_sub(payload_start))
    }
    pub fn root(&self) -> Option<Address> {
        self.inner.root.app_root
    }
    pub fn generation(&self) -> u64 {
        self.inner.root.generation
    }
    pub fn id(&self) -> [u8; 16] {
        self.inner.root.group
    }
    /// Geometry classification only; candidates still require validate_read and page checks.
    /// Outside the captured append bounds may be a pending page, never a cache entry.
    pub(crate) fn committed_page_candidate(&self, address: Address) -> Result<bool> {
        let device = self
            .inner
            .devices
            .iter()
            .find(|device| device.header.id == address.device)
            .ok_or_else(|| Error::Corruption("page references missing snapshot device".into()))?;
        let offset = format::physical(address)?;
        let end = offset
            .checked_add(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument("page range overflow"))?;
        let local_end = u64::from(address.offset) + PAGE_BYTES as u64;
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES)
            || local_end > SEGMENT_BYTES
            || end > device.capacity
        {
            return Err(Error::Corruption("invalid metadata page geometry".into()));
        }
        if address.generation > self.inner.root.generation || end > device.tail {
            return Ok(false);
        }
        for cursor in [device.data.as_ref(), device.metadata.as_ref()]
            .into_iter()
            .flatten()
        {
            if cursor.segment == address.segment {
                if cursor.generation != address.generation {
                    return Err(Error::Corruption(
                        "page differs from committed cursor generation".into(),
                    ));
                }
                if local_end > u64::from(cursor.used) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    pub fn validate_read(&self, address: Address, length: usize) -> Result<()> {
        let device = self
            .inner
            .devices
            .iter()
            .find(|d| d.header.id == address.device)
            .ok_or_else(|| {
                Error::Corruption("snapshot address references missing device".into())
            })?;
        let access = Access {
            file: &device.file,
            header: &device.header,
            capacity: device.capacity,
            tail: device.tail,
            cache: &device.cache,
            bank: device.bank,
            free_cursor: device.free_cursor,
            data: device.data.as_ref(),
            metadata: device.metadata.as_ref(),
            epoch: self.inner.root.generation,
            bank_digest: device.bank_digest,
            inventory: &device.inventory,
        };
        validate_range(&access, address, length)?;
        check_header(&access, address)
    }
    pub fn read_at(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let device = self
            .inner
            .devices
            .iter()
            .find(|d| d.header.id == address.device)
            .ok_or_else(|| {
                Error::Corruption("snapshot address references missing device".into())
            })?;
        let access = Access {
            file: &device.file,
            header: &device.header,
            capacity: device.capacity,
            tail: device.tail,
            cache: &device.cache,
            bank: device.bank,
            free_cursor: device.free_cursor,
            data: device.data.as_ref(),
            metadata: device.metadata.as_ref(),
            epoch: self.inner.root.generation,
            bank_digest: device.bank_digest,
            inventory: &device.inventory,
        };
        validate_range(&access, address, output.len())?;
        check_header(&access, address)?;
        io::read(access.file, format::physical(address)?, output)
    }

    pub(crate) fn read_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        if requests.is_empty() {
            return Ok(());
        }
        struct PendingRead<'a> {
            file: &'a IoFile,
            page_offset: u64,
            in_page_offset: usize,
            aligned_len: usize,
            buf: AlignedBuf,
            out: &'a mut [u8],
        }

        fn submit_chunk(chunk: &mut Vec<PendingRead<'_>>) -> Result<()> {
            let results = {
                let mut ops = Vec::with_capacity(chunk.len());
                for item in chunk.iter_mut() {
                    ops.push(DirectOp::Read {
                        file: item.file,
                        offset: item.page_offset,
                        buf: item.buf.as_mut_slice(),
                        link: false,
                    });
                }
                direct_io::submit_batch(&mut ops)?
            };
            for (idx, item) in chunk.drain(..).enumerate() {
                results.check_exact(idx, item.aligned_len)?;
                let end = item.in_page_offset + item.out.len();
                item.out
                    .copy_from_slice(&item.buf[item.in_page_offset..end]);
            }
            Ok(())
        }

        let mut chunk: Vec<PendingRead<'_>> = Vec::with_capacity(direct_io::MAX_BATCH_OPS);
        for (address, output) in requests.iter_mut() {
            if crate::journal::is_segment_address(*address) {
                return Err(Error::InvalidArgument(
                    "journal segment address is not valid for physical device batch read",
                ));
            }
            let device = self
                .inner
                .devices
                .iter()
                .find(|d| d.header.id == address.device)
                .ok_or_else(|| {
                    Error::Corruption("snapshot address references missing device".into())
                })?;
            let access = Access {
                file: &device.file,
                header: &device.header,
                capacity: device.capacity,
                tail: device.tail,
                cache: &device.cache,
                bank: device.bank,
                free_cursor: device.free_cursor,
                data: device.data.as_ref(),
                metadata: device.metadata.as_ref(),
                epoch: self.inner.root.generation,
                bank_digest: device.bank_digest,
                inventory: &device.inventory,
            };
            validate_range(&access, *address, output.len())?;
            check_header(&access, *address)?;
            if output.is_empty() {
                continue;
            }
            let phys = format::physical(*address)?;
            let page_offset = phys & !(PAGE_BYTES as u64 - 1);
            let in_page_offset = (phys - page_offset) as usize;
            let aligned_len = in_page_offset
                .checked_add(output.len())
                .and_then(|n| n.checked_next_multiple_of(PAGE_BYTES))
                .ok_or(Error::InvalidArgument("batched read alignment overflow"))?;
            let max_file_transfer = (device.file.max_transfer() / PAGE_BYTES).max(1) * PAGE_BYTES;
            if aligned_len > max_file_transfer {
                io::read(access.file, phys, output)?;
                continue;
            }
            let buf = AlignedBuf::new_zeroed(aligned_len, None)?;
            chunk.push(PendingRead {
                file: access.file,
                page_offset,
                in_page_offset,
                aligned_len,
                buf,
                out: output,
            });
            if chunk.len() == direct_io::MAX_BATCH_OPS {
                submit_chunk(&mut chunk)?;
            }
        }
        if !chunk.is_empty() {
            submit_chunk(&mut chunk)?;
        }
        Ok(())
    }
}
impl PageRead for Group {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES) {
            return Err(Error::Corruption("unaligned metadata page".into()));
        }
        let mut page = AlignedPage::zeroed();
        self.read_at(address, page.as_mut_slice())?;
        Ok(page.into_inner())
    }
}
impl PageWrite for Group {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        Group::append_page(self, page)
    }
}
impl PageRead for SnapshotReader {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES) {
            return Err(Error::Corruption("unaligned snapshot page".into()));
        }
        let mut page = AlignedPage::zeroed();
        self.read_at(address, page.as_mut_slice())?;
        Ok(page.into_inner())
    }
}
