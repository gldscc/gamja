use super::*;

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
        #[cfg(test)]
        if let Some(reader) = &self.derived {
            return Ok(reader.clone());
        }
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
            buffered_io: true,
            fenced: self.poisoned,
        }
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
            let mut page = None;
            for segment in 0..high {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                let length = SEGMENT_BYTES.min(d.capacity - base);
                let free = if segment < d.free_cursor {
                    false
                } else {
                    let ordinal = (segment / crate::space::BITS_PER_PAGE) as usize;
                    if page.as_ref().is_none_or(|(i, _)| *i != ordinal) {
                        page = Some((
                            ordinal,
                            d.inventory.read(
                                &d.file,
                                d.header.id,
                                d.bank,
                                d.bank_digest,
                                ordinal,
                            )?,
                        ));
                    }
                    crate::space::bit(
                        &page.as_ref().unwrap().1,
                        segment % crate::space::BITS_PER_PAGE,
                    )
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
}
impl PageRead for Group {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES) {
            return Err(Error::Corruption("unaligned metadata page".into()));
        }
        let mut page = [0; PAGE_BYTES];
        self.read_at(address, &mut page)?;
        Ok(page)
    }
}
impl PageWrite for Group {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        Group::append_page(self, page)
    }

    fn packed_tree_pages(&self) -> bool {
        self.devices[0].header.packed_tree_pages
    }
}
impl PageRead for SnapshotReader {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if !(address.offset as usize).is_multiple_of(PAGE_BYTES) {
            return Err(Error::Corruption("unaligned snapshot page".into()));
        }
        let mut page = [0; PAGE_BYTES];
        self.read_at(address, &mut page)?;
        Ok(page)
    }
}

pub(super) struct Access<'a> {
    pub(super) file: &'a IoFile,
    pub(super) header: &'a DeviceHeader,
    pub(super) capacity: u64,
    pub(super) tail: u64,
    pub(super) cache: &'a HeaderCache,
    pub(super) bank: u8,
    pub(super) free_cursor: u64,
    pub(super) data: Option<&'a Cursor>,
    pub(super) metadata: Option<&'a Cursor>,
    pub(super) epoch: u64,
    pub(super) bank_digest: [u8; 32],
    pub(super) inventory: &'a crate::space::BankCache,
}
impl<'a> Access<'a> {
    pub(super) fn device(d: &'a Device) -> Self {
        Self {
            file: &d.physical.file,
            header: &d.header,
            capacity: d.capacity,
            tail: d.tail,
            cache: &d.cache,
            bank: d.bank,
            free_cursor: d.free_cursor,
            data: d.data.as_ref(),
            metadata: d.metadata.as_ref(),
            epoch: u64::MAX,
            bank_digest: d.bank_digest,
            inventory: &d.inventory,
        }
    }
}
pub(super) fn validate_range(access: &Access<'_>, address: Address, length: usize) -> Result<()> {
    let offset = format::physical(address)?;
    let end = offset
        .checked_add(length as u64)
        .ok_or(Error::InvalidArgument("read length overflow"))?;
    if address.device != access.header.id
        || address.offset as u64 + length as u64 > SEGMENT_BYTES
        || end > access.tail
        || end > access.capacity
    {
        return Err(Error::Corruption(
            "physical range is outside allocated segment data".into(),
        ));
    }
    if address.generation > access.epoch {
        return Err(Error::Corruption("address is newer than snapshot".into()));
    }
    for c in [access.data, access.metadata].into_iter().flatten() {
        if c.segment == address.segment
            && (c.generation != address.generation
                || address.offset as u64 + length as u64 > c.used as u64)
        {
            return Err(Error::Corruption(
                "read exceeds snapshot append cursor".into(),
            ));
        }
    }
    if address.segment >= access.free_cursor {
        let index = (address.segment / crate::space::BITS_PER_PAGE) as usize;
        let p = access.inventory.read(
            access.file,
            access.header.id,
            access.bank,
            access.bank_digest,
            index,
        )?;
        if crate::space::bit(&p, address.segment % crate::space::BITS_PER_PAGE) {
            return Err(Error::Corruption("address references free segment".into()));
        }
    }
    Ok(())
}
pub(super) fn check_header(access: &Access<'_>, address: Address) -> Result<()> {
    let lock_cache = || {
        access
            .cache
            .lock()
            .map_err(|_| Error::Corruption("segment header cache poisoned".into()))
    };
    let identity = (address.segment, address.generation);
    if lock_cache()?.touch(identity) {
        return Ok(());
    }
    // The snapshot pin protects the segment while other readers use the cache.
    let base = address
        .segment
        .checked_mul(SEGMENT_BYTES)
        .and_then(|n| n.checked_add(format::DATA_START))
        .ok_or(Error::InvalidArgument("segment offset overflow"))?;
    let mut page = [0; PAGE_BYTES];
    io::read(access.file, base, &mut page)?;
    format::check_segment(&page, access.header, address.segment, address.generation)?;
    lock_cache()?.insert(identity);
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn alternating_segment_validation_reads_each_header_once_and_keeps_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("headers.img");
        let mut group = Group::create_image(&path, format::DATA_START + 4 * SEGMENT_BYTES).unwrap();
        let data = group.append_bytes(b"data").unwrap();
        let metadata = group.append_page(&[7; PAGE_BYTES]).unwrap();
        assert_ne!(data.segment, metadata.segment);
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        // Separate the existing inventory page cache's cold read from header reads.
        reader.validate_read(data, 4).unwrap();
        reader.validate_read(metadata, PAGE_BYTES).unwrap();
        *reader.inner.devices[0].cache.lock().unwrap() = HeaderEntries::default();
        let before = io::read_syscalls();
        for _ in 0..64 {
            reader.validate_read(data, 4).unwrap();
            reader.validate_read(metadata, PAGE_BYTES).unwrap();
        }
        assert_eq!(io::read_syscalls() - before, 2);
        assert!(
            reader
                .validate_read(
                    Address {
                        generation: 0,
                        ..data
                    },
                    1
                )
                .is_err()
        );
        assert!(
            reader
                .validate_read(
                    Address {
                        generation: data.generation + 1,
                        ..data
                    },
                    1
                )
                .is_err()
        );
        let pending = group.append_bytes(b"pending").unwrap();
        assert!(reader.validate_read(pending, 7).is_err());
        group.rollback_uncommitted().unwrap();
        let reused = group.append_bytes(b"reused!").unwrap();
        assert_eq!(pending, reused);
        assert!(reader.validate_read(reused, 7).is_err());
        // The writer's independently bounded memo also retains both identities.
        let before = io::read_syscalls();
        for _ in 0..64 {
            check_header(&Access::device(&group.devices[0]), data).unwrap();
            check_header(&Access::device(&group.devices[0]), metadata).unwrap();
        }
        assert_eq!(io::read_syscalls() - before, 0);
        // Existing per-view reservation covers the fixed <=32-device directory.
        assert!(
            std::mem::size_of::<ReadDevice>() * format::MAX_DEVICES + 512
                <= crate::budget::VIEW_BYTES
        );
        assert_eq!(std::mem::size_of::<HeaderEntries>(), 32);
    }

    #[test]
    fn reused_segment_cannot_retain_an_old_header_proof_after_cursor_retirement() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("reuse-header.img"), 2 << 20).unwrap();
        let store = crate::Store::new(group, crate::Limits::default()).unwrap();
        store.drain(std::time::Duration::from_secs(1)).unwrap();
        store
            .maintenance(|session| {
                let group = session.group();
                let old = group.append_bytes(b"old")?;
                group.commit(None)?;
                group.collect_segments(|_, _| Ok(()))?;
                let current = group.append_bytes(b"new")?;
                assert_eq!(current.segment, old.segment);
                assert_ne!(current.generation, old.generation);
                group.commit(None)?;
                assert!(group.retire_data_segment(current)?);
                let mut bytes = [0; 3];
                assert!(matches!(
                    group.read_at(old, &mut bytes),
                    Err(Error::Corruption(_))
                ));
                group.read_at(current, &mut bytes)?;
                assert_eq!(&bytes, b"new");
                Ok(())
            })
            .unwrap();
        let mut entries = HeaderEntries::default();
        entries.insert((5, 1));
        entries.insert((6, 1));
        entries.insert((5, 2)); // Old generation was in slot1.
        assert!(!entries.touch((5, 1)));
        entries.insert((5, 3)); // Old generation was in slot0.
        assert!(!entries.touch((5, 2)));
        assert!(entries.touch((6, 1)));
        entries.insert((0, 0));
        assert!(!entries.touch((0, 0)));
    }

    #[test]
    fn failed_header_verification_is_never_memoized_or_evicts_verified_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad-header.img");
        let mut group = Group::create_image(&path, format::DATA_START + 4 * SEGMENT_BYTES).unwrap();
        let data = group.append_bytes(b"data").unwrap();
        let metadata = group.append_page(&[7; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        reader.validate_read(metadata, PAGE_BYTES).unwrap();
        *reader.inner.devices[0].cache.lock().unwrap() = HeaderEntries::default();
        reader.validate_read(data, 4).unwrap();
        let offset = format::DATA_START + metadata.segment * SEGMENT_BYTES;
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[255], offset).unwrap();
        let before = io::read_syscalls();
        for _ in 0..2 {
            assert!(matches!(
                reader.validate_read(metadata, PAGE_BYTES),
                Err(Error::Corruption(_))
            ));
            reader.validate_read(data, 4).unwrap();
        }
        assert_eq!(io::read_syscalls() - before, 2);
    }
}
