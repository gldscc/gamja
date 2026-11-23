//! Canonical shard payload. Segment ordinals and offsets are never recycled.
use super::{
    Identity, corrupt,
    format::{HEADER, INTAKE_BIT, lane},
    open_file, page_at,
};
use crate::device::{DeviceIoStats, IoFile, IoLimits};
use crate::format::FIRST_JOURNAL_DEVICE;
pub(crate) use crate::format::JOURNAL_DEVICE_SLOTS as DEVICES;
use crate::{Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES, Store};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const MAGIC: &[u8; 8] = b"GJSEG001";
type CachedSegment = Option<(u64, Arc<IoFile>)>;

fn index(device: u32) -> usize {
    (u32::MAX - device) as usize
}

pub fn is_segment_address(address: Address) -> bool {
    address.device >= FIRST_JOURNAL_DEVICE
}

pub(crate) struct Segments {
    identity: Identity,
    directory: PathBuf,
    sync: IoFile,
    tails: [AtomicU64; 2],
    cached: [Mutex<CachedSegment>; 2],
    pub(super) intake_busy: AtomicBool,
}

impl Segments {
    pub(super) fn supports_shard(shard: u16) -> bool {
        usize::from(shard) < DEVICES
    }

    pub(super) fn open(directory: &Path, identity: Identity, sync: IoFile) -> Result<Self> {
        if !Self::supports_shard(identity.shard) {
            return Err(corrupt("journal shard has no segment address space"));
        }
        Ok(Self {
            identity,
            directory: sync.directory_path(directory).into_owned(),
            sync,
            tails: std::array::from_fn(|_| AtomicU64::new(HEADER)),
            cached: Default::default(),
            intake_busy: AtomicBool::new(false),
        })
    }

    fn header(&self, segment: u64) -> [u8; PAGE_BYTES] {
        let mut page = self.identity.encode(MAGIC);
        page[56..64].copy_from_slice(&segment.to_be_bytes());
        let digest = blake3::hash(&page[..PAGE_BYTES - 32]);
        page[PAGE_BYTES - 32..].copy_from_slice(digest.as_bytes());
        page
    }

    fn path(&self, segment: u64) -> PathBuf {
        self.directory.join(format!("payload-{segment:016x}"))
    }

    fn generation(&self) -> u64 {
        u64::from_be_bytes(self.identity.incarnation[..8].try_into().unwrap()) | 1
    }

    fn address(&self, segment: u64, offset: u32) -> Address {
        Address {
            device: u32::MAX - u32::from(self.identity.shard),
            segment,
            generation: self.generation(),
            offset,
        }
    }

    pub(super) fn position(tail: u64, bytes: u64) -> Result<u64> {
        if bytes > SEGMENT_BYTES - HEADER {
            return Err(Error::InvalidArgument(
                "journal record exceeds segment capacity",
            ));
        }
        let offset = tail % SEGMENT_BYTES;
        if offset < HEADER {
            Ok(tail - offset + HEADER)
        } else if offset + bytes > SEGMENT_BYTES {
            tail.checked_add(SEGMENT_BYTES - offset + HEADER)
                .ok_or(Error::InvalidArgument("journal segment address exhausted"))
        } else {
            Ok(tail)
        }
    }

    fn file(&self, segment: u64, create: bool) -> Result<Arc<IoFile>> {
        let intake = segment & (INTAKE_BIT / SEGMENT_BYTES) != 0;
        let mut cached = self.cached[usize::from(intake)]
            .lock()
            .map_err(|_| corrupt("journal segment cache poisoned"))?;
        if let Some((ordinal, file)) = &*cached
            && *ordinal == segment
        {
            return Ok(file.clone());
        }
        let path = self.path(segment);
        let file = match open_file(&path, false, &self.sync) {
            Ok(file) => {
                if page_at(&file, 0)? != self.header(segment) {
                    return Err(corrupt("journal segment identity differs"));
                }
                file
            }
            Err(error)
                if create && matches!(&error, Error::Io(e) if e.kind() == ErrorKind::NotFound) =>
            {
                // A crash can only leave the temporary file or a complete, bound header.
                let temp = self.directory.join(temporary_name(intake));
                remove_if_present(&temp)?;
                let file = open_file(&temp, true, &self.sync)?;
                file.write_all_at(&self.header(segment), 0)?;
                file.sync_data()?;
                fs::rename(temp, path)?;
                self.sync.sync_all()?;
                file
            }
            Err(e) => return Err(e),
        };
        let file = Arc::new(file);
        *cached = Some((segment, file.clone()));
        Ok(file)
    }

    pub(super) fn append_file(&self, offset: u64) -> Result<Arc<IoFile>> {
        self.file(offset / SEGMENT_BYTES, true)
    }

    pub(super) fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        self.file(offset / SEGMENT_BYTES, false)?
            .read_exact_at(output, offset % SEGMENT_BYTES)?;
        Ok(())
    }

    pub(crate) fn enable_io_queue(&self, limits: IoLimits) -> Result<()> {
        self.sync.enable_queue(limits)
    }

    pub(crate) fn device_io_stats(&self) -> Option<DeviceIoStats> {
        self.sync.queue_stats()
    }

    pub(super) fn publish(&self, offset: u64, tail: u64) {
        self.tails[lane(offset)].store(tail, Ordering::Release);
    }

    pub(super) fn tail(&self, index: usize) -> u64 {
        self.tails[index].load(Ordering::Acquire)
    }

    pub(super) fn published(&self, start: u64, end: u64) -> bool {
        lane(start) == lane(end) && (end & !INTAKE_BIT) <= self.tail(lane(start))
    }

    pub(super) fn recover_tails(&self, [main, intake]: [u64; 2], repair: bool) -> Result<()> {
        self.recover_tail(main, false, repair)?;
        self.recover_tail(intake, true, repair)?;
        self.publish(0, main);
        self.publish(INTAKE_BIT, intake);
        Ok(())
    }

    fn recover_tail(&self, tail: u64, intake: bool, repair: bool) -> Result<()> {
        let tagged = if intake { tail | INTAKE_BIT } else { tail };
        let segment = (tagged - 1) / SEGMENT_BYTES;
        let offset = tagged - segment * SEGMENT_BYTES;
        if !repair {
            self.validate_copy_tail(segment, offset, intake)?;
            return Ok(());
        }
        match open_file(&self.path(segment), false, &self.sync) {
            Ok(file) if file.metadata()?.len() > offset => file.set_len(offset)?,
            Ok(_) => {}
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let removed = remove_if_present(&self.path(segment + 1))?;
        let temporary = remove_if_present(&self.directory.join(temporary_name(intake)))?;
        if removed || temporary {
            self.sync.sync_all()?;
        }
        Ok(())
    }

    fn validate_copy_tail(&self, segment: u64, offset: u64, intake: bool) -> Result<()> {
        let conflict = || Error::Conflict("journal tail requires recovery".into());
        match fs::symlink_metadata(self.path(segment)) {
            Ok(meta) if meta.is_file() && meta.len() <= offset => {}
            Ok(_) => return Err(conflict()),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        for path in [
            self.path(segment + 1),
            self.directory.join(temporary_name(intake)),
        ] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Err(conflict()),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(super) fn payload_address(&self, offset: u64, bytes: usize) -> Result<Address> {
        let start = offset % SEGMENT_BYTES;
        if bytes == 0
            || start < HEADER
            || start + bytes as u64 > SEGMENT_BYTES
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| !self.published(offset, end))
        {
            return Err(corrupt("journal locator exceeds published payload bounds"));
        }
        Ok(self.address(offset / SEGMENT_BYTES, start as u32))
    }

    fn read_address(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let absolute = address
            .segment
            .checked_mul(SEGMENT_BYTES)
            .and_then(|start| start.checked_add(u64::from(address.offset)))
            .ok_or_else(|| corrupt("journal locator address overflow"))?;
        if self.payload_address(absolute, output.len())? != address {
            return Err(corrupt("journal locator belongs to another segment"));
        }
        self.read(absolute, output)
    }

    fn segment_bytes(&self, address: Address) -> Result<u64> {
        if self.address(address.segment, address.offset) != address {
            return Err(corrupt("journal locator belongs to another segment"));
        }
        let length = self
            .file(address.segment, false)
            .map_err(missing_segment)?
            .metadata()?
            .len();
        if !(HEADER..=SEGMENT_BYTES).contains(&length) || u64::from(address.offset) >= length {
            return Err(corrupt("journal segment bounds differ"));
        }
        Ok(length - HEADER)
    }

    pub(super) fn reclaim(&self, keep: &mut dyn FnMut(Address) -> Result<bool>) -> Result<u64> {
        for cached in &self.cached {
            cached
                .lock()
                .map_err(|_| corrupt("journal segment cache poisoned"))?
                .take();
        }
        let mut removed = 0;
        self.visit_files(|address, path| {
            if !keep(address)? {
                fs::remove_file(path)?;
                removed += 1;
            }
            Ok(())
        })?;
        if removed != 0 {
            self.sync.sync_all()?;
        }
        Ok(removed)
    }

    pub(super) fn visit_files(
        &self,
        mut visit: impl FnMut(Address, &Path) -> Result<()>,
    ) -> Result<()> {
        for row in fs::read_dir(&self.directory)? {
            let row = row?;
            let name = row.file_name();
            let Some(ordinal) = name.to_str().and_then(|n| n.strip_prefix("payload-")) else {
                continue;
            };
            let segment = u64::from_str_radix(ordinal, 16)
                .map_err(|_| corrupt("invalid journal segment name"))?;
            if row.path() != self.path(segment) || !row.file_type()?.is_file() {
                return Err(corrupt("noncanonical journal segment file"));
            }
            visit(self.address(segment, HEADER as u32), &row.path())?;
        }
        Ok(())
    }
}

fn temporary_name(intake: bool) -> &'static str {
    if intake {
        ".new-intake"
    } else {
        ".new-payload"
    }
}

fn remove_if_present(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Store {
    pub(super) fn bind_journal_segments(&self, segments: Arc<Segments>) -> Result<()> {
        self.inner.journal_segments[usize::from(segments.identity.shard)]
            .set(segments)
            .map_err(|_| corrupt("journal segment address space is already bound"))
    }
}

impl crate::Maintenance<'_> {
    /// The drained approval owner has checked that every registered payload
    /// space is settled. Historical spaces were registered checkpointed.
    pub(in crate::journal) fn reclaim_journal_payloads(
        &self,
        store: &Store,
        keep: &mut dyn FnMut(Address) -> Result<bool>,
    ) -> Result<u64> {
        if !self.belongs_to(store) {
            return Err(Error::Conflict(
                "journal reclamation belongs to another Store".into(),
            ));
        }
        let mut removed = 0;
        for segments in store
            .inner
            .journal_segments
            .iter()
            .filter_map(|slot| slot.get())
        {
            removed += segments.reclaim(keep)?;
        }
        Ok(removed)
    }
}

impl crate::transaction::Inner {
    pub(crate) fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.journal_segments
            .get(index(address.device))
            .and_then(|slot| slot.get())
            .ok_or_else(|| corrupt("journal segment address space is unbound"))?
            .segment_bytes(address)
    }

    pub(crate) fn read_journal_segment(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.journal_segments[index(address.device)]
            .get()
            .ok_or_else(|| corrupt("journal segment address space is unbound"))?
            .read_address(address, output)
    }
}

pub(super) fn missing_segment(error: Error) -> Error {
    match &error {
        Error::Io(cause) if cause.kind() == ErrorKind::NotFound => {
            corrupt("published journal segment is missing")
        }
        _ => error,
    }
}
