//! Canonical shard payload. Segment ordinals and offsets are never recycled, except the
//! never-projected tail released by [`Segments::rewind_tail`].
use super::{Identity, format::HEADER, open_file, page_at};
use crate::device::{DeviceIoStats, IoFile, IoLimits};
use crate::format::FIRST_JOURNAL_DEVICE;
pub(crate) use crate::format::JOURNAL_DEVICE_SLOTS as DEVICES;
use crate::{Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES, Store};
use parking_lot::Mutex;
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const MAGIC: &[u8; 8] = &model::binary::Magic::VolumeJournalSegment.as_8();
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
    tail: AtomicU64,
    cached: Mutex<CachedSegment>,
}

impl Segments {
    pub(super) fn supports_shard(shard: u16) -> bool {
        usize::from(shard) < DEVICES
    }

    pub(super) fn open(directory: &Path, identity: Identity, sync: IoFile) -> Result<Self> {
        if !Self::supports_shard(identity.shard) {
            return Err(Error::corruption(
                "journal shard has no segment address space",
            ));
        }
        Ok(Self {
            identity,
            directory: sync.directory_path(directory).into_owned(),
            sync,
            tail: AtomicU64::new(HEADER),
            cached: Mutex::new(None),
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
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = self.identity.incarnation;
        u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) | 1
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
        let padded = bytes
            .checked_next_multiple_of(HEADER)
            .ok_or(Error::InvalidArgument(
                "journal record exceeds segment capacity".into(),
            ))?;
        if padded > SEGMENT_BYTES - HEADER {
            return Err(Error::InvalidArgument(
                "journal record exceeds segment capacity".into(),
            ));
        }
        let aligned = tail
            .checked_next_multiple_of(HEADER)
            .ok_or(Error::InvalidArgument(
                "journal segment address exhausted".into(),
            ))?;
        let offset = aligned % SEGMENT_BYTES;
        if offset < HEADER {
            Ok(aligned - offset + HEADER)
        } else if offset + padded > SEGMENT_BYTES {
            aligned
                .checked_add(SEGMENT_BYTES - offset + HEADER)
                .ok_or(Error::InvalidArgument(
                    "journal segment address exhausted".into(),
                ))
        } else {
            Ok(aligned)
        }
    }

    fn file(&self, segment: u64, create: bool) -> Result<Arc<IoFile>> {
        let mut cached = self.cached.lock();
        if let Some((ordinal, file)) = &*cached
            && *ordinal == segment
        {
            return Ok(file.clone());
        }
        let path = self.path(segment);
        let file = match open_file(&path, false, &self.sync) {
            Ok(file) => {
                if page_at(&file, 0)? != self.header(segment) {
                    return Err(Error::corruption("journal segment identity differs"));
                }
                file
            }
            Err(error)
                if create && matches!(&error, Error::Io(e) if e.kind() == ErrorKind::NotFound) =>
            {
                // A crash can only leave a `.tmp-*` staging file or a complete, bound header.
                model::fs::atomic_write(&path, &self.header(segment), None)?;
                open_file(&path, false, &self.sync)?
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

    pub(super) fn publish(&self, tail: u64) {
        self.tail.store(tail, Ordering::Release);
    }

    pub(super) fn published(&self, end: u64) -> bool {
        end <= self.tail.load(Ordering::Acquire)
    }

    pub(super) fn recover_tail(&self, tail: u64) -> Result<()> {
        let segment = (tail - 1) / SEGMENT_BYTES;
        let offset = (tail - segment * SEGMENT_BYTES).next_multiple_of(HEADER);
        match open_file(&self.path(segment), false, &self.sync) {
            Ok(file) if file.metadata()?.len() > offset => file.set_len(offset)?,
            Ok(_) => {}
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let removed = remove_if_present(&self.path(segment + 1))?;
        let temporary = sweep_temp_files(&self.directory)?;
        if removed || temporary {
            self.sync.sync_all()?;
        }
        self.publish(tail);
        Ok(())
    }

    /// Discard every payload byte after `tail` on a live shard whose uncheckpointed suffix was
    /// removed. Removed payloads were never projected or checkpointed, so no COW reference can
    /// name an offset this releases for reuse.
    pub(super) fn rewind_tail(&self, tail: u64) -> Result<()> {
        *self.cached.lock() = None;
        let segment = (tail - 1) / SEGMENT_BYTES;
        let mut later = segment + 1;
        let mut removed = false;
        while remove_if_present(&self.path(later))? {
            removed = true;
            later += 1;
        }
        if removed {
            self.sync.sync_all()?;
        }
        self.recover_tail(tail)
    }

    pub(super) fn payload_address(&self, offset: u64, bytes: usize) -> Result<Address> {
        let start = offset % SEGMENT_BYTES;
        if bytes == 0
            || start < HEADER
            || start + bytes as u64 > SEGMENT_BYTES
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| !self.published(end))
        {
            return Err(Error::corruption(
                "journal locator exceeds published payload bounds",
            ));
        }
        Ok(self.address(offset / SEGMENT_BYTES, start as u32))
    }

    fn read_address(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let absolute = address
            .segment
            .checked_mul(SEGMENT_BYTES)
            .and_then(|start| start.checked_add(u64::from(address.offset)))
            .ok_or_else(|| Error::corruption("journal locator address overflow"))?;
        if self.payload_address(absolute, output.len())? != address {
            return Err(Error::corruption(
                "journal locator belongs to another segment",
            ));
        }
        self.read(absolute, output)
    }

    fn segment_bytes(&self, address: Address) -> Result<u64> {
        if self.address(address.segment, address.offset) != address {
            return Err(Error::corruption(
                "journal locator belongs to another segment",
            ));
        }
        let length = self
            .file(address.segment, false)
            .map_err(missing_segment)?
            .metadata()?
            .len();
        if !(HEADER..=SEGMENT_BYTES).contains(&length) || u64::from(address.offset) >= length {
            return Err(Error::corruption("journal segment bounds differ"));
        }
        Ok(length - HEADER)
    }

    pub(super) fn reclaim(&self, keep: &mut dyn FnMut(Address) -> Result<bool>) -> Result<u64> {
        self.cached.lock().take();
        let mut removed = 0;
        for row in fs::read_dir(&self.directory)? {
            let row = row?;
            let name = row.file_name();
            let Some(ordinal) = name.to_str().and_then(|n| n.strip_prefix("payload-")) else {
                continue;
            };
            let segment = u64::from_str_radix(ordinal, 16)
                .map_err(|_| Error::corruption("invalid journal segment name"))?;
            if row.path() != self.path(segment) || !row.file_type()?.is_file() {
                return Err(Error::corruption("noncanonical journal segment file"));
            }
            if !keep(self.address(segment, HEADER as u32))? {
                fs::remove_file(row.path())?;
                removed += 1;
            }
        }
        if removed != 0 {
            self.sync.sync_all()?;
        }
        Ok(removed)
    }
}

fn remove_if_present(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn sweep_temp_files(directory: &Path) -> Result<bool> {
    let mut removed = false;
    for row in fs::read_dir(directory)? {
        let row = row?;
        if row
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(".tmp-"))
            && row.file_type()?.is_file()
        {
            fs::remove_file(row.path())?;
            removed = true;
        }
    }
    Ok(removed)
}

impl Store {
    pub(super) fn bind_journal_segments(&self, segments: Arc<Segments>) -> Result<()> {
        self.inner.journal.segments[usize::from(segments.identity.shard)]
            .set(segments)
            .map_err(|_| Error::corruption("journal segment address space is already bound"))
    }
}

impl crate::Maintenance<'_> {
    /// The drained approval owner has checked that every registered payload space is settled.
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
            .journal
            .segments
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
        self.journal
            .segments
            .get(index(address.device))
            .and_then(|slot| slot.get())
            .ok_or_else(|| Error::corruption("journal segment address space is unbound"))?
            .segment_bytes(address)
    }

    pub(crate) fn read_journal_segment(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.journal.segments[index(address.device)]
            .get()
            .ok_or_else(|| Error::corruption("journal segment address space is unbound"))?
            .read_address(address, output)
    }
}

pub(super) fn missing_segment(error: Error) -> Error {
    match &error {
        Error::Io(cause) if cause.kind() == ErrorKind::NotFound => {
            Error::corruption("published journal segment is missing")
        }
        _ => error,
    }
}
