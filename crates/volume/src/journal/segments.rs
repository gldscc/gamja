//! Canonical shard payload. Segment ordinals and offsets are never recycled, except the
//! never-projected tail released by [`Segments::rewind_tail`].
use super::{Identity, LOG_LENGTH, format::HEADER, open_file, page_at};
use crate::block_container::RegionBounds;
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

struct EmbeddedPayload {
    window: Arc<IoFile>,
    capacity: u64,
    reclaimed_tail: AtomicU64,
}

pub(crate) struct Segments {
    identity: Identity,
    directory: PathBuf,
    sync: IoFile,
    tail: AtomicU64,
    cached: Mutex<CachedSegment>,
    embedded: Option<EmbeddedPayload>,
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
            embedded: None,
        })
    }

    pub(super) fn open_embedded(
        file: &IoFile,
        lane_bounds: RegionBounds,
        identity: Identity,
    ) -> Result<Self> {
        if !Self::supports_shard(identity.shard) {
            return Err(Error::corruption(
                "journal shard has no segment address space",
            ));
        }
        let payload_offset = lane_bounds
            .offset
            .checked_add(LOG_LENGTH)
            .ok_or_else(|| Error::InvalidArgument("embedded lane offset overflow".into()))?;
        let capacity = lane_bounds
            .len
            .checked_sub(LOG_LENGTH)
            .filter(|&len| len >= 512 * 1024 && len.is_multiple_of(PAGE_BYTES as u64))
            .ok_or_else(|| {
                Error::InvalidArgument("embedded approval lane payload room below 512 KiB".into())
            })?;
        let window = Arc::new(file.with_window(payload_offset, capacity)?);
        let sync = file.with_window(payload_offset, capacity)?;
        Ok(Self {
            identity,
            directory: PathBuf::new(),
            sync,
            tail: AtomicU64::new(HEADER),
            cached: Mutex::new(None),
            embedded: Some(EmbeddedPayload {
                window,
                capacity,
                reclaimed_tail: AtomicU64::new(HEADER),
            }),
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

    pub(super) fn next_position(&self, tail: u64, bytes: u64) -> Result<u64> {
        let Some(emb) = &self.embedded else {
            return Self::position(tail, bytes);
        };
        let padded = bytes
            .checked_next_multiple_of(HEADER)
            .ok_or(Error::InvalidArgument(
                "journal record exceeds segment capacity".into(),
            ))?;
        if padded > emb.capacity {
            return Err(Error::InvalidArgument(
                "journal record exceeds embedded lane capacity".into(),
            ));
        }
        let aligned =
            tail.max(HEADER)
                .checked_next_multiple_of(HEADER)
                .ok_or(Error::InvalidArgument(
                    "journal segment address exhausted".into(),
                ))?;
        let rel = aligned - HEADER;
        let ring_off = rel % emb.capacity;
        let pos = if ring_off + padded > emb.capacity {
            aligned
                .checked_add(emb.capacity - ring_off)
                .ok_or(Error::InvalidArgument(
                    "journal segment address exhausted".into(),
                ))?
        } else {
            aligned
        };
        let end = pos.checked_add(padded).ok_or(Error::InvalidArgument(
            "journal segment address exhausted".into(),
        ))?;
        let reclaimed = emb.reclaimed_tail.load(Ordering::Acquire);
        if end.saturating_sub(reclaimed) > emb.capacity {
            return Err(Error::ResourceExhausted(
                super::Shard::NEEDS_CHECKPOINT.into(),
            ));
        }
        Ok(pos)
    }

    pub(super) fn file_offset(&self, offset: u64) -> u64 {
        if let Some(emb) = &self.embedded {
            (offset - HEADER) % emb.capacity
        } else {
            offset % SEGMENT_BYTES
        }
    }

    pub(super) fn same_backing_slice(&self, a: u64, b: u64) -> bool {
        if let Some(emb) = &self.embedded {
            (a - HEADER) / emb.capacity == (b - HEADER) / emb.capacity
        } else {
            a / SEGMENT_BYTES == b / SEGMENT_BYTES
        }
    }

    pub(super) fn append_file(&self, offset: u64) -> Result<Arc<IoFile>> {
        if let Some(emb) = &self.embedded {
            return Ok(Arc::clone(&emb.window));
        }
        self.file(offset / SEGMENT_BYTES, true)
    }

    pub(super) fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        if let Some(emb) = &self.embedded {
            emb.window
                .read_exact_at(output, (offset - HEADER) % emb.capacity)?;
            return Ok(());
        }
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
        if self.embedded.is_some() {
            self.publish(tail);
            return Ok(());
        }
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
        if self.embedded.is_some() {
            self.publish(tail);
            return Ok(());
        }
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
        if let Some(emb) = &self.embedded {
            if bytes == 0
                || offset < HEADER
                || offset
                    .checked_add(bytes as u64)
                    .is_none_or(|end| !self.published(end))
            {
                return Err(Error::corruption(
                    "journal locator exceeds published payload bounds",
                ));
            }
            let rel = offset - HEADER;
            let lap = rel / emb.capacity;
            let ring_off = rel % emb.capacity;
            if ring_off + bytes as u64 > emb.capacity {
                return Err(Error::corruption(
                    "journal locator exceeds embedded lane slice",
                ));
            }
            return Ok(self.address(lap, (HEADER + ring_off) as u32));
        }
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
        let absolute = if let Some(emb) = &self.embedded {
            if u64::from(address.offset) < HEADER {
                return Err(Error::corruption("invalid embedded journal offset"));
            }
            address
                .segment
                .checked_mul(emb.capacity)
                .and_then(|start| start.checked_add(u64::from(address.offset)))
                .ok_or_else(|| Error::corruption("journal locator address overflow"))?
        } else {
            address
                .segment
                .checked_mul(SEGMENT_BYTES)
                .and_then(|start| start.checked_add(u64::from(address.offset)))
                .ok_or_else(|| Error::corruption("journal locator address overflow"))?
        };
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
        if let Some(emb) = &self.embedded {
            if u64::from(address.offset) < HEADER
                || u64::from(address.offset) >= HEADER + emb.capacity
            {
                return Err(Error::corruption("journal segment bounds differ"));
            }
            let ring_off = u64::from(address.offset) - HEADER;
            let abs = address
                .segment
                .checked_mul(emb.capacity)
                .and_then(|start| start.checked_add(u64::from(address.offset)))
                .ok_or_else(|| Error::corruption("journal locator address overflow"))?;
            let tail = self.tail.load(Ordering::Acquire);
            if abs >= tail {
                return Err(Error::corruption("journal segment bounds differ"));
            }
            return Ok((tail - abs).min(emb.capacity - ring_off));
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
        if let Some(emb) = &self.embedded {
            let tail = self.tail.load(Ordering::Acquire);
            let reclaimed = emb.reclaimed_tail.load(Ordering::Acquire);
            if tail <= reclaimed {
                return Ok(0);
            }
            let start_lap = (reclaimed - HEADER) / emb.capacity;
            let end_lap = (tail - HEADER) / emb.capacity;
            let mut next_reclaimed = reclaimed;
            let mut count = 0u64;
            for lap in start_lap..end_lap {
                if keep(self.address(lap, HEADER as u32))? {
                    break;
                }
                next_reclaimed = HEADER + (lap + 1) * emb.capacity;
                count += 1;
            }
            if end_lap == start_lap && !keep(self.address(start_lap, HEADER as u32))? {
                next_reclaimed = tail;
                count += 1;
            }
            if next_reclaimed > reclaimed {
                emb.reclaimed_tail.store(next_reclaimed, Ordering::Release);
            }
            return Ok(count);
        }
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
