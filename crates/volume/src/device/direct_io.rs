//! Isolated physical I/O backend: Linux hard-cut `O_DIRECT` + `io_uring`, minimal positional
//! fallback on non-Linux hosts (macOS dev/test), plus 4 KiB-aligned buffers charged to `MemoryLease`.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use super::IoFile;
use crate::{Error, PAGE_BYTES, Result, Store, budget::MemoryLease};
use std::{
    alloc::{self, Layout},
    fs::{File, OpenOptions},
    io,
    ops::{Deref, DerefMut},
    path::Path,
    ptr::NonNull,
    sync::Mutex,
};

pub(crate) const DIRECT_ALIGN: usize = PAGE_BYTES;
pub(crate) const MAX_BATCH_OPS: usize = 64;
#[cfg(target_os = "linux")]
const RING_ENTRIES: u32 = MAX_BATCH_OPS as u32;
#[cfg(target_os = "linux")]
const BOUNCE_CHUNK_BYTES: usize = 256 * 1024;

/// 4 KiB-aligned single page buffer on the stack (zero heap allocation, zero `unsafe`).
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPage(pub(crate) [u8; PAGE_BYTES]);

impl AlignedPage {
    pub(crate) const fn zeroed() -> Self {
        Self([0; PAGE_BYTES])
    }

    pub(crate) const fn from_array(bytes: [u8; PAGE_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn into_inner(self) -> [u8; PAGE_BYTES] {
        self.0
    }
}

impl Deref for AlignedPage {
    type Target = [u8; PAGE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned contiguous two-page (8 KiB) buffer for dual-copy proofs, witnesses, and metadata pairs.
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPair(pub(crate) [u8; 2 * PAGE_BYTES]);

impl AlignedPair {
    pub(crate) const fn zeroed() -> Self {
        Self([0; 2 * PAGE_BYTES])
    }

    pub(crate) fn from_pair(page: &[u8; PAGE_BYTES]) -> Self {
        let mut pair = Self::zeroed();
        pair.0[..PAGE_BYTES].copy_from_slice(page);
        pair.0[PAGE_BYTES..].copy_from_slice(page);
        pair
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn split_pages(&self) -> (&[u8; PAGE_BYTES], &[u8; PAGE_BYTES]) {
        let (a, b) = self.0.split_at(PAGE_BYTES);
        (a.try_into().unwrap(), b.try_into().unwrap())
    }
}

impl Deref for AlignedPair {
    type Target = [u8; 2 * PAGE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPair {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned heap buffer optionally charged to a `Store::reserve_memory` `MemoryLease`.
pub(crate) struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    capacity: usize,
    _lease: Option<MemoryLease>,
}

// SAFETY: `AlignedBuf` uniquely owns its heap allocation (and optional `MemoryLease`),
// identical to `Box<[u8]>`, with no interior mutability or thread-local affinity.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references `&AlignedBuf` only permit immutable slice reads (`&[u8]`).
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    pub(crate) fn new_zeroed(len: usize, lease: Option<MemoryLease>) -> Result<Self> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple",
            ));
        }
        if lease.as_ref().is_some_and(|l| l.bytes() < len) {
            return Err(Error::InvalidArgument(
                "memory lease is smaller than direct I/O buffer",
            ));
        }
        let layout = Layout::from_size_align(len, DIRECT_ALIGN)
            .map_err(|_| Error::InvalidArgument("direct I/O buffer layout overflow"))?;
        // SAFETY: `layout.size() == len > 0` and `DIRECT_ALIGN == 4096` is a power of two.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            Error::ResourceExhausted("4 KiB aligned buffer allocation failed".into())
        })?;
        Ok(Self {
            ptr,
            len,
            capacity: len,
            _lease: lease,
        })
    }

    pub(crate) fn new_leased(store: &Store, len: usize) -> Result<Self> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple",
            ));
        }
        let lease = store.reserve_memory(len)?;
        Self::new_zeroed(len, Some(lease))
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn set_len(&mut self, len: usize) -> Result<()> {
        if len == 0 || len > self.capacity || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer active length must be a 4 KiB multiple within capacity",
            ));
        }
        self.len = len;
        Ok(())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes uniquely borrowed via `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(self.capacity, DIRECT_ALIGN)
            .expect("validated aligned buffer layout");
        // SAFETY: `self.ptr` was allocated with `alloc::alloc_zeroed(layout)` using the exact same
        // `self.capacity` and `DIRECT_ALIGN` and has not yet been deallocated.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), layout) };
    }
}

/// Lazy bounded freelist of 4 KiB-aligned leased buffers (zero bytes allocated at construction).
pub(crate) struct AlignedPool {
    max_buffers: usize,
    max_bytes: usize,
    state: Mutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    buffers: Vec<AlignedBuf>,
    bytes: usize,
}

impl AlignedPool {
    pub(crate) fn new(max_buffers: usize, max_bytes: usize) -> Self {
        Self {
            max_buffers,
            max_bytes,
            state: Mutex::new(PoolState::default()),
        }
    }

    pub(crate) fn checkout(&self, store: &Store, min_len: usize) -> Result<AlignedBuf> {
        let needed = min_len
            .max(DIRECT_ALIGN)
            .checked_next_multiple_of(DIRECT_ALIGN)
            .ok_or(Error::InvalidArgument("direct I/O buffer size overflow"))?;
        if let Ok(mut state) = self.state.lock()
            && let Some(pos) = state
                .buffers
                .iter()
                .position(|buf| buf.capacity() >= needed)
        {
            let mut buf = state.buffers.swap_remove(pos);
            state.bytes -= buf.capacity();
            buf.set_len(needed)?;
            return Ok(buf);
        }
        AlignedBuf::new_leased(store, needed)
    }

    pub(crate) fn checkin(&self, mut buf: AlignedBuf) {
        let cap = buf.capacity();
        if cap > self.max_bytes || self.max_buffers == 0 {
            return;
        }
        if let Ok(mut state) = self.state.lock()
            && state.buffers.len() < self.max_buffers
            && state.bytes.saturating_add(cap) <= self.max_bytes
        {
            let _ = buf.set_len(cap);
            state.bytes += cap;
            state.buffers.push(buf);
        }
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.buffers.clear();
            state.bytes = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.state.lock().map_or(0, |state| state.bytes)
    }
}

#[inline]
pub(crate) fn is_aligned_ptr(ptr: *const u8) -> bool {
    (ptr as usize).is_multiple_of(DIRECT_ALIGN)
}

#[inline]
pub(crate) fn is_aligned_range(offset: u64, len: usize) -> bool {
    offset.is_multiple_of(DIRECT_ALIGN as u64) && len.is_multiple_of(DIRECT_ALIGN)
}

/// One physical I/O operation submitted as part of a `submit_batch` call.
///
/// Every `Read` / `Write` operation passed to `submit_batch` MUST supply a 4 KiB-aligned
/// offset, length, and buffer pointer so Linux `O_DIRECT` + `io_uring` stays zero-copy.
pub(crate) enum DirectOp<'a> {
    Read {
        file: &'a IoFile,
        offset: u64,
        buf: &'a mut [u8],
        link: bool,
    },
    Write {
        file: &'a IoFile,
        offset: u64,
        buf: &'a [u8],
        link: bool,
    },
    Fsync {
        file: &'a IoFile,
        datasync: bool,
        link: bool,
    },
}

/// Stack-allocated completion codes for `submit_batch` (non-negative = byte count / 0, negative = `-errno`).
pub(crate) struct BatchResults {
    codes: [i32; MAX_BATCH_OPS],
    len: usize,
}

impl BatchResults {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn result(&self, index: usize) -> io::Result<usize> {
        debug_assert!(index < self.len);
        let code = self.codes[index];
        if code < 0 {
            Err(io::Error::from_raw_os_error(-code))
        } else {
            Ok(code as usize)
        }
    }

    pub(crate) fn check_exact(&self, index: usize, expected: usize) -> io::Result<()> {
        let count = self.result(index)?;
        if count != expected {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short direct I/O transfer ({count} != {expected})"),
            ));
        }
        Ok(())
    }
}

fn validate_batch_ops(ops: &[DirectOp<'_>]) -> io::Result<()> {
    if ops.len() > MAX_BATCH_OPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct I/O batch exceeds ring depth",
        ));
    }
    for op in ops {
        match op {
            DirectOp::Read { offset, buf, .. } => {
                if !is_aligned_range(*offset, buf.len())
                    || !is_aligned_ptr(buf.as_ptr())
                    || buf.len() > u32::MAX as usize
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "direct I/O read requires 4 KiB-aligned offset, length, and pointer",
                    ));
                }
            }
            DirectOp::Write { offset, buf, .. } => {
                if !is_aligned_range(*offset, buf.len())
                    || !is_aligned_ptr(buf.as_ptr())
                    || buf.len() > u32::MAX as usize
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "direct I/O write requires 4 KiB-aligned offset, length, and pointer",
                    ));
                }
            }
            DirectOp::Fsync { .. } => {}
        }
    }
    Ok(())
}

// ============================================================================
// Linux Hard-Cut Backend: O_DIRECT + io_uring (fail-closed, NO buffered fallback)
// ============================================================================
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use io_uring::{IoUring, opcode, squeue, types};
    use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, openat, statx};
    use std::{
        cell::RefCell,
        os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    };

    thread_local! {
        static RING: RefCell<Option<IoUring>> = const { RefCell::new(None) };
    }

    fn with_ring<T>(f: impl FnOnce(&mut IoUring) -> io::Result<T>) -> io::Result<T> {
        RING.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(IoUring::new(RING_ENTRIES)?);
            }
            f(slot.as_mut().expect("initialized thread-local io_uring"))
        })
    }

    pub(super) fn verify_io_backend() -> Result<()> {
        with_ring(|_| Ok(())).map_err(|error| {
            Error::Io(io::Error::new(
                error.kind(),
                format!("Linux io_uring initialization failed (no buffered fallback): {error}"),
            ))
        })
    }

    fn validate_direct_alignment(file: &File) -> Result<()> {
        match statx(file, c"", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN) {
            Ok(st) if st.stx_mask & StatxFlags::DIOALIGN.bits() != 0 => {
                if st.stx_dio_mem_align == 0 || st.stx_dio_offset_align == 0 {
                    return Err(Error::InvalidArgument(
                        "backing filesystem or device does not support O_DIRECT",
                    ));
                }
                if st.stx_dio_mem_align > DIRECT_ALIGN as u32
                    || st.stx_dio_offset_align > DIRECT_ALIGN as u32
                {
                    return Err(Error::InvalidArgument(
                        "O_DIRECT alignment requirement exceeds 4 KiB page size",
                    ));
                }
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(rustix::io::Errno::NOSYS | rustix::io::Errno::OPNOTSUPP) => Ok(()),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    pub(super) fn open_device_file(
        path: &Path,
        writable: bool,
        create_new: bool,
        block_excl: bool,
    ) -> Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(writable).create_new(create_new);
        let mut flags = OFlags::DIRECT;
        if !create_new {
            flags |= OFlags::NONBLOCK;
        }
        if block_excl {
            flags |= OFlags::EXCL;
        }
        options.custom_flags(flags.bits() as i32);
        let file = options.open(path)?;
        validate_direct_alignment(&file)?;
        Ok(file)
    }

    pub(super) fn open_journal_file(
        path: &Path,
        create: bool,
        directory: &IoFile,
    ) -> Result<IoFile> {
        let file = if directory.restricts_members() {
            let name = path
                .file_name()
                .ok_or(Error::InvalidArgument("invalid journal member"))?;
            let mut flags = OFlags::RDWR
                | OFlags::DIRECT
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC;
            if create {
                flags |= OFlags::CREATE | OFlags::EXCL;
            }
            let fd = openat(&**directory, name, flags, Mode::from_bits_truncate(0o666))
                .map_err(io::Error::from)?;
            File::from(fd)
        } else {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(create);
            options.custom_flags(OFlags::DIRECT.bits() as i32);
            options.open(path)?
        };
        validate_direct_alignment(&file)?;
        IoFile::from_directory(file, directory)
    }

    pub(super) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
        validate_batch_ops(ops)?;
        let count = ops.len();
        if count == 0 {
            return Ok(BatchResults {
                codes: [0; MAX_BATCH_OPS],
                len: 0,
            });
        }
        with_ring(|ring| {
            let last = count - 1;
            {
                let mut sq = ring.submission();
                for (idx, op) in ops.iter_mut().enumerate() {
                    let (mut sqe, link) = match op {
                        DirectOp::Read {
                            file,
                            offset,
                            buf,
                            link,
                        } => (
                            opcode::Read::new(
                                types::Fd(file.as_raw_fd()),
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                            )
                            .offset(*offset)
                            .build(),
                            *link,
                        ),
                        DirectOp::Write {
                            file,
                            offset,
                            buf,
                            link,
                        } => (
                            opcode::Write::new(
                                types::Fd(file.as_raw_fd()),
                                buf.as_ptr(),
                                buf.len() as u32,
                            )
                            .offset(*offset)
                            .build(),
                            *link,
                        ),
                        DirectOp::Fsync {
                            file,
                            datasync,
                            link,
                        } => (
                            opcode::Fsync::new(types::Fd(file.as_raw_fd()))
                                .flags(if *datasync {
                                    types::FsyncFlags::DATASYNC
                                } else {
                                    types::FsyncFlags::empty()
                                })
                                .build(),
                            *link,
                        ),
                    };
                    if link && idx < last {
                        sqe = sqe.flags(squeue::Flags::IO_LINK);
                    }
                    sqe = sqe.user_data(idx as u64);
                    // SAFETY: Every `DirectOp` buffer slice and file descriptor stays alive and
                    // pinned in place for the entire duration of `submit_batch`, and the loop
                    // below reaps all `count` CQEs before returning (even across `EINTR`).
                    unsafe {
                        sq.push(&sqe).map_err(|_| {
                            io::Error::new(io::ErrorKind::WouldBlock, "io_uring SQ full")
                        })?;
                    }
                }
            }

            let mut codes = [0i32; MAX_BATCH_OPS];
            let mut reaped = 0usize;
            while reaped < count {
                match ring.submit_and_wait(count - reaped) {
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) => {}
                    Err(error) => {
                        // Drain any completed entries first before retrying wait if ops remain in kernel.
                        let mut cq = ring.completion();
                        for cqe in &mut cq {
                            let idx = cqe.user_data() as usize;
                            if idx < count {
                                codes[idx] = cqe.result();
                            }
                            reaped += 1;
                        }
                        if reaped >= count {
                            break;
                        }
                        // Safety: never return while submitted SQEs referencing borrowed buffers
                        // remain in-flight in the kernel; retry reaping on transient errors,
                        // and abort only if the kernel refuses wait entirely.
                        if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) {
                            continue;
                        }
                        panic!(
                            "io_uring_enter failed while {count} direct SQEs were in-flight: {error}"
                        );
                    }
                }
                let mut cq = ring.completion();
                for cqe in &mut cq {
                    let idx = cqe.user_data() as usize;
                    if idx < count {
                        codes[idx] = cqe.result();
                    }
                    reaped += 1;
                }
            }
            Ok(BatchResults { codes, len: count })
        })
    }

    pub(super) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let max_len = output.len().min(file.max_transfer());
        if is_aligned_range(offset, max_len) && is_aligned_ptr(output.as_ptr()) {
            let mut ops = [DirectOp::Read {
                file,
                offset,
                buf: &mut output[..max_len],
                link: false,
            }];
            return submit_batch(&mut ops)?.result(0);
        }

        let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
        let lead = (offset - aligned_start) as usize;
        let max_transfer = file.max_transfer();
        let max_chunk = if max_transfer >= DIRECT_ALIGN {
            (max_transfer / DIRECT_ALIGN * DIRECT_ALIGN).min(BOUNCE_CHUNK_BYTES)
        } else {
            DIRECT_ALIGN
        };
        let aligned_len = (lead + max_len)
            .checked_next_multiple_of(DIRECT_ALIGN)
            .ok_or(io::ErrorKind::InvalidInput)?
            .min(max_chunk);
        if aligned_len == DIRECT_ALIGN {
            let mut page = AlignedPage::zeroed();
            let mut ops = [DirectOp::Read {
                file,
                offset: aligned_start,
                buf: page.as_mut_slice(),
                link: false,
            }];
            let read = submit_batch(&mut ops)?.result(0)?;
            if read <= lead {
                return Ok(0);
            }
            let avail = (read - lead).min(max_len);
            output[..avail].copy_from_slice(&page[lead..lead + avail]);
            return Ok(avail);
        }

        let mut bounce = AlignedBuf::new_zeroed(aligned_len, None)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut ops = [DirectOp::Read {
            file,
            offset: aligned_start,
            buf: bounce.as_mut_slice(),
            link: false,
        }];
        let read = submit_batch(&mut ops)?.result(0)?;
        if read <= lead {
            return Ok(0);
        }
        let avail = (read - lead).min(max_len);
        output[..avail].copy_from_slice(&bounce[lead..lead + avail]);
        Ok(avail)
    }

    pub(super) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let max_len = input.len().min(file.max_transfer());
        if is_aligned_range(offset, max_len) && is_aligned_ptr(input.as_ptr()) {
            let mut ops = [DirectOp::Write {
                file,
                offset,
                buf: &input[..max_len],
                link: false,
            }];
            return submit_batch(&mut ops)?.result(0);
        }

        // Aligned offset + >= 1 full page: bounce the largest aligned prefix (zero RMW).
        if offset.is_multiple_of(DIRECT_ALIGN as u64) && max_len >= DIRECT_ALIGN {
            let aligned_len = (max_len / DIRECT_ALIGN * DIRECT_ALIGN).min(BOUNCE_CHUNK_BYTES);
            if aligned_len == DIRECT_ALIGN {
                let mut page = AlignedPage::zeroed();
                page.copy_from_slice(&input[..DIRECT_ALIGN]);
                let mut ops = [DirectOp::Write {
                    file,
                    offset,
                    buf: page.as_slice(),
                    link: false,
                }];
                return submit_batch(&mut ops)?.result(0);
            }
            let mut bounce = AlignedBuf::new_zeroed(aligned_len, None)
                .map_err(|e| io::Error::other(e.to_string()))?;
            bounce.copy_from_slice(&input[..aligned_len]);
            let mut ops = [DirectOp::Write {
                file,
                offset,
                buf: bounce.as_slice(),
                link: false,
            }];
            return submit_batch(&mut ops)?.result(0);
        }

        // Sub-page or unaligned write (e.g., FaultAction::Tear or test corruption):
        // perform one 4 KiB-aligned read-modify-write so O_DIRECT never sees EINVAL.
        let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
        let lead = (offset - aligned_start) as usize;
        let take = (DIRECT_ALIGN - lead).min(max_len);
        let mut page = AlignedPage::zeroed();
        {
            let mut read_ops = [DirectOp::Read {
                file,
                offset: aligned_start,
                buf: page.as_mut_slice(),
                link: false,
            }];
            // Ignore short EOF read on a fresh file; unread tail remains zeroed.
            let _ = submit_batch(&mut read_ops)?.result(0)?;
        }
        page[lead..lead + take].copy_from_slice(&input[..take]);
        let mut write_ops = [DirectOp::Write {
            file,
            offset: aligned_start,
            buf: page.as_slice(),
            link: false,
        }];
        submit_batch(&mut write_ops)?.check_exact(0, DIRECT_ALIGN)?;
        Ok(take)
    }

    pub(super) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
        let mut ops = [DirectOp::Fsync {
            file,
            datasync,
            link: false,
        }];
        submit_batch(&mut ops)?.result(0).map(|_| ())
    }
}

// ============================================================================
// Minimal Non-Linux Fallback (macOS dev/test): positional pread/pwrite/fsync
// ============================================================================
#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;

    pub(super) fn verify_io_backend() -> Result<()> {
        Ok(())
    }

    pub(super) fn open_device_file(
        path: &Path,
        writable: bool,
        create_new: bool,
        _block_excl: bool,
    ) -> Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(writable).create_new(create_new);
        #[cfg(unix)]
        if !create_new {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        Ok(options.open(path)?)
    }

    pub(super) fn open_journal_file(
        path: &Path,
        create: bool,
        directory: &IoFile,
    ) -> Result<IoFile> {
        if directory.restricts_members() {
            use rustix::fs::{Mode, OFlags, openat};
            let name = path
                .file_name()
                .ok_or(Error::InvalidArgument("invalid journal member"))?;
            let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            if create {
                flags |= OFlags::CREATE | OFlags::EXCL;
            }
            let file = openat(&**directory, name, flags, Mode::from_bits_truncate(0o666))
                .map_err(io::Error::from)?;
            return IoFile::from_directory(File::from(file), directory);
        }
        IoFile::from_directory(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(create)
                .open(path)?,
            directory,
        )
    }

    fn errno_code(error: &io::Error) -> i32 {
        error
            .raw_os_error()
            .map_or(-rustix::io::Errno::IO.raw_os_error(), |code| -code)
    }

    pub(super) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
        validate_batch_ops(ops)?;
        let mut codes = [0i32; MAX_BATCH_OPS];
        let mut canceled = false;
        let canceled_code = -rustix::io::Errno::CANCELED.raw_os_error();

        for (idx, op) in ops.iter_mut().enumerate() {
            let link = match op {
                DirectOp::Read { link, .. }
                | DirectOp::Write { link, .. }
                | DirectOp::Fsync { link, .. } => *link,
            };
            if canceled {
                codes[idx] = canceled_code;
                if !link {
                    canceled = false;
                }
                continue;
            }
            let res: io::Result<usize> = match op {
                DirectOp::Read {
                    file, offset, buf, ..
                } => {
                    let raw: &File = file;
                    let mut done = 0usize;
                    let mut pos = *offset;
                    loop {
                        if done == buf.len() {
                            break Ok(done);
                        }
                        match raw.read_at(&mut buf[done..], pos) {
                            Ok(0) => break Ok(done),
                            Ok(n) => {
                                done += n;
                                pos += n as u64;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(e) => break Err(e),
                        }
                    }
                }
                DirectOp::Write {
                    file, offset, buf, ..
                } => {
                    let raw: &File = file;
                    let mut done = 0usize;
                    let mut pos = *offset;
                    loop {
                        if done == buf.len() {
                            break Ok(done);
                        }
                        match raw.write_at(&buf[done..], pos) {
                            Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                            Ok(n) => {
                                done += n;
                                pos += n as u64;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(e) => break Err(e),
                        }
                    }
                }
                DirectOp::Fsync { file, datasync, .. } => {
                    let raw: &File = file;
                    if *datasync {
                        raw.sync_data().map(|()| 0)
                    } else {
                        raw.sync_all().map(|()| 0)
                    }
                }
            };
            match res {
                Ok(n) => {
                    codes[idx] = i32::try_from(n).unwrap_or(i32::MAX);
                    if link && matches!(op, DirectOp::Write { buf, .. } if n != buf.len()) {
                        canceled = true;
                    }
                }
                Err(error) => {
                    codes[idx] = errno_code(&error);
                    if link {
                        canceled = true;
                    }
                }
            }
        }
        Ok(BatchResults {
            codes,
            len: ops.len(),
        })
    }

    pub(super) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let raw: &File = file;
        let len = output.len().min(file.max_transfer());
        raw.read_at(&mut output[..len], offset)
    }

    pub(super) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
        let raw: &File = file;
        let len = input.len().min(file.max_transfer());
        raw.write_at(&input[..len], offset)
    }

    pub(super) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
        let raw: &File = file;
        if datasync {
            raw.sync_data()
        } else {
            raw.sync_all()
        }
    }
}

pub(crate) fn verify_io_backend() -> Result<()> {
    platform::verify_io_backend()
}

pub(crate) fn open_device_file(
    path: &Path,
    writable: bool,
    create_new: bool,
    block_excl: bool,
) -> Result<File> {
    platform::open_device_file(path, writable, create_new, block_excl)
}

pub(crate) fn open_journal_file(path: &Path, create: bool, directory: &IoFile) -> Result<IoFile> {
    platform::open_journal_file(path, create, directory)
}

pub(crate) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
    platform::submit_batch(ops)
}

pub(crate) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
    platform::read_at(file, offset, output)
}

pub(crate) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
    platform::write_at(file, offset, input)
}

pub(crate) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
    platform::sync_file(file, datasync)
}

/// Deterministic aligned read-modify-write for `FaultAction::Tear`: overwrites only
/// `[..partial.len()]` of the target 4 KiB page while issuing a 4 KiB-aligned `O_DIRECT` write.
pub(crate) fn tear_write(file: &IoFile, offset: u64, partial: &[u8]) -> io::Result<()> {
    if partial.is_empty() {
        return Ok(());
    }
    let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
    let lead = (offset - aligned_start) as usize;
    let mut consumed = 0usize;
    let mut page_offset = aligned_start;
    let mut intra = lead;
    while consumed < partial.len() {
        let take = (DIRECT_ALIGN - intra).min(partial.len() - consumed);
        let mut page = AlignedPage::zeroed();
        {
            let mut ops = [DirectOp::Read {
                file,
                offset: page_offset,
                buf: page.as_mut_slice(),
                link: false,
            }];
            let _ = submit_batch(&mut ops)?.result(0)?;
        }
        page[intra..intra + take].copy_from_slice(&partial[consumed..consumed + take]);
        let mut ops = [DirectOp::Write {
            file,
            offset: page_offset,
            buf: page.as_slice(),
            link: false,
        }];
        submit_batch(&mut ops)?.check_exact(0, DIRECT_ALIGN)?;
        consumed += take;
        page_offset += DIRECT_ALIGN as u64;
        intra = 0;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, Store, device::Group};

    #[test]
    fn aligned_types_enforce_4kib_alignment_and_lease_accounting() -> Result<()> {
        let page = AlignedPage::zeroed();
        assert!(is_aligned_ptr(page.as_ptr()));
        assert_eq!(page.len(), PAGE_BYTES);

        let pair = AlignedPair::from_pair(&[0x5A; PAGE_BYTES]);
        assert!(is_aligned_ptr(pair.as_ptr()));
        assert_eq!(pair.len(), 2 * PAGE_BYTES);
        let (a, b) = pair.split_pages();
        assert_eq!(a, &[0x5A; PAGE_BYTES]);
        assert_eq!(b, &[0x5A; PAGE_BYTES]);

        assert!(matches!(
            AlignedBuf::new_zeroed(0, None),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            AlignedBuf::new_zeroed(512, None),
            Err(Error::InvalidArgument(_))
        ));

        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("lease.img"), 8 << 20)?,
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )?;
        let baseline = store.budget_stats().used_bytes;
        let small_lease = store.reserve_memory(PAGE_BYTES)?;
        assert!(matches!(
            AlignedBuf::new_zeroed(2 * PAGE_BYTES, Some(small_lease)),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(store.budget_stats().used_bytes, baseline);

        let mut buf = AlignedBuf::new_leased(&store, 4 * PAGE_BYTES)?;
        assert!(is_aligned_ptr(buf.as_ptr()));
        assert_eq!(buf.len(), 4 * PAGE_BYTES);
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(store.budget_stats().used_bytes, baseline + 4 * PAGE_BYTES);
        buf.set_len(2 * PAGE_BYTES)?;
        assert_eq!(buf.len(), 2 * PAGE_BYTES);
        assert!(matches!(buf.set_len(123), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            buf.set_len(5 * PAGE_BYTES),
            Err(Error::InvalidArgument(_))
        ));
        drop(buf);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        Ok(())
    }

    #[test]
    fn aligned_pool_allocates_lazily_reuses_buffers_and_releases_leases_on_clear() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("pool.img"), 8 << 20)?,
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )?;
        let baseline = store.budget_stats().used_bytes;
        let pool = AlignedPool::new(2, 8 * PAGE_BYTES);
        assert_eq!(pool.cached_bytes(), 0);
        assert_eq!(store.budget_stats().used_bytes, baseline);

        let mut b1 = pool.checkout(&store, 3 * PAGE_BYTES)?;
        assert_eq!(b1.len(), 3 * PAGE_BYTES);
        let ptr1 = b1.as_ptr();
        b1.fill(0xAA);
        assert_eq!(store.budget_stats().used_bytes, baseline + 3 * PAGE_BYTES);
        pool.checkin(b1);
        assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
        assert_eq!(store.budget_stats().used_bytes, baseline + 3 * PAGE_BYTES);

        // Smaller checkout reuses the pooled allocation without re-allocating.
        let b2 = pool.checkout(&store, PAGE_BYTES)?;
        assert_eq!(b2.as_ptr(), ptr1);
        assert_eq!(b2.len(), PAGE_BYTES);
        assert_eq!(b2.capacity(), 3 * PAGE_BYTES);
        assert_eq!(pool.cached_bytes(), 0);
        pool.checkin(b2);

        // Oversized buffer beyond max_bytes is dropped immediately instead of retained.
        let big = pool.checkout(&store, 12 * PAGE_BYTES)?;
        assert_eq!(store.budget_stats().used_bytes, baseline + 15 * PAGE_BYTES);
        pool.checkin(big);
        assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
        assert_eq!(store.budget_stats().used_bytes, baseline + 3 * PAGE_BYTES);

        pool.clear();
        assert_eq!(pool.cached_bytes(), 0);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        Ok(())
    }

    #[test]
    fn direct_io_submit_batch_linked_ordering_validation_and_aligned_tear_rmw() -> Result<()> {
        verify_io_backend()?;
        let dir = tempfile::tempdir()?;
        let path_a = dir.path().join("a.bin");
        let path_b = dir.path().join("b.bin");
        let fa = open_device_file(&path_a, true, true, false)?;
        fa.set_len(8 * PAGE_BYTES as u64)?;
        let fb = open_device_file(&path_b, true, true, false)?;
        fb.set_len(8 * PAGE_BYTES as u64)?;
        let file_a = IoFile::new(fa);
        let file_b = IoFile::new(fb);

        // Linked 4-op batch across two files: Write(A) -> Fsync(A) -> Write(B) -> Fsync(B).
        let page_a = AlignedPage::from_array([0x11; PAGE_BYTES]);
        let pair_b = AlignedPair::from_pair(&[0x22; PAGE_BYTES]);
        let mut ops = [
            DirectOp::Write {
                file: &file_a,
                offset: 0,
                buf: page_a.as_slice(),
                link: true,
            },
            DirectOp::Fsync {
                file: &file_a,
                datasync: true,
                link: true,
            },
            DirectOp::Write {
                file: &file_b,
                offset: PAGE_BYTES as u64,
                buf: pair_b.as_slice(),
                link: true,
            },
            DirectOp::Fsync {
                file: &file_b,
                datasync: true,
                link: false,
            },
        ];
        let results = submit_batch(&mut ops)?;
        assert_eq!(results.len(), 4);
        results.check_exact(0, PAGE_BYTES)?;
        results.result(1)?;
        results.check_exact(2, 2 * PAGE_BYTES)?;
        results.result(3)?;

        // Parallel unlinked reads verify exact persisted contents.
        let mut read_a = AlignedPage::zeroed();
        let mut read_b = AlignedPair::zeroed();
        let mut read_ops = [
            DirectOp::Read {
                file: &file_a,
                offset: 0,
                buf: read_a.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: PAGE_BYTES as u64,
                buf: read_b.as_mut_slice(),
                link: false,
            },
        ];
        let read_res = submit_batch(&mut read_ops)?;
        read_res.check_exact(0, PAGE_BYTES)?;
        read_res.check_exact(1, 2 * PAGE_BYTES)?;
        assert_eq!(read_a.as_slice(), page_a.as_slice());
        assert_eq!(read_b.as_slice(), pair_b.as_slice());

        // Aligned tear_write overwrites ONLY [..777] and leaves [777..4096] untouched!
        let torn_prefix = [0xEE; 777];
        tear_write(&file_a, 0, &torn_prefix)?;
        let mut after_tear = AlignedPage::zeroed();
        file_a.read_exact_at(after_tear.as_mut_slice(), 0)?;
        assert_eq!(&after_tear[..777], &torn_prefix);
        assert_eq!(&after_tear[777..], &[0x11; PAGE_BYTES - 777]);

        // Unaligned sub-page read & write roundtrip cleanly through IoFile.
        file_a.write_all_at(b"hello-direct", PAGE_BYTES as u64 + 13)?;
        let mut unaligned = [0u8; 12];
        file_a.read_exact_at(&mut unaligned, PAGE_BYTES as u64 + 13)?;
        assert_eq!(&unaligned, b"hello-direct");

        // submit_batch strictly rejects unaligned offset or length.
        let mut bad_ops = [DirectOp::Write {
            file: &file_a,
            offset: 512,
            buf: page_a.as_slice(),
            link: false,
        }];
        assert_eq!(
            submit_batch(&mut bad_ops).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        let mut bad_len = [DirectOp::Write {
            file: &file_a,
            offset: 0,
            buf: &page_a.as_slice()[..512],
            link: false,
        }];
        assert_eq!(
            submit_batch(&mut bad_len).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );

        // Linked fault handling: a failing Write(read-only) with link=true cancels the
        // following linked Write(B) so file B is never modified!
        let ro_file = IoFile::new(open_device_file(&path_a, false, false, false)?);
        let marker = AlignedPage::from_array([0xDD; PAGE_BYTES]);
        let mut linked_fail = [
            DirectOp::Write {
                file: &ro_file,
                offset: 0,
                buf: marker.as_slice(),
                link: true,
            },
            DirectOp::Write {
                file: &file_b,
                offset: 0,
                buf: marker.as_slice(),
                link: false,
            },
        ];
        let fail_res = submit_batch(&mut linked_fail)?;
        assert!(fail_res.result(0).is_err());
        assert!(fail_res.result(1).is_err());
        let mut check_b = AlignedPage::zeroed();
        file_b.read_exact_at(check_b.as_mut_slice(), 0)?;
        assert_eq!(check_b.as_slice(), &[0; PAGE_BYTES]);
        Ok(())
    }
}
