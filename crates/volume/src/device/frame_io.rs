//! Vectored frame writer: Linux uses 4 KiB-aligned `O_DIRECT` + `io_uring` batches;
//! non-Linux uses minimal positional `pwritev` + `sync_data`.
use crate::device::{IoFile, IoOp};
use std::io;

pub(crate) fn write<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    write_parts(file, at, parts, false)
}

pub(crate) fn write_durable<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    write_parts(file, at, parts, true)
}

#[cfg(any(target_os = "linux", test))]
const MAX_STAGING_CHUNK_BYTES: usize = 1024 * 1024;

/// SSOT guard binding a staged [`AlignedBuf`] to its queue [`StagingReservation`].
///
/// Field declaration order ensures `buf` is dropped and deallocated before `_reservation`
/// releases the queue staging byte counter.
#[cfg(any(target_os = "linux", test))]
struct StagedFrameBuf<'a> {
    buf: crate::device::direct_io::AlignedBuf,
    _reservation: crate::device::queue::StagingReservation<'a>,
}

#[cfg(any(target_os = "linux", test))]
impl<'a> StagedFrameBuf<'a> {
    fn new(
        file: &'a IoFile,
        len: usize,
        fill: impl FnOnce(&mut crate::device::direct_io::StagingWriter<'_>),
    ) -> io::Result<Self> {
        let reservation = file.reserve_staging(len);
        let buf = crate::device::direct_io::AlignedBuf::new_staged(len, None, fill)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            buf,
            _reservation: reservation,
        })
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }
}

#[cfg(target_os = "linux")]
fn write_parts<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    write_parts_staged(file, at, parts, durable)
}

#[cfg(any(target_os = "linux", test))]
fn write_parts_staged<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    use crate::device::direct_io::{self, DIRECT_ALIGN, DirectOp};

    #[cfg(test)]
    let _alloc_scope = file.staged_alloc_observer().enter();

    let slices: Vec<&'a [u8]> = parts.filter(|bytes| !bytes.is_empty()).collect();
    let total: usize = slices.iter().map(|s| s.len()).sum();
    if total == 0 {
        return if durable { file.sync_data() } else { Ok(()) };
    }
    if !direct_io::is_aligned_range(at, total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux O_DIRECT frame write requires 4 KiB-aligned offset and total length",
        ));
    }
    let max_transfer = file.max_transfer();
    let chunk_cap =
        (max_transfer.min(MAX_STAGING_CHUNK_BYTES) / DIRECT_ALIGN * DIRECT_ALIGN).max(DIRECT_ALIGN);

    // Single-chunk write: acquire queue admission BEFORE allocating the staging buffer.
    if total <= chunk_cap && total <= max_transfer {
        let op = if durable {
            IoOp::DurableWrite
        } else {
            IoOp::Write
        };
        return file
            .queued(op, total, || {
                let buf = StagedFrameBuf::new(file, total, |writer| {
                    for slice in &slices {
                        writer.write_slice(slice);
                    }
                    debug_assert_eq!(writer.written(), total);
                })?;
                if durable {
                    let mut ops = [
                        DirectOp::Write {
                            file,
                            offset: at,
                            buf: buf.as_slice(),
                            link: true,
                        },
                        DirectOp::Fsync {
                            file,
                            datasync: true,
                            link: false,
                        },
                    ];
                    let res = direct_io::submit_batch(&mut ops)?;
                    res.check_exact(0, total)?;
                    res.result(1)?;
                } else {
                    let mut ops = [DirectOp::Write {
                        file,
                        offset: at,
                        buf: buf.as_slice(),
                        link: false,
                    }];
                    direct_io::submit_batch(&mut ops)?.check_exact(0, total)?;
                }
                Ok(total)
            })
            .map(|_| ());
    }

    // Multi-chunk streaming: acquire queue admission per chunk BEFORE allocating staging storage.
    let mut slice_idx = 0usize;
    let mut slice_offset = 0usize;
    let mut remaining = total;
    while remaining > 0 {
        let chunk_len = remaining.min(chunk_cap);
        debug_assert!(direct_io::is_aligned_range(at, chunk_len));
        let start_idx = slice_idx;
        let start_offset = slice_offset;
        file.queued(IoOp::Write, chunk_len, || {
            let buf = StagedFrameBuf::new(file, chunk_len, |writer| {
                copy_chunk_from_slices(&slices, start_idx, start_offset, chunk_len, writer);
                debug_assert_eq!(writer.written(), chunk_len);
            })?;
            let mut ops = [DirectOp::Write {
                file,
                offset: at,
                buf: buf.as_slice(),
                link: false,
            }];
            direct_io::submit_batch(&mut ops)?.check_exact(0, chunk_len)?;
            Ok(chunk_len)
        })?;
        advance_slice_cursor(&slices, &mut slice_idx, &mut slice_offset, chunk_len);
        at += chunk_len as u64;
        remaining -= chunk_len;
    }
    if durable { file.sync_data() } else { Ok(()) }
}

#[cfg(any(target_os = "linux", test))]
fn copy_chunk_from_slices(
    slices: &[&[u8]],
    mut idx: usize,
    mut offset: usize,
    mut remaining: usize,
    writer: &mut crate::device::direct_io::StagingWriter<'_>,
) {
    while remaining > 0 {
        let slice = &slices[idx][offset..];
        let take = slice.len().min(remaining);
        writer.write_slice(&slice[..take]);
        remaining -= take;
        if take == slice.len() {
            idx += 1;
            offset = 0;
        } else {
            offset += take;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn advance_slice_cursor(
    slices: &[&[u8]],
    idx: &mut usize,
    offset: &mut usize,
    mut remaining: usize,
) {
    while remaining > 0 {
        let avail = slices[*idx].len() - *offset;
        let take = avail.min(remaining);
        remaining -= take;
        if take == avail {
            *idx += 1;
            *offset = 0;
        } else {
            *offset += take;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn write_parts<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    use std::io::IoSlice;

    let mut parts = parts.filter(|bytes| !bytes.is_empty());
    let maximum = file.max_transfer();
    let mut rest = None;
    let mut batch = [IoSlice::new(&[]); 64];
    loop {
        let mut count = 0;
        let mut bytes = 0;
        while count < batch.len() && bytes < maximum {
            let Some(part) = rest.take().or_else(|| parts.next()) else {
                break;
            };
            let (part, remaining) = part.split_at(part.len().min(maximum - bytes));
            batch[count] = IoSlice::new(part);
            count += 1;
            bytes += part.len();
            rest = (!remaining.is_empty()).then_some(remaining);
        }
        if count == 0 {
            return if durable { file.sync_data() } else { Ok(()) };
        }

        let mut pending = &mut batch[..count];
        while !pending.is_empty() {
            let phys_at = file.translate_range(at, bytes)?;
            let written = file.queued(IoOp::Write, bytes, || {
                rustix::io::pwritev(&**file, pending, phys_at).map_err(io::Error::from)
            });
            match written {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => {
                    IoSlice::advance_slices(&mut pending, written);
                    at += written as u64;
                    bytes -= written;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::direct_io::{AlignedBuf, DIRECT_ALIGN};
    use std::{
        fs::OpenOptions,
        sync::{Arc, mpsc},
        thread,
        time::{Duration, Instant},
    };

    fn isolated_file(depth: usize, transfer: usize) -> (tempfile::TempDir, Arc<IoFile>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("frames.bin");
        let raw = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let mut io_file = IoFile::new(raw);
        io_file
            .isolate_queue_with_depth_for_test(depth, transfer)
            .unwrap();
        (dir, Arc::new(io_file))
    }

    #[test]
    fn staged_frame_write_rejects_unaligned_and_handles_empty_without_staging() {
        let (_dir, file) = isolated_file(2, 16 * 1024);
        let observer = file.staged_alloc_observer();

        // Empty input allocates zero staging bytes for both durable and non-durable paths.
        write_parts_staged(&file, 0, std::iter::empty(), false).unwrap();
        write_parts_staged(&file, 0, [b"".as_slice()].into_iter(), true).unwrap();
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), 0);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), 0);

        // Unaligned offset or length fails fast before queue admission or staging allocation.
        let unaligned_len = [0xABu8; DIRECT_ALIGN + 1];
        let err = write_parts_staged(&file, 0, [unaligned_len.as_slice()].into_iter(), false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let aligned_page = [0xCDu8; DIRECT_ALIGN];
        let err = write_parts_staged(&file, 512, [aligned_page.as_slice()].into_iter(), true)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), 0);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), 0);
    }

    #[test]
    fn staged_frame_write_single_and_multi_chunk_preserve_data_and_bound_chunk_staging() {
        let transfer = 8 * 1024;
        let (_dir, file) = isolated_file(2, transfer);
        let observer = file.staged_alloc_observer();

        // Single-chunk fragmented slices (unaligned individual pieces summing to 8 KiB).
        let part_a = vec![0x11u8; 1500];
        let part_b = vec![0x22u8; 3000];
        let part_c = vec![0x33u8; transfer - 4500];
        write_parts_staged(
            &file,
            0,
            [part_a.as_slice(), part_b.as_slice(), part_c.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), transfer);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), transfer);

        let mut expected_single = Vec::with_capacity(transfer);
        expected_single.extend_from_slice(&part_a);
        expected_single.extend_from_slice(&part_b);
        expected_single.extend_from_slice(&part_c);
        let mut read_single = vec![0u8; transfer];
        file.read_exact_at(&mut read_single, 0).unwrap();
        assert_eq!(read_single, expected_single);

        // Multi-chunk streaming (24 KiB across 8 KiB transfer cap with awkward slice splits).
        let total = 3 * transfer;
        let s1 = vec![0x41u8; 3333];
        let s2 = vec![0x42u8; 9001];
        let s3 = vec![0x43u8; 7000];
        let s4 = vec![0x44u8; total - (3333 + 9001 + 7000)];
        write_parts_staged(
            &file,
            transfer as u64,
            [s1.as_slice(), s2.as_slice(), s3.as_slice(), s4.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), transfer);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), transfer);

        let mut expected_multi = Vec::with_capacity(total);
        expected_multi.extend_from_slice(&s1);
        expected_multi.extend_from_slice(&s2);
        expected_multi.extend_from_slice(&s3);
        expected_multi.extend_from_slice(&s4);
        let mut read_multi = vec![0u8; total];
        file.read_exact_at(&mut read_multi, transfer as u64)
            .unwrap();
        assert_eq!(read_multi, expected_multi);
    }

    #[test]
    fn saturated_queue_bounds_staging_bytes_independently_of_waiter_count() {
        let depth = 2;
        let transfer = 64 * 1024;
        let byte_cap = depth * transfer;
        let waiters = 16usize;
        let timeout = Duration::from_secs(10);
        let (_dir, file) = isolated_file(depth, transfer);
        let observer = file.staged_alloc_observer();

        // Occupy all queue slots before spawning waiters.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(parking_lot::Mutex::new(release_rx));
        let mut blockers = Vec::with_capacity(depth);
        for _ in 0..depth {
            let file = Arc::clone(&file);
            let entered = entered_tx.clone();
            let release = Arc::clone(&release_rx);
            blockers.push(thread::spawn(move || {
                file.queued(IoOp::Write, transfer, || {
                    entered.send(()).unwrap();
                    release.lock().recv_timeout(timeout).unwrap();
                    Ok(transfer)
                })
                .unwrap();
            }));
        }
        for _ in 0..depth {
            entered_rx.recv_timeout(timeout).unwrap();
        }

        // Spawn many concurrent writers (mix of single-chunk and multi-chunk, durable and not).
        let mut writers = Vec::with_capacity(waiters);
        for idx in 0..waiters {
            let file = Arc::clone(&file);
            let durable = idx % 2 == 0;
            let chunks = if idx % 3 == 0 { 2 } else { 1 };
            let len = chunks * transfer;
            let offset = (idx as u64) * (2 * transfer as u64);
            let fill_byte = (idx as u8).wrapping_add(1);
            writers.push(thread::spawn(move || {
                let payload = vec![fill_byte; len];
                let split = 1373;
                write_parts_staged(
                    &file,
                    offset,
                    [&payload[..split], &payload[split..]].into_iter(),
                    durable,
                )
                .unwrap();
            }));
        }

        // Wait deterministically until every writer is parked behind queue admission.
        let deadline = Instant::now();
        while file.queue_stats().unwrap().waiters < waiters {
            assert!(
                deadline.elapsed() < timeout,
                "timed out waiting for {waiters} queued writers (saw {})",
                file.queue_stats().unwrap().waiters
            );
            thread::yield_now();
        }

        // While all 16 writers are blocked behind the saturated queue, actual live
        // AlignedBuf::new_staged allocations and queue staging reservations must both be 0 bytes.
        assert_eq!(
            observer.live_bytes(),
            0,
            "blocked writers must not allocate AlignedBuf staging buffers before queue admission"
        );
        assert_eq!(
            observer.peak_bytes(),
            0,
            "blocked writers must not touch AlignedBuf::new_staged before queue admission"
        );
        assert_eq!(
            file.staging_bytes(),
            0,
            "blocked writers must not reserve staging bytes before queue admission"
        );
        assert_eq!(file.peak_staging_bytes(), 0);

        // Release both blocking slots so all 16 writers drain concurrently.
        for _ in 0..depth {
            release_tx.send(()).unwrap();
        }
        for handle in blockers {
            handle.join().unwrap();
        }
        for handle in writers {
            handle.join().unwrap();
        }

        // Actual live AlignedBuf allocations and queue reservations must both drain to 0
        // (catching any buffer retained after permit release) and keep peak <= depth * transfer.
        assert_eq!(
            observer.live_bytes(),
            0,
            "staging AlignedBuf must be dropped before or when the queue permit is released"
        );
        let live_peak = observer.peak_bytes();
        assert!(
            live_peak > 0,
            "expected staged writes to allocate live AlignedBuf staging bytes"
        );
        assert!(
            live_peak <= byte_cap,
            "peak live AlignedBuf staging bytes ({live_peak}) exceeded queue budget ({byte_cap})"
        );
        assert_eq!(file.staging_bytes(), 0);
        let peak = file.peak_staging_bytes();
        assert!(peak > 0, "expected staged writes to record non-zero peak");
        assert!(
            peak <= byte_cap,
            "peak staging bytes ({peak}) exceeded queue budget ({byte_cap})"
        );

        // Verify every writer's persisted bytes are intact at its aligned offset.
        for idx in 0..waiters {
            let chunks = if idx % 3 == 0 { 2 } else { 1 };
            let len = chunks * transfer;
            let offset = (idx as u64) * (2 * transfer as u64);
            let fill_byte = (idx as u8).wrapping_add(1);
            let mut actual = vec![0u8; len];
            file.read_exact_at(&mut actual, offset).unwrap();
            assert!(
                actual.iter().all(|&b| b == fill_byte),
                "corrupted persisted bytes for writer {idx}"
            );
        }
    }

    #[test]
    fn staged_alloc_observer_detects_pre_admission_and_post_release_retention() {
        let transfer = 8 * 1024;
        let (_dir, file) = isolated_file(1, transfer);
        let observer = file.staged_alloc_observer();

        // 1. Pre-admission allocation: allocating AlignedBuf::new_staged within `file`'s write
        // scope before `file.queued` leaves `file.staging_bytes()` at 0, while the queue-scoped
        // `StagedAllocObserver` immediately reports it.
        {
            let _scope = observer.enter();
            let pre_admitted = AlignedBuf::new_staged(transfer, None, |_| {}).unwrap();
            assert_eq!(file.staging_bytes(), 0);
            assert_eq!(file.peak_staging_bytes(), 0);
            assert_eq!(observer.live_bytes(), transfer);
            assert_eq!(observer.peak_bytes(), transfer);
            drop(pre_admitted);
            assert_eq!(observer.live_bytes(), 0);
        }

        // 2. Post-permit-release retention: escaping an AlignedBuf out of `file.queued` drops
        // `StagingReservation` at permit release (`file.staging_bytes() == 0`), while the
        // queue-scoped `StagedAllocObserver` still sees the retained live buffer until drop.
        let mut retained = None;
        file.queued(IoOp::Write, transfer, || {
            let _reservation = file.reserve_staging(transfer);
            let buf = AlignedBuf::new_staged(transfer, None, |_| {})
                .map_err(|error| io::Error::other(error.to_string()))?;
            retained = Some(buf);
            Ok(transfer)
        })
        .unwrap();
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(observer.live_bytes(), transfer);

        // A second allocation on the same queue while `retained` is still live pushes peak above `byte_cap`.
        let mut second = None;
        file.queued(IoOp::Write, transfer, || {
            let buf = AlignedBuf::new_staged(transfer, None, |_| {})
                .map_err(|error| io::Error::other(error.to_string()))?;
            second = Some(buf);
            Ok(transfer)
        })
        .unwrap();
        assert_eq!(observer.live_bytes(), 2 * transfer);
        assert_eq!(observer.peak_bytes(), 2 * transfer);

        drop(second);
        drop(retained);
        assert_eq!(observer.live_bytes(), 0);
    }

    #[test]
    fn staged_alloc_observer_ignores_unrelated_staged_writes() {
        let observed_transfer = 8 * 1024;
        let unrelated_transfer = 32 * 1024;
        let (_dir_observed, observed) = isolated_file(1, observed_transfer);
        let (_dir_unrelated, unrelated) = isolated_file(2, unrelated_transfer);
        let observed_alloc = observed.staged_alloc_observer();
        let unrelated_alloc = unrelated.staged_alloc_observer();

        // Unrelated direct allocations and staged writes on another queue must not affect `observed`.
        let unscoped = AlignedBuf::new_staged(unrelated_transfer, None, |_| {}).unwrap();
        let unrelated_payload = vec![0x99u8; 2 * unrelated_transfer];
        write_parts_staged(
            &unrelated,
            0,
            [unrelated_payload.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(observed_alloc.live_bytes(), 0);
        assert_eq!(observed_alloc.peak_bytes(), 0);
        assert_eq!(unrelated_alloc.live_bytes(), 0);
        assert_eq!(unrelated_alloc.peak_bytes(), unrelated_transfer);
        drop(unscoped);

        // Concurrent staged writes on `unrelated` while `observed` writes a single 8 KiB frame
        // must not perturb `observed`'s exact peak or zero-live assertions.
        let unrelated_bg = Arc::clone(&unrelated);
        let bg = thread::spawn(move || {
            let buf = vec![0x5Au8; 2 * unrelated_transfer];
            for iter in 0..8u64 {
                write_parts_staged(
                    &unrelated_bg,
                    iter * (2 * unrelated_transfer as u64),
                    [buf.as_slice()].into_iter(),
                    false,
                )
                .unwrap();
            }
        });

        let observed_payload = vec![0x3Cu8; observed_transfer];
        write_parts_staged(
            &observed,
            0,
            [observed_payload.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        bg.join().unwrap();

        assert_eq!(observed_alloc.live_bytes(), 0);
        assert_eq!(observed_alloc.peak_bytes(), observed_transfer);
        assert_eq!(unrelated_alloc.live_bytes(), 0);
        assert!(unrelated_alloc.peak_bytes() >= unrelated_transfer);
    }
}
