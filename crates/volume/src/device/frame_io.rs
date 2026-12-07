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

#[cfg(target_os = "linux")]
fn write_parts<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    use crate::device::direct_io::{self, AlignedBuf, DIRECT_ALIGN, DirectOp};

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
    let chunk_cap = (max_transfer.min(1024 * 1024) / DIRECT_ALIGN * DIRECT_ALIGN).max(DIRECT_ALIGN);

    // Single-chunk durable write: 1 linked io_uring batch [WRITE | LINK -> FSYNC(DATASYNC)].
    if total <= chunk_cap && total <= max_transfer {
        let mut buf = AlignedBuf::new_zeroed(total, None)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut cursor = 0usize;
        for slice in slices {
            buf[cursor..cursor + slice.len()].copy_from_slice(slice);
            cursor += slice.len();
        }
        if durable {
            return file
                .queued(IoOp::DurableWrite, total, || {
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
                    Ok(total)
                })
                .map(|_| ());
        }
        return file
            .queued(IoOp::Write, total, || {
                let mut ops = [DirectOp::Write {
                    file,
                    offset: at,
                    buf: buf.as_slice(),
                    link: false,
                }];
                direct_io::submit_batch(&mut ops)?.check_exact(0, total)?;
                Ok(total)
            })
            .map(|_| ());
    }

    // Multi-chunk aligned streaming through one reusable AlignedBuf, followed by one sync_data.
    let mut buf = AlignedBuf::new_zeroed(chunk_cap, None)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut filled = 0usize;
    let flush_chunk = |at: &mut u64, buf: &AlignedBuf, len: usize| -> io::Result<()> {
        file.queued(IoOp::Write, len, || {
            let mut ops = [DirectOp::Write {
                file,
                offset: *at,
                buf: &buf.as_slice()[..len],
                link: false,
            }];
            direct_io::submit_batch(&mut ops)?.check_exact(0, len)?;
            Ok(len)
        })?;
        *at += len as u64;
        Ok(())
    };
    for mut slice in slices {
        while !slice.is_empty() {
            let take = slice.len().min(chunk_cap - filled);
            buf[filled..filled + take].copy_from_slice(&slice[..take]);
            filled += take;
            slice = &slice[take..];
            if filled == chunk_cap {
                flush_chunk(&mut at, &buf, filled)?;
                filled = 0;
            }
        }
    }
    if filled != 0 {
        flush_chunk(&mut at, &buf, filled)?;
    }
    if durable { file.sync_data() } else { Ok(()) }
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
