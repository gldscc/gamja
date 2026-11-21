use crate::device::{IoFile, IoOp};
use std::io::{self, IoSlice};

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

fn write_parts<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let mut inline_sync = durable;
    #[cfg(not(target_os = "linux"))]
    let inline_sync = false;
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
            return if durable && !inline_sync {
                file.sync_data()
            } else {
                Ok(())
            };
        }

        let mut pending = &mut batch[..count];
        while !pending.is_empty() {
            #[cfg(target_os = "linux")]
            let written = if inline_sync {
                match file.queued(IoOp::DurableWrite, bytes, || {
                    rustix::io::pwritev2(&**file, pending, at, rustix::io::ReadWriteFlags::DSYNC)
                        .map_err(io::Error::from)
                }) {
                    Err(error)
                        if error.raw_os_error().is_some_and(|code| {
                            matches!(
                                rustix::io::Errno::from_raw_os_error(code),
                                rustix::io::Errno::NOSYS
                                    | rustix::io::Errno::OPNOTSUPP
                                    | rustix::io::Errno::INVAL
                            )
                        }) =>
                    {
                        inline_sync = false;
                        continue;
                    }
                    result => result,
                }
            } else {
                file.queued(IoOp::Write, bytes, || {
                    rustix::io::pwritev(&**file, pending, at).map_err(io::Error::from)
                })
            };
            #[cfg(not(target_os = "linux"))]
            let written = file.queued(IoOp::Write, bytes, || {
                rustix::io::pwritev(&**file, pending, at).map_err(io::Error::from)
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
