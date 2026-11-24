//! Minimal non-Linux fallback (macOS dev/test): positional `pread`/`pwrite`/`fsync`.
#![forbid(unsafe_code)]

use super::super::IoFile;
use super::{
    MAX_BATCH_OPS,
    ops::{BatchResults, DirectOp, validate_batch_ops},
};
use crate::{Error, Result};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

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

pub(super) fn open_journal_file(path: &Path, create: bool, directory: &IoFile) -> Result<IoFile> {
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
    Ok(BatchResults::new(codes, ops.len()))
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
