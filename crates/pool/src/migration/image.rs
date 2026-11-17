use model::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

// Skip zero blocks without platform-specific sparse-file syscalls or a full-image buffer.
const COPY_BYTES: usize = 64 * 1024;

pub(super) fn copy_locked(source: &Path, destination: &Path) -> Result<File> {
    let mut input = File::open(source)?;
    if !input.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "migration source must be a regular image",
        ));
    }
    input
        .try_lock()
        .map_err(|error| Error::Conflict(format!("migration source is active: {error}")))?;
    let length = input.metadata()?.len();
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(destination)?;
    output.set_permissions(input.metadata()?.permissions())?;
    output.set_len(length)?;
    let mut buffer = vec![0; COPY_BYTES];
    let mut readback = vec![0; COPY_BYTES];
    let mut offset = 0;
    while offset < length {
        let size = ((length - offset).min(COPY_BYTES as u64)) as usize;
        input.read_exact(&mut buffer[..size])?;
        if buffer[..size].iter().any(|byte| *byte != 0) {
            output.seek(SeekFrom::Start(offset))?;
            output.write_all(&buffer[..size])?;
            output.seek(SeekFrom::Start(offset))?;
            output.read_exact(&mut readback[..size])?;
            if buffer[..size] != readback[..size] {
                return Err(Error::Corruption("migration copy readback differs".into()));
            }
        }
        offset += size as u64;
    }
    if input.metadata()?.len() != length {
        return Err(Error::Conflict("migration source size changed".into()));
    }
    output.sync_all()?;
    Ok(input)
}
