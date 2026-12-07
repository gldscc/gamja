#![allow(clippy::disallowed_methods, clippy::disallowed_types, dead_code)]
use model::{Error, Result};
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(crate) fn sim_offline(msg: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        msg,
    ))
}

pub(crate) fn flip_bit_on_disk(path: &Path, byte_offset: u64) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(byte_offset))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)?;
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(byte_offset))?;
    file.write_all(&byte)?;
    file.sync_data()?;
    Ok(())
}
