use model::{Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

// Skip zero blocks without platform-specific sparse-file syscalls or a full-image buffer.
const COPY_BYTES: usize = 64 * 1024;
pub(crate) const WORKING_BYTES: usize = COPY_BYTES * 2;

pub(crate) struct SparseCopy {
    buffer: Vec<u8>,
    readback: Vec<u8>,
}

impl SparseCopy {
    pub(crate) fn new() -> Self {
        Self {
            buffer: vec![0; COPY_BYTES],
            readback: vec![0; COPY_BYTES],
        }
    }

    pub(crate) fn copy(
        &mut self,
        input: &mut dyn Read,
        output: &mut File,
        length: u64,
    ) -> Result<()> {
        output.set_len(length)?;
        let mut offset = 0;
        while offset < length {
            let size = (length - offset).min(COPY_BYTES as u64) as usize;
            let buffer = &mut self.buffer[..size];
            input.read_exact(buffer)?;
            if buffer.iter().any(|byte| *byte != 0) {
                output.seek(SeekFrom::Start(offset))?;
                output.write_all(buffer)?;
                output.seek(SeekFrom::Start(offset))?;
                let readback = &mut self.readback[..size];
                output.read_exact(readback)?;
                if buffer != readback {
                    return Err(Error::Corruption("migration copy readback differs".into()));
                }
            }
            offset += size as u64;
        }
        output.sync_all()?;
        Ok(())
    }
}
