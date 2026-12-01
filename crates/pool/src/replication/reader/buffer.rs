use super::scratch::ReaderScratch;
use contracts::replication::STRIPE_CHUNK_BYTES;
use model::{Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use volume::{Store, budget::MemoryLease};

const MAX_IN_MEMORY_SHARD_BYTES: u64 = 2 * 1024 * 1024;

pub(super) struct CountingHashingWriter<'a, W> {
    pub(super) inner: &'a mut W,
    pub(super) hasher: &'a mut blake3::Hasher,
    pub(super) written: u64,
}

impl<W: Write> Write for CountingHashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(super) struct HashingWriter<W> {
    pub(super) inner: W,
    pub(super) hasher: blake3::Hasher,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(super) enum VerifiedShardBuffer {
    Memory {
        bytes: Vec<u8>,
        _lease: MemoryLease,
    },
    TempFile {
        file: File,
        path: PathBuf,
        written: u64,
    },
}

impl VerifiedShardBuffer {
    pub(super) fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_SHARD_BYTES
            && let Ok(lease) = store.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = std::env::temp_dir().join(format!(
            "gamja-tier2-read-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self::TempFile {
            file,
            path,
            written: 0,
        })
    }

    pub(super) fn written(&self) -> u64 {
        match self {
            Self::Memory { bytes, .. } => bytes.len() as u64,
            Self::TempFile { written, .. } => *written,
        }
    }

    pub(super) fn copy_range(
        &mut self,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        store: &Store,
        scratch: &mut ReaderScratch,
    ) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        match self {
            Self::Memory { bytes, .. } => {
                let start = offset as usize;
                let end = (offset + length) as usize;
                output.write_all(&bytes[start..end])?;
                Ok(())
            }
            Self::TempFile { file, .. } => {
                let _mem = store.reserve_memory(STRIPE_CHUNK_BYTES)?;
                let buf = scratch.ensure_chunk_buf(STRIPE_CHUNK_BYTES);
                file.seek(SeekFrom::Start(offset))?;
                let mut remaining = length;
                while remaining > 0 {
                    let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
                    file.read_exact(&mut buf[..to_read])?;
                    output.write_all(&buf[..to_read])?;
                    remaining -= to_read as u64;
                }
                Ok(())
            }
        }
    }
}

impl Write for VerifiedShardBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Memory { bytes, .. } => {
                bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            Self::TempFile { file, written, .. } => {
                let n = file.write(buf)?;
                *written += n as u64;
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile { file, .. } => file.flush(),
        }
    }
}

impl Drop for VerifiedShardBuffer {
    fn drop(&mut self) {
        if let Self::TempFile { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }
}
