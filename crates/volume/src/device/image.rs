//! Read an exclusively owned regular image without exposing a writable handle.
use super::{Group, IoFile};
use crate::{Error, Limits, Result, Snapshot, Store, transaction::Kind};
use std::{
    fs::Metadata,
    io::{self, Read},
    path::Path,
};

struct ImageReader<'a> {
    file: &'a IoFile,
    offset: u64,
    length: u64,
}

impl Read for ImageReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let length = (self.length - self.offset).min(output.len() as u64) as usize;
        if length == 0 {
            return Ok(0);
        }
        let read = self.file.read_at(&mut output[..length], self.offset)?;
        self.offset += read as u64;
        Ok(read)
    }
}

impl Store {
    /// Inspect a stopped regular image and read its data through the same locked descriptor.
    /// A recoverable source is not repaired here; its independently created copy can be repaired.
    pub fn inspect_owned_image<T>(
        path: &Path,
        limits: Limits,
        inspect: impl FnOnce(&Snapshot, Metadata, &mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        let store = Self::new(Group::open_image_for_inspection(path)?, limits)?;
        let snapshot = store.snapshot()?;
        store.read_owned_image(|metadata, input| inspect(&snapshot, metadata, input))
    }

    /// Run a read-only image inspection under the existing exclusive member and writer guards.
    /// The visitor must not reenter this Store.
    pub fn read_owned_image<T>(
        &self,
        inspect: impl FnOnce(Metadata, &mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        let _permit = self.admit(Kind::Writer)?;
        let group = self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?;
        group.healthy()?;
        let [device] = group.devices.as_slice() else {
            return Err(Error::InvalidArgument(
                "image copy requires a single member".into(),
            ));
        };
        if !device.physical.image {
            return Err(Error::InvalidArgument(
                "image copy requires a regular member".into(),
            ));
        }
        let file = group.block_container().raw_file();
        let metadata = file.metadata()?;
        let length = metadata.len();
        let expected_length = group.block_container().superblock().capacity;
        if length != expected_length {
            return Err(Error::Conflict("owned image size changed".into()));
        }
        let result = inspect(
            metadata,
            &mut ImageReader {
                file,
                offset: 0,
                length,
            },
        )?;
        if file.metadata()?.len() != length {
            return Err(Error::Conflict(
                "owned image size changed during copy".into(),
            ));
        }
        Ok(result)
    }
}
