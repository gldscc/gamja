//! Dataset-scoped, disk-resident hash tables. One bounded stripe lock per 64 shards.
//! Growth is copy-on-write and uses constant working memory, not a RAM key catalog.

use crate::format::corrupt;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use std::{fs, path::PathBuf, sync::Mutex};
mod format;
mod lookup;
mod resize;
mod wal;
use format::{encode_slot, read_slot};
use lookup::{find, open};
use resize::{create_table, rehash};
use wal::write_wal;

const SLOT_BYTES: usize = 88;
const HEADER_COPY: usize = 128;
const HEADER_BYTES: u64 = 256;
const WAL_BYTES: usize = 152;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Location {
    pub pack: OperationId,
    pub offset: u64,
    pub stored: u32,
    pub logical: u32,
    pub codec: u8,
}
#[derive(Clone, Copy)]
struct Header {
    capacity: u64,
    count: u64,
    epoch: u64,
}

pub(crate) struct DiskIndex {
    root: PathBuf,
    locks: [Mutex<()>; 64],
}

impl DiskIndex {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            locks: std::array::from_fn(|_| Mutex::new(())),
        }
    }
    fn path(&self, _dataset: DatasetId, hash: ChunkId) -> PathBuf {
        self.root.join(format!("{:02x}.idx", hash.0[0]))
    }
    fn stripe(&self, _dataset: DatasetId, hash: ChunkId) -> usize {
        usize::from(hash.0[0]) % self.locks.len()
    }
    pub fn get(&self, dataset: DatasetId, hash: ChunkId) -> Result<Option<Location>> {
        let _guard = self.locks[self.stripe(dataset, hash)]
            .lock()
            .map_err(|_| corrupt("index lock poisoned"))?;
        let path = self.path(dataset, hash);
        if !path.try_exists()? {
            return Ok(None);
        }
        let (mut file, header) = open(&path)?;
        Ok(find(&mut file, header, dataset, hash)?.1)
    }
    pub fn get_or_insert(
        &self,
        dataset: DatasetId,
        hash: ChunkId,
        create: impl FnOnce() -> Result<Location>,
    ) -> Result<Location> {
        let _guard = self.locks[self.stripe(dataset, hash)]
            .lock()
            .map_err(|_| corrupt("index lock poisoned"))?;
        let path = self.path(dataset, hash);
        if !path.try_exists()? {
            create_table(&path, 64)?;
        }
        let (mut file, mut header) = open(&path)?;
        let (_, found) = find(&mut file, header, dataset, hash)?;
        if let Some(location) = found {
            return Ok(location);
        }
        if header.count + 1 > header.capacity * 4 / 5 {
            let next = header
                .capacity
                .checked_mul(3)
                .and_then(|n| n.checked_div(2))
                .and_then(|n| n.checked_add(8))
                .ok_or_else(|| Error::ResourceExhausted("index capacity overflow".into()))?;
            rehash(&path, &mut file, header, next)?;
            (file, header) = open(&path)?;
        }
        let location = create()?;
        let (slot, existing) = find(&mut file, header, dataset, hash)?;
        if existing.is_some() {
            return Err(corrupt("index changed under shard lock"));
        }
        let entry = encode_slot(dataset, hash, location);
        write_wal(&path, &mut file, header, slot, entry)?;
        Ok(location)
    }
    pub fn for_each(
        &self,
        mut consume: impl FnMut(DatasetId, ChunkId, Location) -> Result<()>,
    ) -> Result<()> {
        for item in fs::read_dir(&self.root)? {
            let item = item?;
            let name = item.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| corrupt("invalid index file name"))?;
            if !name.ends_with(".idx") {
                continue;
            }
            if !name.is_ascii() || name.len() != 6 {
                return Err(corrupt("invalid index shard name"));
            }
            let shard =
                u8::from_str_radix(&name[..2], 16).map_err(|_| corrupt("invalid shard number"))?;
            let dataset = DatasetId(0);
            let mut fake = ChunkId([0; 32]);
            fake.0[0] = shard;
            let _guard = self.locks[self.stripe(dataset, fake)]
                .lock()
                .map_err(|_| corrupt("index lock poisoned"))?;
            let (mut file, header) = open(&item.path())?;
            let mut count = 0u64;
            for slot in 0..header.capacity {
                if let Some((dataset, hash, location)) = read_slot(&mut file, slot)? {
                    if hash.0[0] != shard {
                        return Err(corrupt("key in wrong index shard"));
                    }
                    consume(dataset, hash, location)?;
                    count += 1;
                }
            }
            if count != header.count {
                return Err(corrupt("index count mismatch"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::format::slot_offset;
    use super::wal::encode_wal;
    use super::*;
    use std::{
        fs::OpenOptions,
        io::{Seek, SeekFrom, Write},
    };

    #[test]
    fn durable_wal_repairs_interrupted_slot_and_header_publication() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let path = parent.path().join("0000000000000007-00.idx");
        create_table(&path, 64)?;
        let (mut file, h) = open(&path)?;
        let key = ChunkId([0; 32]);
        let (slot, _) = find(&mut file, h, DatasetId(7), key)?;
        let location = Location {
            pack: OperationId(4),
            offset: 5,
            stored: 1,
            logical: 1,
            codec: 0,
        };
        let entry = encode_slot(DatasetId(7), key, location);
        let wal = encode_wal(h, slot, entry)?;
        let mut logfile = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.with_extension("wal"))?;
        logfile.write_all(&wal)?;
        logfile.sync_all()?;
        crate::format::sync_directory(parent.path())?;
        file.seek(SeekFrom::Start(slot_offset(slot)?))?;
        file.write_all(&[255; SLOT_BYTES / 2])?;
        file.sync_all()?;
        drop(file);
        drop(logfile);
        let (mut repaired, h) = open(&path)?;
        assert_eq!(h.count, 1);
        assert_eq!(find(&mut repaired, h, DatasetId(7), key)?.1, Some(location));
        assert_eq!(fs::metadata(path.with_extension("wal"))?.len(), 0);
        Ok(())
    }

    #[test]
    fn partial_unpublished_wal_is_discarded_but_bad_complete_wal_is_rejected() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let path = parent.path().join("0000000000000007-00.idx");
        create_table(&path, 64)?;
        fs::write(path.with_extension("wal"), b"partial")?;
        let (_, header) = open(&path)?;
        assert_eq!(header.count, 0);
        fs::write(path.with_extension("wal"), [0u8; WAL_BYTES])?;
        assert!(matches!(open(&path), Err(Error::Corruption(_))));
        Ok(())
    }
}
