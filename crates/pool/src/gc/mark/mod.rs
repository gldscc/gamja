//! Exact on-disk membership/counters: 25-byte full keys, no probabilistic deletion decisions.
use model::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use volume::{PAGE_BYTES, Store, budget::MemoryLease, device::Group, space::ScratchPages};
const HEADER: usize = 64;
const SLOT: usize = 32;
const PER_PAGE: usize = (PAGE_BYTES - HEADER) / SLOT;
const MAX_VALUE: u64 = (1u64 << 48) - 1;
pub(crate) type Key = [u8; 25];

pub(crate) struct Marks {
    pages: ScratchPages,
    slots: u64,
    probes: u64,
}
impl Marks {
    pub(crate) fn pages_for(items: u64) -> Result<u64> {
        items
            .checked_mul(2)
            .ok_or(Error::InvalidArgument("GC mark capacity overflow"))
            .map(|slots| slots.max(1).div_ceil(PER_PAGE as u64))
    }
    pub(crate) fn create(group: &mut Group, pages: u64, max_probes: u64) -> Result<Self> {
        let slots = pages
            .checked_mul(PER_PAGE as u64)
            .ok_or(Error::InvalidArgument("GC mark capacity overflow"))?;
        if slots == 0 || max_probes == 0 {
            return Err(Error::InvalidArgument(
                "invalid GC mark capacity/probe limit",
            ));
        }
        let pages = group.scratch_pages(pages, |ordinal| {
            let mut page = [0; PAGE_BYTES];
            page[..8].copy_from_slice(b"GCMARK01");
            page[8..16].copy_from_slice(&ordinal.to_be_bytes());
            page[16..24].copy_from_slice(&slots.to_be_bytes());
            seal(&mut page);
            Ok(page)
        })?;
        Ok(Self {
            pages,
            slots,
            probes: max_probes.min(slots),
        })
    }
    pub(crate) fn get(&self, key: &Key) -> Result<Option<u64>> {
        self.find(key).map(|found| found.1)
    }
    fn find(&self, key: &Key) -> Result<(u64, Option<u64>)> {
        let hash = blake3::hash(key);
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        let start = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) % self.slots;
        let mut ordinal = u64::MAX;
        let mut page = [0; PAGE_BYTES];
        for probe in 0..self.probes {
            let slot = (start + probe) % self.slots;
            let wanted = slot / PER_PAGE as u64;
            if wanted != ordinal {
                page = self.pages.read_page(wanted)?;
                verify(&page, wanted, self.slots)?;
                ordinal = wanted;
            }
            let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
            let stored = &page[offset..offset + SLOT];
            match stored[0] {
                0 => {
                    if stored[1..].iter().any(|byte| *byte != 0) {
                        return Err(Error::Corruption("nonzero empty GC mark slot".into()));
                    }
                    return Ok((slot, None));
                }
                1 => {
                    if stored[1..26] == key[..] {
                        let mut bytes = [0; 8];
                        bytes[2..].copy_from_slice(&stored[26..]);
                        return Ok((slot, Some(u64::from_be_bytes(bytes))));
                    }
                }
                _ => return Err(Error::Corruption("unknown GC mark slot state".into())),
            }
        }
        Err(Error::ResourceExhausted(
            "GC exact mark probe budget exhausted".into(),
        ))
    }
    pub(crate) fn insert(&mut self, group: &mut Group, key: &Key, value: u64) -> Result<bool> {
        let (slot, old) = self.find(key)?;
        if old.is_some() {
            return Ok(false);
        }
        self.write(group, slot, key, value)?;
        Ok(true)
    }
    pub(crate) fn add(&mut self, group: &mut Group, key: &Key, value: u64) -> Result<u64> {
        let (slot, old) = self.find(key)?;
        let value = old
            .unwrap_or(0)
            .checked_add(value)
            .filter(|value| *value <= MAX_VALUE)
            .ok_or_else(|| Error::Corruption("GC mark counter overflow".into()))?;
        self.write(group, slot, key, value)?;
        Ok(value)
    }
    fn write(&self, group: &mut Group, slot: u64, key: &Key, value: u64) -> Result<()> {
        if value > MAX_VALUE {
            return Err(Error::InvalidArgument("GC mark value exceeds 48 bits"));
        }
        let ordinal = slot / PER_PAGE as u64;
        let mut page = self.pages.read_page(ordinal)?;
        verify(&page, ordinal, self.slots)?;
        let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
        page[offset] = 1;
        page[offset + 1..offset + 26].copy_from_slice(key);
        page[offset + 26..offset + SLOT].copy_from_slice(&value.to_be_bytes()[2..]);
        seal(&mut page);
        self.pages.write_page(group, ordinal, &page)
    }
}
fn seal(page: &mut [u8; PAGE_BYTES]) {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..32]);
    hash.update(&page[HEADER..]);
    page[32..HEADER].copy_from_slice(hash.finalize().as_bytes());
}
fn verify(page: &[u8; PAGE_BYTES], ordinal: u64, slots: u64) -> Result<()> {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..32]);
    hash.update(&page[HEADER..]);
    if &page[..8] != b"GCMARK01"
        || page[8..16] != ordinal.to_be_bytes()
        || page[16..24] != slots.to_be_bytes()
        || page[24..32] != [0; 8]
        || page[32..HEADER] != hash.finalize().as_bytes()[..]
    {
        return Err(Error::Corruption("invalid GC exact mark page".into()));
    }
    Ok(())
}
pub(crate) fn operation(dataset: model::DatasetId, operation: model::OperationId) -> Key {
    let mut key = [0; 25];
    key[0] = 1;
    key[1..9].copy_from_slice(&dataset.0.to_be_bytes());
    key[9..].copy_from_slice(&operation.0.to_be_bytes());
    key
}
pub(crate) fn manifest(dataset: model::DatasetId, manifest: super::native::ManifestId) -> Key {
    let mut key = operation(dataset, model::OperationId(manifest.0));
    key[0] = 5;
    key
}
pub(crate) fn chunk(dataset: model::DatasetId, handle: u64) -> Key {
    let mut key = [0; 25];
    key[0] = 2;
    key[1..9].copy_from_slice(&dataset.0.to_be_bytes());
    key[9..17].copy_from_slice(&handle.to_be_bytes());
    key
}
pub(crate) fn segment(address: volume::Address) -> Key {
    let mut key = [0; 25];
    key[0] = 3;
    key[1..5].copy_from_slice(&address.device.to_be_bytes());
    key[5..13].copy_from_slice(&address.segment.to_be_bytes());
    key[13..21].copy_from_slice(&address.generation.to_be_bytes());
    key
}
pub(crate) fn segment_total(address: volume::Address) -> Key {
    let mut key = segment(address);
    key[0] = 4;
    key
}

pub(crate) fn pinned_block_segment(address: volume::Address) -> Key {
    let mut key = segment(address);
    key[0] = 6;
    key
}

pub(crate) fn tree_segment(address: volume::Address) -> Key {
    let mut key = segment(address);
    key[0] = 7;
    key
}

/// Non-blocking exact on-disk mark table for online GC: identical `GCMARK01` 4 KiB page format,
/// 25-byte exact keys, 48-bit counters, and per-page BLAKE3 checksums, backed by an unlinked
/// scratch file so Phase 1 Mark uses `O(1)` RAM without ever taking `volume::Group` locks.
pub(crate) struct OnlineMarks {
    file: File,
    cleanup_path: Option<PathBuf>,
    slots: u64,
    probes: u64,
    _memory: MemoryLease,
}

impl Drop for OnlineMarks {
    fn drop(&mut self) {
        if let Some(path) = self.cleanup_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl OnlineMarks {
    pub(crate) fn create(
        store: &Store,
        pages: u64,
        max_probes: u64,
        scratch_dir: Option<&Path>,
    ) -> Result<Self> {
        let slots = pages
            .checked_mul(PER_PAGE as u64)
            .ok_or(Error::InvalidArgument("GC mark capacity overflow"))?;
        if slots == 0 || max_probes == 0 {
            return Err(Error::InvalidArgument(
                "invalid GC mark capacity/probe limit",
            ));
        }
        let memory = store.reserve_memory(2 * PAGE_BYTES)?;
        let dir = scratch_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let (mut file, path) = create_unique_scratch_file(&dir)?;
        #[cfg(unix)]
        let cleanup_path = {
            // Unlink immediately on Unix so even SIGKILL leaves zero temp files behind.
            let _ = std::fs::remove_file(&path);
            None
        };
        #[cfg(not(unix))]
        let cleanup_path = Some(path);

        let mut page = [0u8; PAGE_BYTES];
        for ordinal in 0..pages {
            page.fill(0);
            page[..8].copy_from_slice(b"GCMARK01");
            page[8..16].copy_from_slice(&ordinal.to_be_bytes());
            page[16..24].copy_from_slice(&slots.to_be_bytes());
            seal(&mut page);
            file.write_all(&page)?;
        }

        Ok(Self {
            file,
            cleanup_path,
            slots,
            probes: max_probes.min(slots),
            _memory: memory,
        })
    }

    fn read_page(&mut self, ordinal: u64) -> Result<[u8; PAGE_BYTES]> {
        let offset = ordinal
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument("GC mark page offset overflow"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut page = [0u8; PAGE_BYTES];
        self.file.read_exact(&mut page)?;
        verify(&page, ordinal, self.slots)?;
        Ok(page)
    }

    fn write_page(&mut self, ordinal: u64, page: &[u8; PAGE_BYTES]) -> Result<()> {
        let offset = ordinal
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument("GC mark page offset overflow"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(page)?;
        Ok(())
    }

    pub(crate) fn get(&mut self, key: &Key) -> Result<Option<u64>> {
        self.find(key).map(|found| found.1)
    }

    fn find(&mut self, key: &Key) -> Result<(u64, Option<u64>)> {
        let hash = blake3::hash(key);
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        let start = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) % self.slots;
        let mut ordinal = u64::MAX;
        let mut page = [0u8; PAGE_BYTES];
        for probe in 0..self.probes {
            let slot = (start + probe) % self.slots;
            let wanted = slot / PER_PAGE as u64;
            if wanted != ordinal {
                page = self.read_page(wanted)?;
                ordinal = wanted;
            }
            let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
            let stored = &page[offset..offset + SLOT];
            match stored[0] {
                0 => {
                    if stored[1..].iter().any(|byte| *byte != 0) {
                        return Err(Error::Corruption("nonzero empty GC mark slot".into()));
                    }
                    return Ok((slot, None));
                }
                1 => {
                    if stored[1..26] == key[..] {
                        let mut bytes = [0u8; 8];
                        bytes[2..].copy_from_slice(&stored[26..]);
                        return Ok((slot, Some(u64::from_be_bytes(bytes))));
                    }
                }
                _ => return Err(Error::Corruption("unknown GC mark slot state".into())),
            }
        }
        Err(Error::ResourceExhausted(
            "GC exact mark probe budget exhausted".into(),
        ))
    }

    pub(crate) fn insert(&mut self, key: &Key, value: u64) -> Result<bool> {
        let (slot, old) = self.find(key)?;
        if old.is_some() {
            return Ok(false);
        }
        self.write_slot(slot, key, value)?;
        Ok(true)
    }

    pub(crate) fn add(&mut self, key: &Key, value: u64) -> Result<u64> {
        let (slot, old) = self.find(key)?;
        let value = old
            .unwrap_or(0)
            .checked_add(value)
            .filter(|value| *value <= MAX_VALUE)
            .ok_or_else(|| Error::Corruption("GC mark counter overflow".into()))?;
        self.write_slot(slot, key, value)?;
        Ok(value)
    }

    fn write_slot(&mut self, slot: u64, key: &Key, value: u64) -> Result<()> {
        if value > MAX_VALUE {
            return Err(Error::InvalidArgument("GC mark value exceeds 48 bits"));
        }
        let ordinal = slot / PER_PAGE as u64;
        let mut page = self.read_page(ordinal)?;
        let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
        page[offset] = 1;
        page[offset + 1..offset + 26].copy_from_slice(key);
        page[offset + 26..offset + SLOT].copy_from_slice(&value.to_be_bytes()[2..]);
        seal(&mut page);
        self.write_page(ordinal, &page)
    }
}

fn create_unique_scratch_file(dir: &Path) -> Result<(File, PathBuf)> {
    for _ in 0..16 {
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).map_err(|error| Error::Backend(Box::new(error)))?;
        let mut hex = String::with_capacity(24);
        for byte in random {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        let path = dir.join(format!("gamja-online-gc-mark-{hex}.tmp"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::ResourceExhausted(
        "failed to create unique online GC mark scratch file".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_keys_counters_probe_limit_and_page_checksum_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let store = volume::Store::new(
            Group::create_image(dir.path().join("scratch.img"), 256 * 1024 * 1024).unwrap(),
            volume::Limits::default(),
        )
        .unwrap();
        store.drain(std::time::Duration::from_secs(1)).unwrap();
        store
            .maintenance(|session| {
                let _memory = session.reserve_memory(65536)?;
                let group = session.group();
                let mut marks = Marks::create(group, 1, 1)?;
                let mut collision = None;
                let first = operation(model::DatasetId(1), model::OperationId(1));
                let wanted =
                    u64::from_be_bytes(blake3::hash(&first).as_bytes()[..8].try_into().unwrap())
                        % PER_PAGE as u64;
                for value in 2..10_000 {
                    let key = operation(model::DatasetId(1), model::OperationId(value));
                    if u64::from_be_bytes(blake3::hash(&key).as_bytes()[..8].try_into().unwrap())
                        % PER_PAGE as u64
                        == wanted
                    {
                        collision = Some(key);
                        break;
                    }
                }
                assert!(marks.insert(group, &first, 7)?);
                assert!(!marks.insert(group, &first, 99)?);
                assert_eq!(marks.get(&first)?, Some(7));
                assert_eq!(marks.add(group, &first, 5)?, 12);
                assert!(matches!(
                    marks.get(&collision.unwrap()),
                    Err(Error::ResourceExhausted(_))
                ));
                let mut page = marks.pages.read_page(0)?;
                page[PAGE_BYTES - 1] ^= 1;
                marks.pages.write_page(group, 0, &page)?;
                assert!(matches!(marks.get(&first), Err(Error::Corruption(_))));
                Ok(())
            })
            .unwrap();
    }
}
