//! Reserved on-disk segment inventories with a 4-slot lock-free page cache.
use crate::{Error, PAGE_BYTES, Result, format};
use arc_swap::ArcSwapOption;
use model::CachePadded;
use model::binary::Magic;
use std::sync::Arc;

pub const BITS_PER_PAGE: u64 = ((PAGE_BYTES - 64) * 8) as u64;
const MAGIC: &[u8; 8] = &Magic::VolumeSpaceBitmap.as_8();

pub fn offset(bank: u8, page: usize) -> Result<u64> {
    if bank > 2 || page >= format::BANK_PAGES {
        return Err(Error::InvalidArgument(
            "invalid allocation bank page".into(),
        ));
    }
    Ok(format::BANK_START + bank as u64 * format::BANK_BYTES + page as u64 * PAGE_BYTES as u64)
}
pub(crate) fn blank(device: u32, bank: u8, epoch: u64, page: usize) -> [u8; PAGE_BYTES] {
    let mut p = [0; PAGE_BYTES];
    p[..8].copy_from_slice(MAGIC);
    p[8..12].copy_from_slice(&format::FORMAT_VERSION.to_be_bytes());
    p[12] = bank;
    p[16..24].copy_from_slice(&epoch.to_be_bytes());
    p[24..28].copy_from_slice(&device.to_be_bytes());
    p[28..32].copy_from_slice(&(page as u32).to_be_bytes());
    seal(&mut p);
    p
}
pub(crate) fn seal(p: &mut [u8; PAGE_BYTES]) {
    let mut hash = blake3::Hasher::new();
    hash.update(&p[..32]);
    hash.update(&p[64..]);
    p[32..64].copy_from_slice(hash.finalize().as_bytes());
}
pub(crate) fn verify(p: &[u8; PAGE_BYTES], device: u32, bank: u8, page: usize) -> Result<u64> {
    let mut hash = blake3::Hasher::new();
    hash.update(&p[..32]);
    hash.update(&p[64..]);
    let epoch = model::binary::read_u64_be(&p[16..24])?;
    if &p[..8] != MAGIC
        || p[8..12] != format::FORMAT_VERSION.to_be_bytes()
        || p[12] != bank
        || p[13..16] != [0; 3]
        || epoch == 0
        || p[24..28] != device.to_be_bytes()
        || p[28..32] != (page as u32).to_be_bytes()
        || &p[32..64] != hash.finalize().as_bytes()
    {
        return Err(Error::Corruption(
            "allocation inventory checksum or identity mismatch".into(),
        ));
    }
    Ok(epoch)
}
pub(crate) fn bit(p: &[u8; PAGE_BYTES], within: u64) -> bool {
    p[64 + within as usize / 8] & (1 << (within % 8)) != 0
}
pub(crate) fn count_free(p: &[u8; PAGE_BYTES], from: u64, to: u64) -> u64 {
    let start = from.next_multiple_of(8).min(to);
    let end = (to / 8 * 8).max(start);
    let middle = p[64 + start as usize / 8..64 + end as usize / 8]
        .iter()
        .map(|byte| u64::from(byte.count_ones()))
        .sum::<u64>();
    let edges = (from..start).chain(end..to).filter(|&i| bit(p, i));
    middle + edges.count() as u64
}
pub(crate) fn set(p: &mut [u8; PAGE_BYTES], within: u64, value: bool) {
    let b = &mut p[64 + within as usize / 8];
    let mask = 1 << (within % 8);
    if value { *b |= mask } else { *b &= !mask }
}

pub(crate) mod scratch;
pub use scratch::ScratchPages;

const BANK_CACHE_SLOTS: usize = 4;

/// Lock-free 4-slot direct-mapped cache of verified allocation-bank bitmap pages.
#[derive(Default)]
pub(crate) struct BankCache {
    slots: [CachePadded<ArcSwapOption<CachedBankPage>>; BANK_CACHE_SLOTS],
}

struct CachedBankPage {
    device: u32,
    bank: u8,
    digest: [u8; 32],
    ordinal: usize,
    bytes: [u8; PAGE_BYTES],
}

impl CachedBankPage {
    fn matches(&self, device: u32, bank: u8, digest: [u8; 32], ordinal: usize) -> bool {
        self.device == device
            && self.bank == bank
            && self.digest == digest
            && self.ordinal == ordinal
    }
}

impl BankCache {
    fn fetch_page(
        &self,
        file: &crate::device::IoFile,
        device: u32,
        bank: u8,
        digest: [u8; 32],
        ordinal: usize,
    ) -> Result<Arc<CachedBankPage>> {
        let mut bytes = [0; PAGE_BYTES];
        crate::device::scratch_read(file, offset(bank, ordinal)?, &mut bytes)?;
        verify(&bytes, device, bank, ordinal)?;
        let entry = Arc::new(CachedBankPage {
            device,
            bank,
            digest,
            ordinal,
            bytes,
        });
        self.slots[ordinal & (BANK_CACHE_SLOTS - 1)].store(Some(Arc::clone(&entry)));
        Ok(entry)
    }

    /// Lock-free, zero-copy free-segment lookup against the cached bitmap page.
    pub(crate) fn is_segment_free(
        &self,
        file: &crate::device::IoFile,
        device: u32,
        bank: u8,
        digest: [u8; 32],
        segment: u64,
    ) -> Result<bool> {
        let ordinal = (segment / BITS_PER_PAGE) as usize;
        let within = segment % BITS_PER_PAGE;
        let cached = self.slots[ordinal & (BANK_CACHE_SLOTS - 1)].load();
        if let Some(entry) = cached.as_deref()
            && entry.matches(device, bank, digest, ordinal)
        {
            return Ok(bit(&entry.bytes, within));
        }
        drop(cached);
        let entry = self.fetch_page(file, device, bank, digest, ordinal)?;
        Ok(bit(&entry.bytes, within))
    }

    pub(crate) fn read(
        &self,
        file: &crate::device::IoFile,
        device: u32,
        bank: u8,
        digest: [u8; 32],
        ordinal: usize,
    ) -> Result<[u8; PAGE_BYTES]> {
        let cached = self.slots[ordinal & (BANK_CACHE_SLOTS - 1)].load();
        if let Some(entry) = cached.as_deref()
            && entry.matches(device, bank, digest, ordinal)
        {
            return Ok(entry.bytes);
        }
        drop(cached);
        let entry = self.fetch_page(file, device, bank, digest, ordinal)?;
        Ok(entry.bytes)
    }

    /// Count reusable segments marked free in `free_cursor..high` without touching writer state.
    pub(crate) fn count_free_segments(
        &self,
        file: &crate::device::IoFile,
        device: u32,
        bank: u8,
        digest: [u8; 32],
        free_cursor: u64,
        high: u64,
    ) -> Result<u64> {
        if free_cursor >= high {
            return Ok(0);
        }
        let first_page = (free_cursor / BITS_PER_PAGE) as usize;
        let end_page = high.div_ceil(BITS_PER_PAGE) as usize;
        let mut total = 0u64;
        for ordinal in first_page..end_page {
            let page = self.read(file, device, bank, digest, ordinal)?;
            let base = ordinal as u64 * BITS_PER_PAGE;
            let from = free_cursor.saturating_sub(base);
            let to = (high - base).min(BITS_PER_PAGE);
            total = total.saturating_add(count_free(&page, from, to));
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::IoFile;
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    fn seed_bank_file(
        device: u32,
        bank: u8,
        epoch: u64,
        free_bits_by_page: &[(usize, &[u64])],
    ) -> Result<(tempfile::TempDir, IoFile)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bankcache.img");
        let mut raw = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        raw.set_len(format::BANK_START + format::BANK_BYTES)?;
        for &(ordinal, free_bits) in free_bits_by_page {
            let mut page = blank(device, bank, epoch, ordinal);
            for &within in free_bits {
                set(&mut page, within, true);
            }
            seal(&mut page);
            raw.seek(SeekFrom::Start(offset(bank, ordinal)?))?;
            raw.write_all(&page)?;
        }
        raw.sync_all()?;
        Ok((dir, IoFile::new(raw)))
    }

    #[test]
    fn bank_cache_four_slot_residency_and_eviction() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<CachePadded<ArcSwapOption<CachedBankPage>>>(),
            model::CACHE_LINE_ALIGN
        );

        let device = 7;
        let bank = 1;
        let digest = [0xA5; 32];
        let (_dir, file) = seed_bank_file(
            device,
            bank,
            3,
            &[
                (0, &[1, 9, 100]),
                (1, &[2, 17]),
                (2, &[3, 25]),
                (3, &[4, 33]),
                (4, &[5, 41]),
            ],
        )?;
        let cache = BankCache::default();

        // Warm all 4 slots (ordinals 0..4 map to slots 0..4 via ordinal & 3).
        let warm_before = crate::device::read_syscalls();
        for ordinal in 0..4usize {
            let seg = ordinal as u64 * BITS_PER_PAGE + (ordinal as u64 + 1);
            assert!(cache.is_segment_free(&file, device, bank, digest, seg)?);
        }
        assert_eq!(crate::device::read_syscalls() - warm_before, 4);

        // Repeated lock-free lookups and page reads across all 4 resident pages issue 0 reads.
        let hit_before = crate::device::read_syscalls();
        for ordinal in 0..4usize {
            let base = ordinal as u64 * BITS_PER_PAGE;
            let free_within = ordinal as u64 + 1;
            let busy_within = free_within + 1;
            assert!(cache.is_segment_free(&file, device, bank, digest, base + free_within)?);
            assert!(!cache.is_segment_free(&file, device, bank, digest, base + busy_within)?);
            let page = cache.read(&file, device, bank, digest, ordinal)?;
            assert_eq!(
                bit(&page, free_within),
                cache.is_segment_free(&file, device, bank, digest, base + free_within)?
            );
            assert_eq!(
                bit(&page, busy_within),
                cache.is_segment_free(&file, device, bank, digest, base + busy_within)?
            );
        }
        assert_eq!(crate::device::read_syscalls() - hit_before, 0);

        // Accessing ordinal 4 (4 & 3 == 0) evicts only slot 0; ordinals 1..3 stay resident.
        let evict_before = crate::device::read_syscalls();
        assert!(cache.is_segment_free(&file, device, bank, digest, 4 * BITS_PER_PAGE + 5)?);
        assert_eq!(crate::device::read_syscalls() - evict_before, 1);

        let still_hot_before = crate::device::read_syscalls();
        for ordinal in 1..=4usize {
            let seg = ordinal as u64 * BITS_PER_PAGE + (ordinal as u64 + 1);
            assert!(cache.is_segment_free(&file, device, bank, digest, seg)?);
        }
        assert_eq!(crate::device::read_syscalls() - still_hot_before, 0);

        // Re-reading ordinal 0 misses because slot 0 now holds ordinal 4, and digest mismatch misses.
        let miss_before = crate::device::read_syscalls();
        assert!(cache.is_segment_free(&file, device, bank, digest, 1)?);
        assert!(cache.is_segment_free(&file, device, bank, [0x5A; 32], 1)?);
        assert_eq!(crate::device::read_syscalls() - miss_before, 2);

        // Count across all 5 pages: 3 + 2 + 2 + 2 + 2 = 11 free bits.
        assert_eq!(
            cache.count_free_segments(&file, device, bank, digest, 0, 4 * BITS_PER_PAGE + 50)?,
            11
        );
        Ok(())
    }

    #[test]
    fn bank_cache_lockfree_multithreaded_is_segment_free_parity() -> Result<()> {
        let device = 11;
        let bank = 0;
        let digest = [0x3C; 32];
        let page_count = 6usize;
        let page_specs: Vec<(usize, Vec<u64>)> = (0..page_count)
            .map(|ordinal| {
                let bits = (0..256u64)
                    .filter(|within| (within + ordinal as u64 * 7).is_multiple_of(5))
                    .collect();
                (ordinal, bits)
            })
            .collect();
        let spec_refs: Vec<(usize, &[u64])> = page_specs
            .iter()
            .map(|(ordinal, bits)| (*ordinal, bits.as_slice()))
            .collect();
        let (_dir, file) = seed_bank_file(device, bank, 9, &spec_refs)?;

        let reference = BankCache::default();
        let mut expected = Vec::new();
        for ordinal in 0..page_count {
            let page = reference.read(&file, device, bank, digest, ordinal)?;
            for within in 0..256u64 {
                expected.push((ordinal as u64 * BITS_PER_PAGE + within, bit(&page, within)));
            }
        }

        let shared = BankCache::default();
        std::thread::scope(|scope| {
            for tid in 0..8usize {
                let expected = &expected;
                let shared = &shared;
                let file = &file;
                scope.spawn(move || {
                    for round in 0..4usize {
                        for idx in 0..expected.len() {
                            let pick = (idx * 17 + tid * 31 + round * 13) % expected.len();
                            let (segment, want) = expected[pick];
                            let got = shared
                                .is_segment_free(file, device, bank, digest, segment)
                                .unwrap();
                            assert_eq!(got, want, "segment {segment} parity mismatch");
                            if pick.is_multiple_of(29) {
                                let ordinal = (segment / BITS_PER_PAGE) as usize;
                                let page =
                                    shared.read(file, device, bank, digest, ordinal).unwrap();
                                assert_eq!(bit(&page, segment % BITS_PER_PAGE), want);
                            }
                        }
                    }
                });
            }
        });
        Ok(())
    }
}
