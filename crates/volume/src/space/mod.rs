//! Reserved on-disk segment inventories. Only one 4 KiB page is decoded at a time.
use crate::{Error, PAGE_BYTES, Result, format};

pub const BITS_PER_PAGE: u64 = ((PAGE_BYTES - 64) * 8) as u64;
const MAGIC: &[u8; 8] = b"GAMJAB01";

pub fn offset(bank: u8, page: usize) -> Result<u64> {
    if bank > 2 || page >= format::BANK_PAGES {
        return Err(Error::InvalidArgument("invalid allocation bank page"));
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
    let epoch = u64::from_be_bytes(p[16..24].try_into().unwrap());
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

/// One shared control page, independent of membership/segment/read-view count.
#[derive(Default)]
pub(crate) struct BankCache {
    page: std::sync::Mutex<Option<CachedBankPage>>,
}
struct CachedBankPage {
    device: u32,
    bank: u8,
    digest: [u8; 32],
    ordinal: usize,
    bytes: [u8; PAGE_BYTES],
}
impl BankCache {
    pub(crate) fn read(
        &self,
        file: &crate::device::IoFile,
        device: u32,
        bank: u8,
        digest: [u8; 32],
        ordinal: usize,
    ) -> Result<[u8; PAGE_BYTES]> {
        {
            let cached = self
                .page
                .lock()
                .map_err(|_| Error::Corruption("allocation page cache poisoned".into()))?;
            if let Some(c) = cached.as_ref()
                && c.device == device
                && c.bank == bank
                && c.digest == digest
                && c.ordinal == ordinal
            {
                return Ok(c.bytes);
            }
        }
        // Never serialize a disk read behind the shared cache mutex.
        let mut bytes = [0; PAGE_BYTES];
        crate::device::scratch_read(file, offset(bank, ordinal)?, &mut bytes)?;
        verify(&bytes, device, bank, ordinal)?;
        *self
            .page
            .lock()
            .map_err(|_| Error::Corruption("allocation page cache poisoned".into()))? =
            Some(CachedBankPage {
                device,
                bank,
                digest,
                ordinal,
                bytes,
            });
        Ok(bytes)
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
