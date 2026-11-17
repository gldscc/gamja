use std::cell::Cell;
use volume::{
    Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    page::{PageRead, PageWrite},
};

#[derive(Default)]
pub struct Pages {
    pub pages: Vec<[u8; PAGE_BYTES]>,
    pub reads: Cell<usize>,
    pub max_reads: Cell<usize>,
}
impl Pages {
    pub fn address(index: usize) -> Address {
        let per_segment = SEGMENT_BYTES as usize / PAGE_BYTES;
        Address {
            device: 1,
            segment: (index / per_segment) as u64,
            generation: 1,
            offset: ((index % per_segment) * PAGE_BYTES) as u32,
        }
    }
    pub fn index(address: Address) -> Result<usize> {
        if address.device != 1
            || address.generation != 1
            || !address.offset.is_multiple_of(PAGE_BYTES as u32)
        {
            return Err(Error::Corruption("invalid test page address".into()));
        }
        usize::try_from(address.segment)
            .ok()
            .and_then(|n| n.checked_mul(SEGMENT_BYTES as usize / PAGE_BYTES))
            .and_then(|n| n.checked_add(address.offset as usize / PAGE_BYTES))
            .ok_or_else(|| Error::Corruption("test address overflow".into()))
    }
}
impl PageRead for Pages {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        self.reads.set(self.reads.get() + 1);
        if self.max_reads.get() != 0 && self.reads.get() > self.max_reads.get() {
            return Err(Error::Corruption("test read budget exceeded".into()));
        }
        self.pages
            .get(Self::index(address)?)
            .copied()
            .ok_or_else(|| Error::Corruption("missing test page".into()))
    }
}
impl PageWrite for Pages {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        let address = Self::address(self.pages.len());
        self.pages.push(*page);
        Ok(address)
    }
}
