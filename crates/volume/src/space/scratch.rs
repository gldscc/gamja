//! Unacknowledged mutable scratch pages, addressed by a bounded run directory.
use crate::{Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES, format};
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

pub const MAX_SCRATCH_RUNS: usize = 128;
#[derive(Clone, Copy)]
pub(crate) struct Run {
    pub first: Address,
    pub pages: u64,
}
impl Run {
    pub(crate) fn at(&self, page: u64) -> Result<Address> {
        let initial = (SEGMENT_BYTES - u64::from(self.first.offset)) / PAGE_BYTES as u64;
        if page < initial {
            return Ok(Address {
                offset: self.first.offset + (page as u32) * PAGE_BYTES as u32,
                ..self.first
            });
        }
        let remaining = page - initial;
        let per = (SEGMENT_BYTES - PAGE_BYTES as u64) / PAGE_BYTES as u64;
        Ok(Address {
            segment: self
                .first
                .segment
                .checked_add(1 + remaining / per)
                .ok_or(Error::InvalidArgument("scratch segment overflow".into()))?,
            offset: PAGE_BYTES as u32 + (remaining % per) as u32 * PAGE_BYTES as u32,
            ..self.first
        })
    }
}
pub(crate) struct ScratchDevice {
    pub id: u32,
    pub file: Arc<crate::device::IoFile>,
    pub header: format::DeviceHeader,
}
pub(crate) struct Inner {
    pub group: [u8; 16],
    pub generation: u64,
    pub runs: Vec<Run>,
    pub devices: Vec<ScratchDevice>,
    pub pages: u64,
    pub pins: Arc<AtomicUsize>,
    pub serial: u64,
    pub current_serial: Arc<AtomicU64>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.pins.fetch_sub(1, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub struct ScratchPages {
    pub(crate) inner: Arc<Inner>,
}
impl ScratchPages {
    pub fn len(&self) -> u64 {
        self.inner.pages
    }
    pub fn is_empty(&self) -> bool {
        self.inner.pages == 0
    }
    pub(crate) fn address(&self, mut page: u64) -> Result<Address> {
        if page >= self.inner.pages {
            return Err(Error::InvalidArgument(
                "scratch page outside reserved span".into(),
            ));
        }
        for run in &self.inner.runs {
            if page < run.pages {
                return run.at(page);
            }
            page -= run.pages;
        }
        Err(Error::Corruption("scratch run directory incomplete".into()))
    }
    pub fn read_page(&self, page: u64) -> Result<[u8; PAGE_BYTES]> {
        if self.inner.current_serial.load(Ordering::Acquire) != self.inner.serial {
            return Err(Error::Conflict(
                "scratch capability expired after rollback".into(),
            ));
        }
        let address = self.address(page)?;
        let device = self
            .inner
            .devices
            .iter()
            .find(|d| d.id == address.device)
            .ok_or_else(|| Error::Corruption("scratch device missing".into()))?;
        let mut header = [0; PAGE_BYTES];
        crate::device::scratch_read(
            &device.file,
            format::DATA_START + address.segment * SEGMENT_BYTES,
            &mut header,
        )?;
        format::check_segment(&header, &device.header, address.segment, address.generation)?;
        let mut output = [0; PAGE_BYTES];
        crate::device::scratch_read(&device.file, format::physical(address)?, &mut output)?;
        Ok(output)
    }
    /// Writes are accepted only before any root publication since creation.
    pub fn write_page(
        &self,
        group: &mut crate::device::Group,
        page: u64,
        bytes: &[u8; PAGE_BYTES],
    ) -> Result<()> {
        group.scratch_write(self, page, bytes)
    }
}
