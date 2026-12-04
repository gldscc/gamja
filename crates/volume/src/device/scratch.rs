use super::*;
use crate::space::ScratchPages;
use crate::space::scratch::{Inner, MAX_SCRATCH_RUNS, Run, ScratchDevice};
impl Group {
    /// Fixed-run mutable scratch. Never published in an application root; errors roll back at maintenance exit.
    pub fn scratch_pages(
        &mut self,
        pages: u64,
        mut initialize: impl FnMut(u64) -> Result<[u8; PAGE_BYTES]>,
    ) -> Result<ScratchPages> {
        self.healthy()?;
        if !self.mode.maintenance {
            return Err(Error::Conflict(
                "scratch requires drained maintenance capability".into(),
            ));
        }
        if pages == 0 {
            return Err(Error::InvalidArgument(
                "scratch requires at least one page".into(),
            ));
        }
        let mut runs: Vec<Run> = Vec::with_capacity(MAX_SCRATCH_RUNS);
        for ordinal in 0..pages {
            let page = initialize(ordinal)?;
            let address = self.append_page(&page)?;
            if let Some(last) = runs.last_mut()
                && last.at(last.pages)? == address
            {
                last.pages += 1;
                continue;
            }
            if runs.len() == MAX_SCRATCH_RUNS {
                return Err(Error::ResourceExhausted("scratch fragmentation exceeds 128 runs; grow or use a less fragmented device set".into()));
            }
            runs.push(Run {
                first: address,
                pages: 1,
            });
        }
        let devices = self
            .devices
            .iter()
            .map(|d| ScratchDevice {
                id: d.header.id,
                file: d.physical.file.clone(),
                header: d.header.clone(),
            })
            .collect();
        self.readers.pins.fetch_add(1, Ordering::AcqRel);
        Ok(ScratchPages {
            inner: Arc::new(Inner {
                group: self.id(),
                generation: self.generation(),
                runs,
                devices,
                pages,
                pins: self.readers.pins.clone(),
                serial: self.readers.scratch_serial.load(Ordering::Acquire),
                current_serial: self.readers.scratch_serial.clone(),
            }),
        })
    }
    pub(crate) fn scratch_write(
        &mut self,
        scratch: &ScratchPages,
        page: u64,
        bytes: &[u8; PAGE_BYTES],
    ) -> Result<()> {
        self.healthy()?;
        if !self.mode.maintenance
            || scratch.inner.group != self.id()
            || scratch.inner.generation != self.generation()
            || scratch.inner.serial != self.readers.scratch_serial.load(Ordering::Acquire)
        {
            return Err(Error::Conflict(
                "scratch capability expired or belongs to another group".into(),
            ));
        }
        let address = scratch.address(page)?;
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == address.device)
            .ok_or_else(|| Error::Corruption("scratch device missing".into()))?;
        check_header(&Access::device(&self.devices[index]), address)?;
        self.write_page(index, format::physical(address)?, bytes)
    }
}
pub(crate) fn scratch_read(file: &IoFile, offset: u64, output: &mut [u8]) -> Result<()> {
    io::read(file, offset, output)
}
