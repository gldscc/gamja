use super::{ALLOCATION_OVERHEAD, Snapshot};
use crate::{Address, Error, PAGE_BYTES, Result, budget::Class};

impl Snapshot {
    pub fn read_batch_into(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        self.read_bytes_batch(requests)
    }

    pub fn read_physical_ranges_batch(&self, ranges: &[(Address, u32)]) -> Result<Vec<Vec<u8>>> {
        self.check_pin()?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let limits = self.inner.budget.limits();
        let mut total_bytes = 0usize;
        for &(_, len) in ranges {
            let len = len as usize;
            if len > limits.max_transfer_bytes {
                return Err(Error::InvalidArgument(
                    "raw read transfer exceeds configured bound".into(),
                ));
            }
            total_bytes = total_bytes
                .checked_add(len)
                .ok_or_else(crate::budget::exhausted)?;
        }
        let working_charge = total_bytes
            .checked_add(ALLOCATION_OVERHEAD)
            .ok_or_else(crate::budget::exhausted)?;
        if working_charge > limits.max_result_bytes {
            return Err(crate::budget::exhausted());
        }
        let _lease = self.inner.reserve(working_charge, Class::General)?;
        let mut outputs: Vec<Vec<u8>> = ranges
            .iter()
            .map(|&(_, len)| vec![0u8; len as usize])
            .collect();
        {
            let mut reqs: Vec<(Address, &mut [u8])> = ranges
                .iter()
                .zip(outputs.iter_mut())
                .map(|(&(addr, _), buf)| (addr, buf.as_mut_slice()))
                .collect();
            self.read_bytes_batch(&mut reqs)?;
        }
        Ok(outputs)
    }

    pub fn read_bytes_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        let started = std::time::Instant::now();
        let mut total_bytes = 0u64;
        let result = (|| {
            self.check_pin()?;
            let _epoch = self.enter_read_epoch()?;
            if requests.is_empty() {
                return Ok(());
            }
            let limits = self.inner.budget.limits();
            let max_transfer = limits.max_transfer_bytes;
            let max_chunk_bytes = (limits.memory_bytes / 4)
                .max(max_transfer.saturating_add(PAGE_BYTES))
                .max(PAGE_BYTES);
            let mut batch: Vec<(Address, &mut [u8])> = Vec::with_capacity(
                requests
                    .len()
                    .min(crate::device::direct_io::MAX_BATCH_OPS * 4),
            );
            let mut batch_aligned_bytes = 0usize;

            for (address, output) in requests.iter_mut() {
                if output.len() > max_transfer {
                    return Err(Error::InvalidArgument(
                        "raw read transfer exceeds configured bound".into(),
                    ));
                }
                if crate::journal::is_segment_address(*address) {
                    let _working = self
                        .inner
                        .reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
                    self.inner.read_journal_segment(*address, output)?;
                    total_bytes = total_bytes.saturating_add(output.len() as u64);
                    continue;
                }
                let aligned_len = if output.is_empty() {
                    0
                } else {
                    let in_page_offset = (address.offset as usize) & (PAGE_BYTES - 1);
                    in_page_offset
                        .checked_add(output.len())
                        .and_then(|n| n.checked_next_multiple_of(PAGE_BYTES))
                        .ok_or(Error::InvalidArgument(
                            "batched read alignment overflow".into(),
                        ))?
                };
                if !batch.is_empty()
                    && batch_aligned_bytes.saturating_add(aligned_len) > max_chunk_bytes
                {
                    let _working = self.inner.reserve(
                        batch_aligned_bytes + PAGE_BYTES + ALLOCATION_OVERHEAD,
                        Class::General,
                    )?;
                    self.reader.read_batch(&mut batch)?;
                    batch.clear();
                    batch_aligned_bytes = 0;
                }
                total_bytes = total_bytes.saturating_add(output.len() as u64);
                batch_aligned_bytes = batch_aligned_bytes.saturating_add(aligned_len);
                batch.push((*address, &mut **output));
            }
            if !batch.is_empty() {
                let _working = self.inner.reserve(
                    batch_aligned_bytes + PAGE_BYTES + ALLOCATION_OVERHEAD,
                    Class::General,
                )?;
                self.reader.read_batch(&mut batch)?;
            }
            Ok(())
        })();
        self.inner.metrics.observe(
            false,
            if result.is_ok() { total_bytes } else { 0 },
            started.elapsed(),
            result.is_err(),
        );
        result
    }
}
