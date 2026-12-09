use std::{fmt, ops::Deref};

use super::{ALLOCATION_OVERHEAD, Snapshot};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease},
};

/// Conservative per-buffer heap allocator metadata and alignment overhead
/// for non-empty `Vec<u8>` buffers constructed by `read_physical_ranges_batch`.
const HEAP_ALLOC_OVERHEAD: usize = 32;

/// Per-request metadata overhead in `read_physical_ranges_batch`:
/// one `Vec<u8>` header in `outputs` plus one `(Address, &mut [u8])` descriptor in `reqs`.
const PHYSICAL_RANGE_ENTRY_OVERHEAD: usize =
    std::mem::size_of::<Vec<u8>>() + std::mem::size_of::<(Address, &mut [u8])>();

/// Per-request queue slot overhead in `read_bytes_batch`.
pub(in crate::transaction) const BATCH_QUEUE_ENTRY_BYTES: usize =
    std::mem::size_of::<(Address, &mut [u8])>();

/// Total per-request metadata overhead for a queued `read_bytes_batch` chunk:
/// one queue descriptor plus one `ValidatedReq` in `device::read::batch`.
const BATCH_CHUNK_REQUEST_OVERHEAD: usize =
    BATCH_QUEUE_ENTRY_BYTES + crate::device::BATCH_VALIDATED_REQ_BYTES;

/// Hard ceiling on requests queued in a single `read_bytes_batch` chunk before flushing.
pub(in crate::transaction) const MAX_BATCH_CHUNK_REQUESTS: usize =
    crate::device::direct_io::MAX_BATCH_OPS * 4;

/// Owned physical range buffers in request order, charged to the Store until dropped.
pub struct PhysicalRangeBatch {
    outputs: Vec<Vec<u8>>,
    _lease: Lease,
}

impl Deref for PhysicalRangeBatch {
    type Target = [Vec<u8>];

    fn deref(&self) -> &Self::Target {
        &self.outputs
    }
}

impl fmt::Debug for PhysicalRangeBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhysicalRangeBatch")
            .field("ranges", &self.outputs.len())
            .finish()
    }
}

impl Snapshot {
    pub fn read_batch_into(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        self.read_bytes_batch(requests)
    }

    pub fn read_physical_ranges_batch(
        &self,
        ranges: &[(Address, u32)],
    ) -> Result<PhysicalRangeBatch> {
        self.check_pin()?;
        if ranges.is_empty() {
            return Ok(PhysicalRangeBatch {
                outputs: Vec::new(),
                _lease: self.inner.reserve(0, Class::General)?,
            });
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
            let alloc_overhead = if len > 0 { HEAP_ALLOC_OVERHEAD } else { 0 };
            let entry_bytes = PHYSICAL_RANGE_ENTRY_OVERHEAD
                .checked_add(len)
                .and_then(|n| n.checked_add(alloc_overhead))
                .ok_or_else(crate::budget::exhausted)?;
            total_bytes = total_bytes
                .checked_add(entry_bytes)
                .ok_or_else(crate::budget::exhausted)?;
            let working_so_far = total_bytes
                .checked_add(ALLOCATION_OVERHEAD)
                .ok_or_else(crate::budget::exhausted)?;
            if working_so_far > limits.max_result_bytes {
                return Err(crate::budget::exhausted());
            }
        }
        let working_charge = total_bytes
            .checked_add(ALLOCATION_OVERHEAD)
            .ok_or_else(crate::budget::exhausted)?;
        let mut lease = self.inner.reserve(working_charge, Class::General)?;
        let mut outputs: Vec<Vec<u8>> = Vec::with_capacity(ranges.len());
        for &(_, len) in ranges {
            outputs.push(vec![0u8; len as usize]);
        }
        let request_bytes = {
            let mut reqs: Vec<(Address, &mut [u8])> = Vec::with_capacity(ranges.len());
            for (&(addr, _), buf) in ranges.iter().zip(outputs.iter_mut()) {
                reqs.push((addr, buf.as_mut_slice()));
            }
            self.read_bytes_batch(&mut reqs)?;
            std::mem::size_of_val(reqs.as_slice())
        };
        lease.resize(working_charge - request_bytes)?;
        Ok(PhysicalRangeBatch {
            outputs,
            _lease: lease,
        })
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
            let max_chunk_requests =
                (max_chunk_bytes / BATCH_CHUNK_REQUEST_OVERHEAD).clamp(1, MAX_BATCH_CHUNK_REQUESTS);
            let batch_cap = requests.len().min(max_chunk_requests);
            let batch_queue_bytes = batch_cap
                .checked_mul(BATCH_QUEUE_ENTRY_BYTES)
                .and_then(|n| n.checked_add(ALLOCATION_OVERHEAD))
                .ok_or_else(crate::budget::exhausted)?;
            let _batch_lease = self.inner.reserve(batch_queue_bytes, Class::General)?;
            let mut batch: Vec<(Address, &mut [u8])> = Vec::with_capacity(batch_cap);
            let mut batch_non_empty = 0usize;
            let mut batch_aligned_bytes = 0usize;

            let flush_batch = |batch: &mut Vec<(Address, &mut [u8])>,
                               batch_non_empty: &mut usize,
                               batch_aligned_bytes: &mut usize|
             -> Result<()> {
                let chunk_working =
                    crate::device::batch_workspace_bytes(*batch_non_empty, *batch_aligned_bytes)
                        .ok_or_else(crate::budget::exhausted)?;
                let _working = self.inner.reserve(chunk_working, Class::General)?;
                self.reader.read_batch(batch)?;
                batch.clear();
                *batch_non_empty = 0;
                *batch_aligned_bytes = 0;
                Ok(())
            };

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
                let next_non_empty =
                    batch_non_empty.saturating_add(usize::from(!output.is_empty()));
                let next_aligned = batch_aligned_bytes.saturating_add(aligned_len);
                let next_queue_bytes = batch
                    .len()
                    .saturating_add(1)
                    .saturating_mul(BATCH_QUEUE_ENTRY_BYTES)
                    .saturating_add(ALLOCATION_OVERHEAD);
                let next_chunk_bytes =
                    crate::device::batch_workspace_bytes(next_non_empty, next_aligned)
                        .and_then(|w| w.checked_add(next_queue_bytes))
                        .unwrap_or(usize::MAX);
                if !batch.is_empty()
                    && (batch.len() >= max_chunk_requests || next_chunk_bytes > max_chunk_bytes)
                {
                    flush_batch(&mut batch, &mut batch_non_empty, &mut batch_aligned_bytes)?;
                }
                total_bytes = total_bytes.saturating_add(output.len() as u64);
                batch_non_empty = batch_non_empty.saturating_add(usize::from(!output.is_empty()));
                batch_aligned_bytes = batch_aligned_bytes.saturating_add(aligned_len);
                batch.push((*address, &mut **output));
            }
            if !batch.is_empty() {
                flush_batch(&mut batch, &mut batch_non_empty, &mut batch_aligned_bytes)?;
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
