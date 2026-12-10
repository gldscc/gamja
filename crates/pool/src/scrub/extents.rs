use super::{BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport};
use crate::blob::references::payload_reference_header;
use model::{Error, Result, STRIPE_CHUNK_BYTES};
use std::num::NonZeroUsize;
use volume::{
    Address, Snapshot,
    tree::{PageVisit, Tree},
};

impl BitRotScrubber {
    pub(super) fn scrub_extents_inner(&self) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        // Serialize local ticks before opening the snapshot so an older root
        // cannot replace a continuation already advanced against a newer root.
        let mut continuation = self.local_pages.lock();
        let snap = self.store.snapshot()?;
        let mut cursor = continuation
            .take()
            .filter(|pages| pages.root() == snap.root())
            .unwrap_or_else(|| Tree::new(snap.root()).page_cursor());
        let limit = NonZeroUsize::new(self.effective_max_extents_per_tick())
            .ok_or_else(|| Error::InvalidArgument("scrub extent limit must be nonzero".into()))?;
        let mut buf = self.config.verify_payload_read.then(|| {
            let max_step = STRIPE_CHUNK_BYTES.min(self.store.limits().max_transfer_bytes);
            vec![0u8; max_step]
        });
        let extents_pass_done = cursor.visit_batch(&snap, limit, true, |visit| {
            let extent = match visit {
                PageVisit::Page(address) => Some((address, volume::PAGE_BYTES)),
                PageVisit::ValueHeader { key, inline } => payload_reference_header(key, inline)?
                    .filter(|(address, _)| !volume::journal::is_segment_address(*address)),
            };
            if let Some((addr, len)) = extent {
                report.extents_checked += 1;
                if let Some(buf) = buf.as_mut()
                    && let Err(Error::Corruption(detail)) =
                        verify_extent_readable(&snap, addr, len, buf)
                {
                    report.corruptions_detected += 1;
                    self.record_finding(
                        &mut report,
                        ScrubFinding::ExtentCorruption {
                            device: addr.device,
                            segment: addr.segment,
                            generation: addr.generation,
                            offset: addr.offset,
                            bytes: len as u64,
                            detail: detail.into_owned(),
                        },
                    )?;
                }
            }
            Ok(())
        })?;

        if extents_pass_done {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Extents {
                extents_checked: report.extents_checked,
                corruptions_detected: report.corruptions_detected,
            });
            self.record_finding(&mut report, finding)?;
        } else {
            *continuation = Some(cursor);
        }

        Ok(report)
    }
}

fn verify_extent_readable(
    snap: &Snapshot,
    addr: Address,
    len: usize,
    buf: &mut [u8],
) -> Result<()> {
    let mut remaining = len;
    let mut off = 0u32;
    while remaining > 0 {
        let step = remaining.min(buf.len());
        let chunk_addr = Address {
            offset: addr
                .offset
                .checked_add(off)
                .ok_or_else(|| Error::Corruption("extent offset overflow during scrub".into()))?,
            ..addr
        };
        snap.read_bytes(chunk_addr, &mut buf[..step])?;
        remaining -= step;
        off = off.saturating_add(step as u32);
    }
    Ok(())
}
