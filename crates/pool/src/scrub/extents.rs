use super::{BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport};
use crate::gc::visit_group_payloads_checked;
use model::{Error, Result, STRIPE_CHUNK_BYTES};
use volume::{Address, Snapshot};

impl BitRotScrubber {
    pub(super) fn scrub_extents_inner(&self) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() {
            return Ok(report);
        }

        let snap = self.storage.snapshot()?;
        let start_offset = self.cursors.lock().extent_offset;

        // Enumerate committed B+Tree pages + any payload references via `visit_group_payloads_checked`.
        let mut all_extents = Vec::new();
        volume::tree::Tree::new(snap.root()).visit_pages(&snap, &mut |addr| {
            all_extents.push((addr, volume::PAGE_BYTES));
            Ok(())
        })?;
        visit_group_payloads_checked(&snap, snap.root(), &|| Ok(()), &mut |addr, len| {
            all_extents.push((addr, len));
            Ok(())
        })?;

        let max_extents_per_tick = self.effective_max_extents_per_tick();
        let effective_start = if start_offset >= all_extents.len() {
            0
        } else {
            start_offset
        };
        let end_offset = effective_start
            .saturating_add(max_extents_per_tick)
            .min(all_extents.len());
        let extents_pass_done = end_offset >= all_extents.len();

        if self.config.verify_payload_read {
            let max_step = STRIPE_CHUNK_BYTES.min(self.storage.limits().max_transfer_bytes);
            let mut buf = vec![0u8; max_step];
            for &(addr, len) in &all_extents[effective_start..end_offset] {
                report.extents_checked += 1;
                if let Err(Error::Corruption(detail)) =
                    verify_extent_readable(&snap, addr, len, &mut buf)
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
        } else {
            report.extents_checked += (end_offset - effective_start) as u64;
        }

        drop(snap);

        {
            let mut cursors = self.cursors.lock();
            cursors.extent_offset = if extents_pass_done { 0 } else { end_offset };
            cursors.locator_after = None;
        }

        if extents_pass_done {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Extents {
                extents_checked: report.extents_checked,
                corruptions_detected: report.corruptions_detected,
            });
            self.record_finding(&mut report, finding)?;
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
