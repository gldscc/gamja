use super::{BitRotScrubber, ScrubReport};
use crate::{
    blob::gc::{self as blob_gc, Locator},
    gc::visit_group_payloads_checked,
};
use contracts::{
    events::EventSeverity,
    replication::{STRIPE_CHUNK_BYTES, ShardDigest},
};
use model::{Error, Result};
use volume::{Address, Snapshot};

impl BitRotScrubber {
    pub(super) fn scrub_extents_inner(&self) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        if self.storage.is_fenced() || self.storage.is_draining() {
            return Ok(report);
        }

        let snap = self.storage.snapshot()?;
        let (start_offset, locator_after) = {
            let cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            (cursors.extent_offset, cursors.locator_after.clone())
        };

        // 1. Enumerate bounded committed physical payload extents via `visit_group_payloads_checked`.
        let mut all_extents = Vec::new();
        visit_group_payloads_checked(&snap, snap.root(), &|| Ok(()), &mut |addr, len| {
            all_extents.push((addr, len));
            Ok(())
        })?;

        let effective_start = if start_offset >= all_extents.len() {
            0
        } else {
            start_offset
        };
        let end_offset = effective_start
            .saturating_add(self.config.max_extents_per_tick)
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
                    report.events.push(self.make_event(
                        "scrub.corruption_detected",
                        EventSeverity::Warning,
                        format!("extent:{}:{}:{}", addr.device, addr.segment, addr.offset),
                        serde_json::json!({
                            "device": addr.device,
                            "segment": addr.segment,
                            "generation": addr.generation,
                            "offset": addr.offset,
                            "bytes": len,
                            "detail": detail,
                        }),
                    ));
                }
            }
        } else {
            report.extents_checked += (end_offset - effective_start) as u64;
        }

        // 2. Bounded BLAKE3 verification of committed native Blob locators.
        let (next_locator_after, locators_pass_done) =
            self.verify_bounded_locators(&snap, locator_after.as_deref(), &mut report)?;

        drop(snap);

        {
            let mut cursors = self
                .cursors
                .lock()
                .map_err(|_| Error::OutcomeUnknown("scrub cursor lock poisoned".into()))?;
            cursors.extent_offset = if extents_pass_done { 0 } else { end_offset };
            cursors.locator_after = if locators_pass_done {
                None
            } else {
                next_locator_after
            };
        }

        if extents_pass_done && locators_pass_done {
            report.events.push(self.make_event(
                "scrub.pass_completed",
                EventSeverity::Info,
                "local-extents",
                serde_json::json!({
                    "scope": "extents",
                    "extents_checked": report.extents_checked,
                    "corruptions_detected": report.corruptions_detected,
                }),
            ));
        }

        Ok(report)
    }

    fn verify_bounded_locators(
        &self,
        snap: &Snapshot,
        after_key: Option<&[u8]>,
        report: &mut ScrubReport,
    ) -> Result<(Option<Vec<u8>>, bool)> {
        let locator_prefix = blob_gc::kind_prefix(blob_gc::LOCATOR);
        let start_key = after_key.unwrap_or(&locator_prefix);
        let mut rows = snap.try_clone()?.export(Some(start_key))?;
        let mut checked = 0usize;
        let mut last_key = None;
        let mut finished = true;

        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(&locator_prefix) {
                break;
            }
            if after_key.is_some_and(|prev| row.key() <= prev) {
                continue;
            }
            if checked >= self.config.max_extents_per_tick {
                finished = false;
                break;
            }
            let (dataset, handle) = blob_gc::decode_locator(row.key())?;
            let loc = Locator::decode(dataset, handle, row.value())?;
            last_key = Some(row.key().to_vec());
            checked += 1;
            report.extents_checked += 1;
            if let Err(Error::Corruption(detail)) = blob_gc::chunk(snap, loc) {
                report.corruptions_detected += 1;
                report.events.push(self.make_event(
                    "scrub.corruption_detected",
                    EventSeverity::Warning,
                    format!("locator:{}:{handle}", dataset.0),
                    serde_json::json!({
                        "dataset": dataset.0,
                        "handle": handle,
                        "hash": ShardDigest(loc.hash).to_hex(),
                        "detail": detail,
                    }),
                ));
            }
        }
        Ok((last_key, finished))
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
