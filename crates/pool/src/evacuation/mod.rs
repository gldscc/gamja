//! Drain-only evacuation: preserve every logical row and copy only locators and `\x82ext/`
//! extents on the removed member.
use crate::{Pool, blob::gc as native};
use branch::keys as br_keys;
use model::{Error, Result};
use replication::RebalanceThrottle;
use std::sync::{Arc, atomic::AtomicU32};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    extent::{EXTENT_REF_PREFIX, ExtentRef},
    tree::{BulkBuilder, BulkEstimate, Tree},
};
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub copied_chunks: u64,
    pub copied_bytes: u64,
    pub rows: u64,
    pub generation: u64,
}
pub fn remove(
    pool: &Pool,
    device: u32,
    progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    remove_with_throttle(pool, device, None, progress)
}

/// Evacuate `device` while pacing copied payload chunks against a live MB/s limit (`0` = uncapped).
pub fn remove_with_limit_mbps(
    pool: &Pool,
    device: u32,
    limit_mbps: Arc<AtomicU32>,
    progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    let throttle = RebalanceThrottle::with_monotonic_clock(limit_mbps);
    remove_with_throttle(pool, device, Some(&throttle), progress)
}

fn extract_extent_ref(key: &[u8], value: &[u8]) -> Result<Option<(ExtentRef, bool)>> {
    if key.starts_with(EXTENT_REF_PREFIX) {
        return Ok(Some((ExtentRef::decode(value)?, false)));
    }
    let user_key = if key.starts_with(br_keys::OVERLAY) {
        br_keys::decode_branch_overlay_key(key)?.1
    } else if key.starts_with(br_keys::OHIST) {
        br_keys::decode_branch_ohist_key(key)?.1
    } else {
        return Ok(None);
    };
    if !user_key.starts_with(EXTENT_REF_PREFIX) {
        return Ok(None);
    }
    match br_keys::decode_overlay_history_value(value)? {
        br_keys::OverlayHistoryEntry::Live(bytes) => Ok(Some((ExtentRef::decode(bytes)?, true))),
        br_keys::OverlayHistoryEntry::Tombstone | br_keys::OverlayHistoryEntry::Absent => Ok(None),
    }
}

/// Evacuate `device` while pacing copied payload chunks through `throttle` (`None` = uncapped).
pub fn remove_with_throttle(
    pool: &Pool,
    device: u32,
    throttle: Option<&RebalanceThrottle>,
    mut progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    let store = pool.raw_store();
    store.maintenance(|session| {
        let _memory = session.reserve_memory(6 * 1024 * 1024)?;
        session.group().exclude_device(device)?;
        let source = session.snapshot()?;
        let mut estimate = BulkEstimate::default();
        let mut total = 0u64;
        let mut chunks = 0u64;
        let mut rows = source.try_clone()?.export(None)?;
        while let Some(row) = rows.next_row()? {
            estimate.add(row.key().len(), row.value().len())?;
            if let Some((a, n)) =
                crate::blob::NativeBlob::payload_reference(row.key(), row.value())?
                && a.device == device
            {
                total = total
                    .checked_add(n as u64)
                    .ok_or(Error::InvalidArgument("evacuation size overflow".into()))?;
                chunks += 1;
            } else if let Some((ext, _)) = extract_extent_ref(row.key(), row.value())?
                && !volume::journal::is_segment_address(ext.address)
                && ext.address.device == device
            {
                total = total
                    .checked_add(u64::from(ext.byte_len))
                    .ok_or(Error::InvalidArgument("evacuation size overflow".into()))?;
                chunks += 1;
            }
            if estimate.entries().is_multiple_of(256) {
                progress(0, 0)?;
            }
        }
        drop(rows);
        let per = SEGMENT_BYTES - PAGE_BYTES as u64;
        let needed = estimate
            .pages_upper_bound()?
            .div_ceil(per / PAGE_BYTES as u64)
            + (total + chunks * PAGE_BYTES as u64).div_ceil(per - model::cdc::MAX_BYTES as u64)
            + 2;
        if session.group().empty_segment_capacity(per as usize)? < needed {
            return Err(Error::ResourceExhausted(
                "insufficient destination extents for evacuation and COW rewrite".into(),
            ));
        }
        let mut builder = BulkBuilder::new();
        let mut stats = Stats::default();
        let mut ext_scratch = Vec::new();
        let mut rows = source.try_clone()?.export(None)?;
        progress(0, total)?;
        while let Some(row) = rows.next_row()? {
            if row.key() == b"\x80pool/gc/relocation-cursor" {
                continue;
            }
            let mut value: Option<Vec<u8>> = None;
            if row.key().starts_with(&native::kind_prefix(native::LOCATOR)) {
                let (dataset, handle) = native::decode_locator(row.key())?;
                let mut locator = native::Locator::decode(dataset, handle, row.value())?;
                if locator.address.device == device {
                    let encoded = native::encoded_chunk(&source, locator)?;
                    if let Some(throttle) = throttle {
                        throttle.pace_checked(encoded.len() as u64, || {
                            progress(stats.copied_bytes, total)
                        })?;
                    }
                    locator.address = session.group().append_bytes(&encoded)?;
                    stats.copied_chunks += 1;
                    stats.copied_bytes += encoded.len() as u64;
                    value = Some(locator.encode().to_vec());
                    progress(stats.copied_bytes, total)?;
                }
            } else if let Some((mut ext, in_branch_overlay)) =
                extract_extent_ref(row.key(), row.value())?
                && !volume::journal::is_segment_address(ext.address)
                && ext.address.device == device
            {
                let payload_len = ext.byte_len as usize;
                let _extra_mem = if payload_len > 1024 * 1024 {
                    Some(session.reserve_memory(payload_len - 1024 * 1024)?)
                } else {
                    None
                };
                ext_scratch.resize(payload_len, 0);
                source.read_bytes(ext.address, &mut ext_scratch)?;
                if let Some(throttle) = throttle {
                    throttle.pace_checked(ext_scratch.len() as u64, || {
                        progress(stats.copied_bytes, total)
                    })?;
                }
                ext.address = session.group().append_bytes(&ext_scratch)?;
                stats.copied_chunks += 1;
                stats.copied_bytes += ext_scratch.len() as u64;
                let encoded_ext = ext.encode();
                value = Some(if in_branch_overlay {
                    br_keys::encode_live_value(&encoded_ext)?
                } else {
                    encoded_ext.to_vec()
                });
                progress(stats.copied_bytes, total)?;
            }
            builder.push(
                session.group(),
                row.key(),
                value.as_ref().map_or(row.value(), |v| v.as_slice()),
            )?;
            stats.rows += 1;
            if stats.rows.is_multiple_of(256) {
                progress(stats.copied_bytes, total)?;
            }
        }
        let tree = builder.finish(session.group())?;
        drop(rows);
        drop(source);
        session.group().commit(tree.root())?;
        stats.generation = session.group().finish_remove_device(device, |reader| {
            crate::blob::references::visit(reader, reader.root(), &mut |address, _| {
                if address.device == device {
                    return Err(Error::Corruption(
                        "payload still references retiring device".into(),
                    ));
                }
                Ok(())
            })?;
            volume::extent::visit_extent_refs_checked(
                reader,
                reader.root(),
                &|| Ok(()),
                &mut |address, _| {
                    if address.device == device {
                        return Err(Error::Corruption(
                            "extent still references retiring device".into(),
                        ));
                    }
                    Ok(())
                },
            )?;
            for prefix in [br_keys::OVERLAY, br_keys::OHIST] {
                Tree::new(reader.root()).visit_prefix_value_headers(
                    reader,
                    prefix,
                    |key, _, inline| {
                        let Some(bytes) = inline else {
                            return Ok(());
                        };
                        if let Some((ext, _)) = extract_extent_ref(key, bytes)?
                            && !volume::journal::is_segment_address(ext.address)
                            && ext.address.device == device
                        {
                            return Err(Error::Corruption(
                                "branch extent still references retiring device".into(),
                            ));
                        }
                        Ok(())
                    },
                )?;
            }
            Ok(())
        })?;
        Ok(stats)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::branch::BranchStore;
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    use volume::Limits;

    #[test]
    fn evacuation_relocates_external_extents_and_branch_overlay_extents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let [a, b, c] = ["a.img", "b.img", "c.img"].map(|n| dir.path().join(n));
        let pool = Pool::create_image(&a, 2 << 20, Limits::default())?;
        pool.raw_store().join_online_image(&b, 128 << 20)?;

        // Force device 1 to be the allocation target by writing a live extent after device 0 fills
        // or writing enough data so at least one extent lands on device 1.
        let main_key = b"\x82ext/vec/evac-main";
        let main_payload = vec![0xA5u8; 256 * 1024];
        let br_key = b"\x82ext/vec/evac-branch";
        let br_payload_v1 = vec![0x5Au8; 256 * 1024];
        let br_payload_v2 = vec![0x3Cu8; 256 * 1024];

        // Fill device 0's 2 MiB capacity with filler blobs so subsequent appends land on device 1.
        for i in 0..8 {
            let filler = vec![(i as u8).wrapping_add(11); 256 * 1024];
            let addr = pool
                .raw_store()
                .transaction(|tx| tx.append_bytes(&filler))?;
            pool.raw_store().transaction(|tx| {
                tx.put(
                    format!("filler/{i}").as_bytes(),
                    &ExtentRef {
                        address: addr,
                        byte_len: filler.len() as u32,
                        flags: 1,
                    }
                    .encode(),
                )
            })?;
        }

        let main_addr = pool.raw_store().transaction(|tx| {
            let addr = tx.append_bytes(&main_payload)?;
            tx.put(
                main_key,
                &ExtentRef {
                    address: addr,
                    byte_len: main_payload.len() as u32,
                    flags: 1,
                }
                .encode(),
            )?;
            Ok(addr)
        })?;
        assert_eq!(main_addr.device, 1, "expected main extent on device 1");

        // Also test branch overlay + parent overlay history (`\x82branch_ohist/`) `\x82ext/` extents on device 1.
        let branches = BranchStore::new(pool.raw_store());
        let parent = BranchId::parse("evac-parent")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: parent.clone(),
            parent_branch: None,
            scope: BranchScope::Table("vec".into()),
            as_of: None,
        })?;
        let br_addr_v1 = pool
            .raw_store()
            .transaction(|tx| tx.append_bytes(&br_payload_v1))?;
        assert_eq!(br_addr_v1.device, 1);
        branches.open_view(&parent, None)?.put(
            br_key,
            &ExtentRef {
                address: br_addr_v1,
                byte_len: br_payload_v1.len() as u32,
                flags: 2,
            }
            .encode(),
        )?;

        let child = BranchId::parse("evac-child")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: child.clone(),
            parent_branch: Some(parent.clone()),
            scope: BranchScope::Table("vec".into()),
            as_of: None,
        })?;
        let br_addr_v2 = pool
            .raw_store()
            .transaction(|tx| tx.append_bytes(&br_payload_v2))?;
        assert_eq!(br_addr_v2.device, 1);
        branches.open_view(&parent, None)?.put(
            br_key,
            &ExtentRef {
                address: br_addr_v2,
                byte_len: br_payload_v2.len() as u32,
                flags: 3,
            }
            .encode(),
        )?;

        pool.raw_store().join_online_image(&c, 512 << 20)?;
        pool.drain(std::time::Duration::from_secs(3))?;
        let stats = remove(&pool, 1, |_, _| Ok(()))?;
        assert!(stats.copied_chunks >= 3);
        drop(branches);
        drop(pool);

        // Reopen without device 1 (`b.img`) and verify all 3 `\x82ext/` payloads read cleanly.
        let reopened = Pool::open(&[a, c], Limits::default())?;
        let snap = reopened.raw_store().snapshot()?;
        let relocated_main = ExtentRef::decode(&snap.get(main_key)?.unwrap())?;
        assert_ne!(relocated_main.address.device, 1);
        let mut got_main = vec![0u8; main_payload.len()];
        snap.read_bytes(relocated_main.address, &mut got_main)?;
        assert_eq!(got_main, main_payload);

        let r_branches = BranchStore::new(reopened.raw_store());
        let p_view = r_branches.open_view(&parent, None)?;
        let p_ext = ExtentRef::decode(&p_view.get(br_key)?.unwrap())?;
        assert_ne!(p_ext.address.device, 1);
        let mut got_v2 = vec![0u8; br_payload_v2.len()];
        snap.read_bytes(p_ext.address, &mut got_v2)?;
        assert_eq!(got_v2, br_payload_v2);

        let c_view = r_branches.open_view(&child, None)?;
        let c_ext = ExtentRef::decode(&c_view.get(br_key)?.unwrap())?;
        assert_ne!(c_ext.address.device, 1);
        let mut got_v1 = vec![0u8; br_payload_v1.len()];
        snap.read_bytes(c_ext.address, &mut got_v1)?;
        assert_eq!(got_v1, br_payload_v1);
        Ok(())
    }
}
