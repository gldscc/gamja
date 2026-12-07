//! Crash-safe unified `slab_meta.wal` (`Magic::SlabMetaWal`) for [`StripeDir`] and [`CasIndex`]
//! recovery, single-`sync_data()` atomic batch commits, bounded streaming replay, and `16 MiB`
//! atomic compaction.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    wal_codec::{
        MAX_WAL_FRAME_BYTES, OP_CHECKPOINT_STRIPE, OP_REGISTER_SLAB_TOTAL, OP_RELEASE,
        OP_RELOCATED, OP_RESTORE_LIVE, OP_RETIRE_SLAB, OP_STRIPE, WAL_HEADER_BYTES, WalOp,
        checked_op_count, decode_wal_ops, encode_commit_live, encode_frame_with, encode_len_ptr,
        encode_pin, encode_ptr_op, encode_stripe_record,
    },
    writer::{StripeDir, StripeRecord},
};
#[cfg(test)]
use super::{
    format::{ErasureProfile, StripeHeader},
    wal_codec::WalFrame,
};
#[cfg(test)]
use contracts::slab::ShardLoc;
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId, SlabLoc};
use model::{
    ChunkId, Error, Result,
    binary::{BLAKE3_TRAILER_LEN, BinaryWriter, Magic},
    crypto::ct_eq,
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::block_container::RingWal;

const WAL_CHECKPOINT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

enum WalBackend {
    File {
        root: PathBuf,
        wal_path: PathBuf,
        file: File,
        wal_bytes: u64,
    },
    Ring {
        ring: Arc<RingWal>,
        last_seq: u64,
    },
}

struct MetaWalState {
    backend: WalBackend,
    logged_slabs: HashSet<SlabId>,
}

pub(super) struct MetaWal {
    state: Mutex<MetaWalState>,
}

impl MetaWal {
    pub(super) fn open_and_replay(
        root: &Path,
        directory: &StripeDir,
        cas: &CasIndex,
    ) -> Result<(Self, u64)> {
        model::fs::private_dir(root)?;
        let wal_path = root.join("slab_meta.wal");
        let mut max_slab_id = 0u64;
        let mut logged_slabs = HashSet::new();
        let mut replayed_locations: HashMap<SlabId, Arc<SlabLoc>> = HashMap::new();

        stream_wal_frames(&wal_path, &mut replayed_locations, |ops| {
            for op in ops {
                apply_wal_op(op, directory, cas, &mut logged_slabs, &mut max_slab_id);
            }
            Ok(())
        })?;

        let (file, wal_bytes) = open_wal_append(&wal_path)?;
        Ok((
            Self {
                state: Mutex::new(MetaWalState {
                    backend: WalBackend::File {
                        root: root.to_path_buf(),
                        wal_path,
                        file,
                        wal_bytes,
                    },
                    logged_slabs,
                }),
            },
            max_slab_id,
        ))
    }

    pub(super) fn open_and_replay_ring(
        ring: Arc<RingWal>,
        directory: &StripeDir,
        cas: &CasIndex,
    ) -> Result<(Self, u64)> {
        let mut max_slab_id = 0u64;
        let mut logged_slabs = HashSet::new();
        let mut replayed_locations: HashMap<SlabId, Arc<SlabLoc>> = HashMap::new();
        for (_seq, payload) in ring.replay()? {
            let ops = decode_wal_ops(&payload, &mut replayed_locations)?;
            for op in ops {
                apply_wal_op(op, directory, cas, &mut logged_slabs, &mut max_slab_id);
            }
        }
        let last_seq = ring.last_seq();
        Ok((
            Self {
                state: Mutex::new(MetaWalState {
                    backend: WalBackend::Ring { ring, last_seq },
                    logged_slabs,
                }),
            },
            max_slab_id,
        ))
    }

    /// Atomically commit stripes, committed CAS extents, and dedup pins with 1 `sync_data()`.
    pub(super) fn record_stripes_and_commits(
        &self,
        records: &[Arc<StripeRecord>],
        committed: &[(ExtentPtr, u64)],
        pins: &[(ContentId, u64)],
    ) -> Result<()> {
        let count = records.len() + committed.len() + pins.len();
        if count == 0 {
            return Ok(());
        }
        let mut st = self.state.lock();
        let mut w = BinaryWriter::with_capacity(256 + records.len() * 320 + committed.len() * 88);
        let mut seen = std::mem::take(&mut st.logged_slabs);
        let enc_res = encode_frame_with(&mut w, &mut seen, |w, seen| {
            w.write_u32_be(checked_op_count(count)?);
            for rec in records {
                let include_loc = seen.insert(rec.header.slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            for &(ptr, refs) in committed {
                encode_commit_live(w, &ptr, refs)?;
            }
            for &(cid, pin_count) in pins {
                encode_pin(w, cid, pin_count);
            }
            Ok(())
        });
        st.logged_slabs = seen;
        enc_res?;
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Atomically commit CAS dedup pins with 1 `sync_data()`.
    pub(super) fn record_pins(&self, pins: &[(ContentId, u64)]) -> Result<()> {
        if pins.is_empty() {
            return Ok(());
        }
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + pins.len() * 41 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(checked_op_count(pins.len())?);
            for &(cid, count) in pins {
                encode_pin(w, cid, count);
            }
            Ok(())
        })?;
        let mut st = self.state.lock();
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Atomically commit CAS releases with 1 `sync_data()`.
    pub(super) fn record_releases(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        let live_ptrs: Vec<&ExtentPtr> = ptrs.iter().filter(|p| p.codec != Codec::Zero).collect();
        if live_ptrs.is_empty() {
            return Ok(());
        }
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + live_ptrs.len() * 68 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(checked_op_count(live_ptrs.len())?);
            for ptr in &live_ptrs {
                encode_ptr_op(w, OP_RELEASE, ptr)?;
            }
            Ok(())
        })?;
        let mut st = self.state.lock();
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Atomically commit compacted stripes, CAS relocations, and slab retirement with 1 `sync_data()`.
    pub(super) fn record_compaction_commit(
        &self,
        new_stripes: &[Arc<StripeRecord>],
        relocations: &[(ExtentPtr, ExtentPtr)],
        retired_slab: SlabId,
    ) -> Result<()> {
        let count = new_stripes.len() + relocations.len() + 1;
        let mut st = self.state.lock();
        let mut w =
            BinaryWriter::with_capacity(256 + new_stripes.len() * 320 + relocations.len() * 140);
        let mut seen = std::mem::take(&mut st.logged_slabs);
        let enc_res = encode_frame_with(&mut w, &mut seen, |w, seen| {
            w.write_u32_be(checked_op_count(count)?);
            for rec in new_stripes {
                let include_loc = seen.insert(rec.header.slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            for (old_ptr, new_ptr) in relocations {
                w.write_u8(OP_RELOCATED);
                encode_len_ptr(w, old_ptr)?;
                encode_len_ptr(w, new_ptr)?;
            }
            w.write_u8(OP_RETIRE_SLAB);
            w.write_u64_be(retired_slab.0);
            Ok(())
        });
        st.logged_slabs = seen;
        enc_res?;
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Atomically commit healed slab locations/digests/offsets without inflating CAS bytes.
    pub(super) fn record_healed_slab(&self, records: &[Arc<StripeRecord>]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock();
        let mut w = BinaryWriter::with_capacity(256 + records.len() * 320);
        let mut seen = HashSet::with_capacity(1);
        encode_frame_with(&mut w, &mut seen, |w, seen| {
            w.write_u32_be(checked_op_count(records.len())?);
            for rec in records {
                let include_loc = seen.insert(rec.header.slab_id);
                w.write_u8(OP_CHECKPOINT_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            Ok(())
        })?;
        for id in seen {
            st.logged_slabs.insert(id);
        }
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Atomically persist explicit slab retirement triggered by GC or self-healing.
    pub(super) fn record_retire_slab(&self, retired_slab: SlabId) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 16 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            w.write_u8(OP_RETIRE_SLAB);
            w.write_u64_be(retired_slab.0);
            Ok(())
        })?;
        let mut st = self.state.lock();
        write_and_sync(&mut st, w.as_bytes())
    }

    pub(super) fn checkpoint_if_needed(&self, directory: &StripeDir, cas: &CasIndex) -> Result<()> {
        let mut st = self.state.lock();
        let meta_state = &mut *st;
        match &mut meta_state.backend {
            WalBackend::Ring { ring, last_seq } => {
                if ring.used_bytes().saturating_mul(3) < ring.data_capacity() {
                    return Ok(());
                }
                let (new_logged_slabs, snap) = build_ring_snapshot(directory, cas)?;
                ring.checkpoint(*last_seq, snap.as_deref())?;
                *last_seq = ring.last_seq();
                meta_state.logged_slabs = new_logged_slabs;
                Ok(())
            }
            WalBackend::File {
                root,
                wal_path,
                file,
                wal_bytes,
            } => {
                if *wal_bytes <= WAL_CHECKPOINT_THRESHOLD_BYTES {
                    return Ok(());
                }
                let stripes = directory.snapshot_all_stripes();
                let (slab_totals, live_entries) = cas.snapshot_for_checkpoint();

                let wal_tmp = root.join("slab_meta.wal.tmp");
                let mut new_logged_slabs = HashSet::new();
                let mut new_len = 0u64;
                {
                    let mut f = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .open(&wal_tmp)?;
                    let mut w = BinaryWriter::with_capacity(64 * 1024);

                    // Emit checkpoint frames in bounded batches (~64 KiB each) so replay stays bounded.
                    if !stripes.is_empty() {
                        for chunk in stripes.chunks(128) {
                            w.as_mut_vec().clear();
                            encode_frame_with(&mut w, &mut new_logged_slabs, |w, seen| {
                                w.write_u32_be(checked_op_count(chunk.len())?);
                                for rec in chunk {
                                    let include_loc = seen.insert(rec.header.slab_id);
                                    w.write_u8(OP_CHECKPOINT_STRIPE);
                                    encode_stripe_record(w, rec, include_loc)?;
                                }
                                Ok(())
                            })?;
                            f.write_all(w.as_bytes())?;
                            new_len = new_len.saturating_add(w.len() as u64);
                        }
                    }
                    if !slab_totals.is_empty() {
                        w.as_mut_vec().clear();
                        encode_frame_with(&mut w, &mut new_logged_slabs, |w, _| {
                            w.write_u32_be(checked_op_count(slab_totals.len())?);
                            for &(slab_id, total_bytes) in &slab_totals {
                                w.write_u8(OP_REGISTER_SLAB_TOTAL);
                                w.write_u64_be(slab_id.0);
                                w.write_u64_be(total_bytes);
                            }
                            Ok(())
                        })?;
                        f.write_all(w.as_bytes())?;
                        new_len = new_len.saturating_add(w.len() as u64);
                    }
                    for chunk in live_entries.chunks(512) {
                        w.as_mut_vec().clear();
                        encode_frame_with(&mut w, &mut new_logged_slabs, |w, _| {
                            w.write_u32_be(checked_op_count(chunk.len())?);
                            for &(ptr, rc) in chunk {
                                encode_ptr_op(w, OP_RESTORE_LIVE, &ptr)?;
                                w.write_u64_be(rc);
                            }
                            Ok(())
                        })?;
                        f.write_all(w.as_bytes())?;
                        new_len = new_len.saturating_add(w.len() as u64);
                    }
                    f.sync_data()?;
                }

                model::fs::atomic_rename(&wal_tmp, wal_path)?;
                model::fs::sync_dir(root)?;

                let (new_file, actual_len) = open_wal_append(wal_path)?;
                *file = new_file;
                *wal_bytes = actual_len.max(new_len);
                meta_state.logged_slabs = new_logged_slabs;
                Ok(())
            }
        }
    }
}

fn build_ring_snapshot(
    directory: &StripeDir,
    cas: &CasIndex,
) -> Result<(HashSet<SlabId>, Option<Vec<u8>>)> {
    let stripes = directory.snapshot_all_stripes();
    let (slab_totals, live_entries) = cas.snapshot_for_checkpoint();
    let total_ops = stripes.len() + slab_totals.len() + live_entries.len();
    let mut new_logged_slabs = HashSet::new();
    if total_ops == 0 {
        return Ok((new_logged_slabs, None));
    }
    let mut w = BinaryWriter::with_capacity(256 + stripes.len() * 320 + live_entries.len() * 88);
    w.write_u32_be(checked_op_count(total_ops)?);
    for rec in &stripes {
        let include_loc = new_logged_slabs.insert(rec.header.slab_id);
        w.write_u8(OP_CHECKPOINT_STRIPE);
        encode_stripe_record(&mut w, rec, include_loc)?;
    }
    for &(slab_id, total_bytes) in &slab_totals {
        w.write_u8(OP_REGISTER_SLAB_TOTAL);
        w.write_u64_be(slab_id.0);
        w.write_u64_be(total_bytes);
    }
    for &(ptr, rc) in &live_entries {
        encode_ptr_op(&mut w, OP_RESTORE_LIVE, &ptr)?;
        w.write_u64_be(rc);
    }
    Ok((new_logged_slabs, Some(w.into_bytes())))
}

fn apply_wal_op(
    op: WalOp,
    directory: &StripeDir,
    cas: &CasIndex,
    logged_slabs: &mut HashSet<SlabId>,
    max_slab_id: &mut u64,
) {
    match op {
        WalOp::Stripe(record) => {
            let slab_id = record.header.slab_id;
            *max_slab_id = (*max_slab_id).max(slab_id.0);
            logged_slabs.insert(slab_id);
            let payload_bytes = u64::from(record.header.payload_bytes);
            directory.insert(record);
            cas.register_slab_bytes(slab_id, payload_bytes);
        }
        WalOp::CheckpointStripe(record) => {
            let slab_id = record.header.slab_id;
            *max_slab_id = (*max_slab_id).max(slab_id.0);
            logged_slabs.insert(slab_id);
            directory.insert(record);
        }
        WalOp::CommitLive(ptr, refs) => {
            *max_slab_id = (*max_slab_id).max(ptr.slab_id.0);
            let _ = cas.insert_live(ptr, None, refs);
        }
        WalOp::Pin(cid, count) => {
            let _ = cas.pin_n(cid, count);
        }
        WalOp::Release(ptr) => {
            let _ = cas.release(&ptr);
        }
        WalOp::RetireSlab(slab_id) => {
            let _ = directory.remove_slab(slab_id);
            cas.mark_slab_retired(slab_id);
        }
        WalOp::Relocated(old_ptr, new_ptr) => {
            *max_slab_id = (*max_slab_id).max(new_ptr.slab_id.0);
            let _ = cas.commit_relocated(&old_ptr, new_ptr);
        }
        WalOp::RestoreLive(ptr, rc) => {
            *max_slab_id = (*max_slab_id).max(ptr.slab_id.0);
            let _ = cas.restore_live(ptr, rc);
        }
        WalOp::RegisterSlabTotal(slab_id, total_bytes) => {
            *max_slab_id = (*max_slab_id).max(slab_id.0);
            if cas.slab_usage(slab_id).is_none() {
                cas.register_slab_bytes(slab_id, total_bytes);
            }
        }
    }
}

fn open_wal_append(path: &Path) -> Result<(File, u64)> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let len = file.metadata()?.len();
    Ok((file, len))
}

fn write_and_sync(st: &mut MetaWalState, buf: &[u8]) -> Result<()> {
    match &mut st.backend {
        WalBackend::File {
            file, wal_bytes, ..
        } => {
            file.write_all(buf)?;
            file.sync_data()?;
            *wal_bytes = wal_bytes.saturating_add(buf.len() as u64);
            Ok(())
        }
        WalBackend::Ring { ring, last_seq } => {
            let payload = &buf[WAL_HEADER_BYTES..buf.len() - BLAKE3_TRAILER_LEN];
            *last_seq = ring.append_frame(payload)?;
            Ok(())
        }
    }
}

fn stream_wal_frames(
    path: &Path,
    locations: &mut HashMap<SlabId, Arc<SlabLoc>>,
    mut on_ops: impl FnMut(Vec<WalOp>) -> Result<()>,
) -> Result<()> {
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Error::Io(err)),
    };
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut offset = 0u64;
    let mut frame_buf = Vec::new();
    let magic = Magic::SlabMetaWal.as_8();
    let mut truncate_to: Option<u64> = None;

    loop {
        let mut hdr = [0u8; WAL_HEADER_BYTES];
        let mut hdr_read = 0usize;
        while hdr_read < WAL_HEADER_BYTES {
            match reader.read(&mut hdr[hdr_read..]) {
                Ok(0) => break,
                Ok(n) => hdr_read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(Error::Io(err)),
            }
        }
        if hdr_read == 0 {
            break;
        }
        if hdr_read < WAL_HEADER_BYTES {
            let magic_cmp = hdr_read.min(8);
            if hdr[..magic_cmp] != magic[..magic_cmp] {
                return Err(Error::Corruption("invalid MetaWal magic header".into()));
            }
            truncate_to = Some(offset);
            break;
        }
        if hdr[..8] != magic {
            return Err(Error::Corruption("invalid MetaWal magic header".into()));
        }
        let payload_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        if payload_len == 0 || payload_len > MAX_WAL_FRAME_BYTES {
            return Err(Error::Corruption("corrupt MetaWal frame length".into()));
        }
        let frame_len = WAL_HEADER_BYTES + payload_len + BLAKE3_TRAILER_LEN;
        frame_buf.resize(frame_len, 0);
        frame_buf[..WAL_HEADER_BYTES].copy_from_slice(&hdr);
        if reader
            .read_exact(&mut frame_buf[WAL_HEADER_BYTES..])
            .is_err()
        {
            truncate_to = Some(offset);
            break;
        }
        let split = WAL_HEADER_BYTES + payload_len;
        let expected = ChunkId::from_bytes(&frame_buf[..split]);
        if !ct_eq(&frame_buf[split..], &expected.0) {
            if offset + (frame_len as u64) == file_len {
                truncate_to = Some(offset);
                break;
            }
            return Err(Error::Corruption(
                "MetaWal mid-file frame failed BLAKE3 check".into(),
            ));
        }
        let ops = decode_wal_ops(&frame_buf[WAL_HEADER_BYTES..split], locations)?;
        on_ops(ops)?;
        offset += frame_len as u64;
    }

    if let Some(valid_len) = truncate_to {
        let f = reader.into_inner();
        f.set_len(valid_len)?;
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::BaseCodec;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn meta_wal_frame_satisfies_codec_contract() {
        let loc = Arc::new(SlabLoc {
            slab_id: SlabId(7),
            primary_node: "node-1".into(),
            primary_replica: [1; 16],
            shards: vec![ShardLoc {
                index: 0,
                replica: [1; 16],
                node: "node-1".into(),
            }],
        });
        let rec = StripeRecord {
            header: StripeHeader {
                version: StripeHeader::VERSION,
                slab_id: SlabId(7),
                stripe_index: 0,
                logical_offset: 0,
                payload_bytes: 1024,
                padded_stripe_bytes: 4096,
                shard_bytes: 4096,
                profile: ErasureProfile::Single,
            },
            location: Arc::clone(&loc),
            shard_disk_offsets: vec![Some(128)],
            shard_digests: vec![ChunkId::from_bytes(b"shard-0")],
        };
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"wal-ptr"),
            slab_id: SlabId(7),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 1024,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let delta = ExtentPtr {
            content_id: ContentId::from_bytes(b"wal-delta"),
            slab_id: SlabId(7),
            byte_offset: 512,
            stored_len: 64,
            raw_len: 1024,
            codec: Codec::Delta,
            delta_base: ptr.as_base().map(|mut b| {
                b.codec = BaseCodec::Zstd;
                b
            }),
        };
        let sample = WalFrame {
            ops: vec![
                WalOp::Stripe(rec.clone()),
                WalOp::CheckpointStripe(rec),
                WalOp::CommitLive(ptr, 2),
                WalOp::Pin(ptr.content_id, 3),
                WalOp::Release(delta),
                WalOp::Relocated(ptr, delta),
                WalOp::RegisterSlabTotal(SlabId(7), 1024),
                WalOp::RestoreLive(ptr, 4),
                WalOp::RetireSlab(SlabId(7)),
            ],
        };
        assert_codec_contract(&sample, WalFrame::encode, WalFrame::decode);
        assert_rejects_legacy_json(WalFrame::decode);
    }
}
