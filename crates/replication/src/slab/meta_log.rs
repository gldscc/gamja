//! Crash-safe persistent-handle metadata WAL for `SlabDirectory` and `CasIndex` recovery,
//! coalesced `sync_data()` commits, bounded streaming replay, and atomic `16 MiB` compaction.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    format::SlabStripeHeader,
    stripe_writer::{SlabDirectory, SlabStripeRecord},
};
use contracts::slab::{ContentId, ExtentPtr, SlabId, SlabLocation, SlabShardLocation};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{BufReader, IoSlice, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_STRIPE_RECORD_BYTES: usize = 256 * 1024;
const MAX_CAS_OP_BYTES: usize = 4096;
const WAL_CHECKPOINT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

const STRIPE_REC_FULL: u8 = 1;
const STRIPE_REC_COMPACT: u8 = 2;

const CAS_OP_COMMIT_LIVE: u8 = 1;
const CAS_OP_PIN: u8 = 2;
const CAS_OP_RELEASE: u8 = 3;
const CAS_OP_RETIRE_SLAB: u8 = 4;
const CAS_OP_RELOCATED: u8 = 5;
const CAS_OP_RESTORE_LIVE: u8 = 6;
const CAS_OP_REGISTER_SLAB_TOTAL: u8 = 7;
const CAS_OP_COMMIT_LIVE_REFS: u8 = 8;
const CAS_OP_PIN_N: u8 = 9;

enum CasLogOp {
    CommitLive(ExtentPtr, u64),
    Pin(ContentId, u64),
    Release(ExtentPtr),
    RetireSlab(SlabId),
    CommitRelocated(ExtentPtr, ExtentPtr),
    RestoreLive(ExtentPtr, u64),
    RegisterSlabTotal(SlabId, u64),
}

struct MetaLogState {
    stripes_file: File,
    cas_file: File,
    stripes_bytes: u64,
    cas_bytes: u64,
    logged_slabs: HashSet<SlabId>,
}

pub(super) struct SlabMetaLog {
    root: PathBuf,
    stripes_path: PathBuf,
    cas_path: PathBuf,
    state: Mutex<MetaLogState>,
}

impl SlabMetaLog {
    pub(super) fn open_and_replay(
        root: &Path,
        directory: &SlabDirectory,
        cas: &CasIndex,
    ) -> Result<(Self, u64)> {
        model::fs::private_dir(root)?;
        let stripes_path = root.join("slab_stripes.wal");
        let cas_path = root.join("slab_cas.wal");
        let mut max_slab_id = 0u64;
        let mut logged_slabs = HashSet::new();
        let mut replayed_locations: HashMap<SlabId, Arc<SlabLocation>> = HashMap::new();
        let mut has_explicit_totals = false;

        stream_framed_records(&stripes_path, MAX_STRIPE_RECORD_BYTES, |payload| {
            let record = decode_stripe_record(payload, &replayed_locations)?;
            let slab_id = record.header.slab_id;
            max_slab_id = max_slab_id.max(slab_id.0);
            logged_slabs.insert(slab_id);
            replayed_locations
                .entry(slab_id)
                .or_insert_with(|| Arc::clone(&record.location));
            let payload_bytes = u64::from(record.header.payload_bytes);
            directory.record_stripe(record);
            if !has_explicit_totals {
                cas.register_slab_bytes(slab_id, payload_bytes);
            }
            Ok(())
        })?;

        stream_framed_records(&cas_path, MAX_CAS_OP_BYTES, |payload| {
            match decode_cas_op(payload)? {
                CasLogOp::CommitLive(ptr, refs) => {
                    max_slab_id = max_slab_id.max(ptr.slab_id.0);
                    let _ = cas.commit_live_with_refs(ptr, None, refs);
                }
                CasLogOp::Pin(cid, count) => {
                    let _ = cas.lookup_live_and_pin_n(cid, count);
                }
                CasLogOp::Release(ptr) => {
                    let _ = cas.release_extent(&ptr);
                }
                CasLogOp::RetireSlab(slab_id) => {
                    let _ = directory.remove_slab(slab_id);
                    cas.mark_slab_retired(slab_id);
                }
                CasLogOp::CommitRelocated(old_ptr, new_ptr) => {
                    max_slab_id = max_slab_id.max(new_ptr.slab_id.0);
                    let _ = cas.commit_relocated(&old_ptr, new_ptr);
                }
                CasLogOp::RestoreLive(ptr, rc) => {
                    max_slab_id = max_slab_id.max(ptr.slab_id.0);
                    let _ = cas.restore_live(ptr, rc);
                }
                CasLogOp::RegisterSlabTotal(slab_id, total_bytes) => {
                    has_explicit_totals = true;
                    max_slab_id = max_slab_id.max(slab_id.0);
                    if cas.slab_usage(slab_id).is_none() {
                        cas.register_slab_bytes(slab_id, total_bytes);
                    }
                }
            }
            Ok(())
        })?;

        let (stripes_file, stripes_bytes) = open_wal_append(&stripes_path)?;
        let (cas_file, cas_bytes) = open_wal_append(&cas_path)?;

        Ok((
            Self {
                root: root.to_path_buf(),
                stripes_path,
                cas_path,
                state: Mutex::new(MetaLogState {
                    stripes_file,
                    cas_file,
                    stripes_bytes,
                    cas_bytes,
                    logged_slabs,
                }),
            },
            max_slab_id,
        ))
    }

    pub(super) fn record_stripe(&self, record: &SlabStripeRecord) -> Result<()> {
        let mut st = self.state.lock();
        let include_loc = st.logged_slabs.insert(record.header.slab_id);
        let payload = encode_stripe_record(record, include_loc)?;
        let written = write_framed_vectored(&mut st.stripes_file, &payload)?;
        st.stripes_file.sync_data()?;
        st.stripes_bytes = st.stripes_bytes.saturating_add(written as u64);
        Ok(())
    }

    /// Coalesce one stripe frame and all its committed CAS extent records into 1 write + `sync_data()` per WAL.
    pub(super) fn record_stripe_and_commits(
        &self,
        record: &SlabStripeRecord,
        committed: &[(ExtentPtr, u64)],
    ) -> Result<()> {
        let mut st = self.state.lock();
        let include_loc = st.logged_slabs.insert(record.header.slab_id);
        let stripe_payload = encode_stripe_record(record, include_loc)?;
        let written = write_framed_vectored(&mut st.stripes_file, &stripe_payload)?;
        st.stripes_file.sync_data()?;
        st.stripes_bytes = st.stripes_bytes.saturating_add(written as u64);

        if !committed.is_empty() {
            let mut cas_buf = Vec::with_capacity(committed.len() * 88);
            let mut op_buf = Vec::with_capacity(140);
            for &(ptr, refs) in committed {
                encode_commit_live_op(&mut op_buf, &ptr, refs)?;
                append_framed_into(&mut cas_buf, &op_buf)?;
            }
            st.cas_file.write_all(&cas_buf)?;
            st.cas_file.sync_data()?;
            st.cas_bytes = st.cas_bytes.saturating_add(cas_buf.len() as u64);
        }
        Ok(())
    }

    pub(super) fn record_pins(&self, pins: &[(ContentId, u64)]) -> Result<()> {
        if pins.is_empty() {
            return Ok(());
        }
        let mut cas_buf = Vec::with_capacity(pins.len() * 52);
        let mut op_buf = Vec::with_capacity(42);
        for &(cid, count) in pins {
            op_buf.clear();
            if count <= 1 {
                op_buf.push(CAS_OP_PIN);
                op_buf.extend_from_slice(&cid.0);
            } else {
                op_buf.push(CAS_OP_PIN_N);
                op_buf.extend_from_slice(&cid.0);
                op_buf.extend_from_slice(&count.to_be_bytes());
            }
            append_framed_into(&mut cas_buf, &op_buf)?;
        }
        self.write_cas_buffer(&cas_buf)
    }

    pub(super) fn record_release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut op_buf = Vec::with_capacity(128);
        encode_ptr_op(&mut op_buf, CAS_OP_RELEASE, ptr)?;
        let mut cas_buf = Vec::with_capacity(8 + op_buf.len());
        append_framed_into(&mut cas_buf, &op_buf)?;
        self.write_cas_buffer(&cas_buf)
    }

    pub(super) fn record_retire_slab(&self, slab_id: SlabId) -> Result<()> {
        let mut op_buf = Vec::with_capacity(9);
        op_buf.push(CAS_OP_RETIRE_SLAB);
        op_buf.extend_from_slice(&slab_id.0.to_be_bytes());
        let mut cas_buf = Vec::with_capacity(17);
        append_framed_into(&mut cas_buf, &op_buf)?;
        self.write_cas_buffer(&cas_buf)
    }

    pub(super) fn record_relocated_batch(
        &self,
        relocations: &[(ExtentPtr, ExtentPtr)],
    ) -> Result<()> {
        if relocations.is_empty() {
            return Ok(());
        }
        let mut cas_buf = Vec::with_capacity(relocations.len() * 160);
        let mut op_buf = Vec::with_capacity(256);
        for (old_ptr, new_ptr) in relocations {
            op_buf.clear();
            op_buf.push(CAS_OP_RELOCATED);
            let mut w = BinaryWriter::with_capacity(256);
            w.write_u8(CAS_OP_RELOCATED);
            let old_enc = old_ptr.encode()?;
            let new_enc = new_ptr.encode()?;
            w.write_bytes_u16(&old_enc, MAX_CAS_OP_BYTES, "old_ptr", Endian::Big)?;
            w.write_bytes_u16(&new_enc, MAX_CAS_OP_BYTES, "new_ptr", Endian::Big)?;
            append_framed_into(&mut cas_buf, w.as_bytes())?;
        }
        self.write_cas_buffer(&cas_buf)
    }

    pub(super) fn checkpoint_if_needed(
        &self,
        directory: &SlabDirectory,
        cas: &CasIndex,
    ) -> Result<()> {
        let mut st = self.state.lock();
        if st.stripes_bytes <= WAL_CHECKPOINT_THRESHOLD_BYTES
            && st.cas_bytes <= WAL_CHECKPOINT_THRESHOLD_BYTES
        {
            return Ok(());
        }
        let stripes = directory.snapshot_all_stripes();
        let (slab_totals, live_entries) = cas.snapshot_for_checkpoint();

        let stripes_tmp = self.root.join("slab_stripes.wal.tmp");
        let cas_tmp = self.root.join("slab_cas.wal.tmp");
        let mut new_logged_slabs = HashSet::new();

        let mut stripes_len = 0u64;
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&stripes_tmp)?;
            let mut buf = Vec::with_capacity(64 * 1024);
            for rec in &stripes {
                let include_loc = new_logged_slabs.insert(rec.header.slab_id);
                let payload = encode_stripe_record(rec, include_loc)?;
                append_framed_into(&mut buf, &payload)?;
                if buf.len() >= 64 * 1024 {
                    f.write_all(&buf)?;
                    stripes_len = stripes_len.saturating_add(buf.len() as u64);
                    buf.clear();
                }
            }
            if !buf.is_empty() {
                f.write_all(&buf)?;
                stripes_len = stripes_len.saturating_add(buf.len() as u64);
            }
            f.sync_data()?;
        }

        let mut cas_len = 0u64;
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&cas_tmp)?;
            let mut buf = Vec::with_capacity(64 * 1024);
            let mut op_buf = Vec::with_capacity(140);
            for (slab_id, total_bytes) in &slab_totals {
                op_buf.clear();
                op_buf.push(CAS_OP_REGISTER_SLAB_TOTAL);
                op_buf.extend_from_slice(&slab_id.0.to_be_bytes());
                op_buf.extend_from_slice(&total_bytes.to_be_bytes());
                append_framed_into(&mut buf, &op_buf)?;
            }
            for (ptr, rc) in &live_entries {
                encode_restore_live_op(&mut op_buf, ptr, *rc)?;
                append_framed_into(&mut buf, &op_buf)?;
                if buf.len() >= 64 * 1024 {
                    f.write_all(&buf)?;
                    cas_len = cas_len.saturating_add(buf.len() as u64);
                    buf.clear();
                }
            }
            if !buf.is_empty() {
                f.write_all(&buf)?;
                cas_len = cas_len.saturating_add(buf.len() as u64);
            }
            f.sync_data()?;
        }

        model::fs::atomic_rename(&stripes_tmp, &self.stripes_path)?;
        model::fs::atomic_rename(&cas_tmp, &self.cas_path)?;
        model::fs::sync_dir(&self.root)?;

        let (new_stripes_file, actual_stripes_len) = open_wal_append(&self.stripes_path)?;
        let (new_cas_file, actual_cas_len) = open_wal_append(&self.cas_path)?;
        st.stripes_file = new_stripes_file;
        st.cas_file = new_cas_file;
        st.stripes_bytes = actual_stripes_len.max(stripes_len);
        st.cas_bytes = actual_cas_len.max(cas_len);
        st.logged_slabs = new_logged_slabs;
        Ok(())
    }

    fn write_cas_buffer(&self, buf: &[u8]) -> Result<()> {
        let mut st = self.state.lock();
        st.cas_file.write_all(buf)?;
        st.cas_file.sync_data()?;
        st.cas_bytes = st.cas_bytes.saturating_add(buf.len() as u64);
        Ok(())
    }
}

fn open_wal_append(path: &Path) -> Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let len = file.metadata()?.len();
    Ok((file, len))
}

fn write_framed_vectored(file: &mut File, payload: &[u8]) -> Result<usize> {
    let len = u32::try_from(payload.len())
        .map_err(|_| Error::InvalidArgument("slab meta record exceeds u32".into()))?;
    let len_bytes = len.to_be_bytes();
    let tag = ChunkId::from_bytes(payload);
    let mut slices = [
        IoSlice::new(&len_bytes),
        IoSlice::new(payload),
        IoSlice::new(&tag.0[..4]),
    ];
    model::fs::write_all_vectored(file, &mut slices)?;
    Ok(8 + payload.len())
}

fn append_framed_into(out: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| Error::InvalidArgument("slab meta record exceeds u32".into()))?;
    let tag = ChunkId::from_bytes(payload);
    out.reserve(8 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&tag.0[..4]);
    Ok(())
}

fn encode_ptr_op(out: &mut Vec<u8>, tag: u8, ptr: &ExtentPtr) -> Result<()> {
    out.clear();
    out.push(tag);
    let len_pos = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    let encoded_len = ptr.encode_into(out)?;
    let len_u16 = model::binary::checked_u16_len(encoded_len, "cas_ptr")?;
    out[len_pos..len_pos + 2].copy_from_slice(&len_u16.to_be_bytes());
    Ok(())
}

fn encode_commit_live_op(out: &mut Vec<u8>, ptr: &ExtentPtr, refs: u64) -> Result<()> {
    if refs <= 1 {
        encode_ptr_op(out, CAS_OP_COMMIT_LIVE, ptr)
    } else {
        encode_ptr_op(out, CAS_OP_COMMIT_LIVE_REFS, ptr)?;
        out.extend_from_slice(&refs.to_be_bytes());
        Ok(())
    }
}

fn encode_restore_live_op(out: &mut Vec<u8>, ptr: &ExtentPtr, rc: u64) -> Result<()> {
    encode_ptr_op(out, CAS_OP_RESTORE_LIVE, ptr)?;
    out.extend_from_slice(&rc.to_be_bytes());
    Ok(())
}

fn stream_framed_records(
    path: &Path,
    max_len: usize,
    mut on_record: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Error::Io(err)),
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut len_buf = [0u8; 4];
    let mut frame_buf = Vec::new();
    loop {
        match read_exact_or_eof(&mut reader, &mut len_buf)? {
            ReadFrameHeader::Eof | ReadFrameHeader::Truncated => break,
            ReadFrameHeader::Full => {}
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > max_len {
            return Err(Error::Corruption(
                "corrupt slab metadata record length".into(),
            ));
        }
        frame_buf.resize(len + 4, 0);
        if reader.read_exact(&mut frame_buf).is_err() {
            // Incomplete tail frame after crash is ignored safely.
            break;
        }
        let (payload, tag) = frame_buf.split_at(len);
        let expected = ChunkId::from_bytes(payload);
        if !model::crypto::ct_eq(tag, &expected.0[..4]) {
            break;
        }
        on_record(payload)?;
    }
    Ok(())
}

enum ReadFrameHeader {
    Eof,
    Truncated,
    Full,
}

fn read_exact_or_eof(reader: &mut impl Read, buf: &mut [u8; 4]) -> Result<ReadFrameHeader> {
    let mut read = 0usize;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) => {
                return Ok(if read == 0 {
                    ReadFrameHeader::Eof
                } else {
                    ReadFrameHeader::Truncated
                });
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(Error::Io(err)),
        }
    }
    Ok(ReadFrameHeader::Full)
}

fn encode_stripe_record(rec: &SlabStripeRecord, include_location: bool) -> Result<Vec<u8>> {
    let mut w = BinaryWriter::with_capacity(256);
    w.write_u8(if include_location {
        STRIPE_REC_FULL
    } else {
        STRIPE_REC_COMPACT
    });
    let hdr = rec.header.encode()?;
    w.write_bytes_u16(&hdr, 1024, "stripe_hdr", Endian::Big)?;
    if include_location {
        w.write_str_u16(
            &rec.location.primary_shard_0_node,
            256,
            "shard_0_node",
            Endian::Big,
        )?;
        w.write_bytes(&rec.location.primary_shard_0_replica);
    }
    w.write_u8(
        u8::try_from(rec.location.shards.len())
            .map_err(|_| Error::InvalidArgument("shard count exceeds u8".into()))?,
    );
    for (idx, shard) in rec.location.shards.iter().enumerate() {
        if include_location {
            w.write_u8(shard.shard_index);
            w.write_bytes(&shard.replica_id);
            w.write_str_u16(&shard.node_id, 256, "shard_node", Endian::Big)?;
        }
        match rec.shard_disk_offsets.get(idx).copied().flatten() {
            Some(off) => {
                w.write_u8(1);
                w.write_u64_be(off);
            }
            None => w.write_u8(0),
        }
        let digest = rec
            .shard_digests
            .get(idx)
            .ok_or_else(|| Error::Corruption("missing shard digest".into()))?;
        w.write_bytes(digest);
    }
    Ok(w.into_bytes())
}

fn decode_stripe_record(
    bytes: &[u8],
    locations: &HashMap<SlabId, Arc<SlabLocation>>,
) -> Result<SlabStripeRecord> {
    let mut r = BinaryReader::new(bytes, "SlabStripeRecord");
    let kind = r.read_u8()?;
    let include_location = match kind {
        STRIPE_REC_FULL => true,
        STRIPE_REC_COMPACT => false,
        _ => {
            return Err(Error::Corruption(
                "unknown SlabStripeRecord encoding kind".into(),
            ));
        }
    };
    let hdr_bytes = r.read_bytes_u16(1024, "stripe_hdr", Endian::Big)?;
    let header = SlabStripeHeader::decode(hdr_bytes)?;
    let existing_loc = if !include_location {
        Some(Arc::clone(locations.get(&header.slab_id).ok_or_else(
            || Error::Corruption("compact SlabStripeRecord missing prior SlabLocation".into()),
        )?))
    } else {
        None
    };

    let (primary_shard_0_node, primary_shard_0_replica) = if include_location {
        let node = r.read_str_u16(256, "shard_0_node", Endian::Big)?.to_owned();
        let rep = r.read_bytes::<16>()?;
        (node, rep)
    } else {
        (String::new(), [0u8; 16])
    };
    let shard_count = usize::from(r.read_u8()?);
    let mut shards = Vec::with_capacity(if include_location { shard_count } else { 0 });
    let mut shard_disk_offsets = Vec::with_capacity(shard_count);
    let mut shard_digests = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        if include_location {
            let shard_index = r.read_u8()?;
            let replica_id = r.read_bytes::<16>()?;
            let node_id = r.read_str_u16(256, "shard_node", Endian::Big)?.to_owned();
            shards.push(SlabShardLocation {
                shard_index,
                replica_id,
                node_id,
            });
        }
        let disk_off = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_u64_be()?),
            _ => {
                return Err(Error::Corruption(
                    "invalid shard offset presence flag".into(),
                ));
            }
        };
        let digest = r.read_bytes::<32>()?;
        shard_disk_offsets.push(disk_off);
        shard_digests.push(digest);
    }
    r.finish()?;
    let location = match existing_loc {
        Some(loc) => loc,
        None => Arc::new(SlabLocation {
            slab_id: header.slab_id,
            primary_shard_0_node,
            primary_shard_0_replica,
            shards,
        }),
    };
    Ok(SlabStripeRecord {
        header,
        location,
        shard_disk_offsets,
        shard_digests,
    })
}

fn read_ptr(r: &mut BinaryReader<'_>, label: &'static str) -> Result<ExtentPtr> {
    ExtentPtr::decode(r.read_bytes_u16(MAX_CAS_OP_BYTES, label, Endian::Big)?)
}

fn decode_cas_op(bytes: &[u8]) -> Result<CasLogOp> {
    let mut r = BinaryReader::new(bytes, "CasLogOp");
    let op = match r.read_u8()? {
        CAS_OP_COMMIT_LIVE => CasLogOp::CommitLive(read_ptr(&mut r, "cas_ptr")?, 1),
        CAS_OP_COMMIT_LIVE_REFS => {
            CasLogOp::CommitLive(read_ptr(&mut r, "cas_ptr")?, r.read_u64_be()?)
        }
        CAS_OP_PIN => CasLogOp::Pin(ContentId(r.read_bytes::<32>()?), 1),
        CAS_OP_PIN_N => CasLogOp::Pin(ContentId(r.read_bytes::<32>()?), r.read_u64_be()?),
        CAS_OP_RELEASE => CasLogOp::Release(read_ptr(&mut r, "cas_ptr")?),
        CAS_OP_RETIRE_SLAB => CasLogOp::RetireSlab(SlabId(r.read_u64_be()?)),
        CAS_OP_RELOCATED => {
            CasLogOp::CommitRelocated(read_ptr(&mut r, "old_ptr")?, read_ptr(&mut r, "new_ptr")?)
        }
        CAS_OP_RESTORE_LIVE => {
            CasLogOp::RestoreLive(read_ptr(&mut r, "cas_ptr")?, r.read_u64_be()?)
        }
        CAS_OP_REGISTER_SLAB_TOTAL => {
            CasLogOp::RegisterSlabTotal(SlabId(r.read_u64_be()?), r.read_u64_be()?)
        }
        _ => return Err(Error::Corruption("unknown CasLogOp tag".into())),
    };
    r.finish()?;
    Ok(op)
}
