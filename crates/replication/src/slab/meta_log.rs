//! Crash-safe append-only metadata WAL for `SlabDirectory` and `CasIndex` recovery across restarts.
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
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_STRIPE_RECORD_BYTES: usize = 256 * 1024;
const MAX_CAS_OP_BYTES: usize = 4096;

enum CasLogOp {
    CommitLive(ExtentPtr),
    Pin(ContentId),
    Release(ExtentPtr),
    RetireSlab(SlabId),
    CommitRelocated(ExtentPtr, ExtentPtr),
}

pub(super) struct SlabMetaLog {
    stripes_path: PathBuf,
    cas_path: PathBuf,
    lock: Mutex<()>,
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

        for payload in read_framed_records(&stripes_path, MAX_STRIPE_RECORD_BYTES)? {
            let record = decode_stripe_record(&payload)?;
            max_slab_id = max_slab_id.max(record.header.slab_id.0);
            let slab_id = record.header.slab_id;
            let payload_bytes = u64::from(record.header.payload_bytes);
            directory.record_stripe(record);
            cas.register_slab_bytes(slab_id, payload_bytes);
        }

        for payload in read_framed_records(&cas_path, MAX_CAS_OP_BYTES)? {
            match decode_cas_op(&payload)? {
                CasLogOp::CommitLive(ptr) => {
                    max_slab_id = max_slab_id.max(ptr.slab_id.0);
                    let _ = cas.commit_live(ptr, None);
                }
                CasLogOp::Pin(cid) => {
                    let _ = cas.lookup_live_and_pin(cid);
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
            }
        }

        Ok((
            Self {
                stripes_path,
                cas_path,
                lock: Mutex::new(()),
            },
            max_slab_id,
        ))
    }

    pub(super) fn record_stripe(&self, record: &SlabStripeRecord) -> Result<()> {
        let payload = encode_stripe_record(record)?;
        self.append_record(&self.stripes_path, &payload)
    }

    pub(super) fn record_commit_live(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(128);
        w.write_u8(1);
        let encoded = ptr.encode()?;
        w.write_bytes_u16(&encoded, MAX_CAS_OP_BYTES, "cas_ptr", Endian::Big)?;
        self.append_record(&self.cas_path, w.as_bytes())
    }

    pub(super) fn record_pin(&self, cid: ContentId) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(33);
        w.write_u8(2);
        w.write_bytes(&cid.0);
        self.append_record(&self.cas_path, w.as_bytes())
    }

    pub(super) fn record_release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(128);
        w.write_u8(3);
        let encoded = ptr.encode()?;
        w.write_bytes_u16(&encoded, MAX_CAS_OP_BYTES, "cas_ptr", Endian::Big)?;
        self.append_record(&self.cas_path, w.as_bytes())
    }

    pub(super) fn record_retire_slab(&self, slab_id: SlabId) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(9);
        w.write_u8(4);
        w.write_u64_be(slab_id.0);
        self.append_record(&self.cas_path, w.as_bytes())
    }

    pub(super) fn record_relocated(&self, old_ptr: &ExtentPtr, new_ptr: &ExtentPtr) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(256);
        w.write_u8(5);
        w.write_bytes_u16(&old_ptr.encode()?, MAX_CAS_OP_BYTES, "old_ptr", Endian::Big)?;
        w.write_bytes_u16(&new_ptr.encode()?, MAX_CAS_OP_BYTES, "new_ptr", Endian::Big)?;
        self.append_record(&self.cas_path, w.as_bytes())
    }

    fn append_record(&self, path: &Path, payload: &[u8]) -> Result<()> {
        let len = u32::try_from(payload.len())
            .map_err(|_| Error::InvalidArgument("slab meta record exceeds u32".into()))?;
        let tag = ChunkId::from_bytes(payload);
        let _guard = self.lock.lock();
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&len.to_be_bytes())?;
        file.write_all(payload)?;
        file.write_all(&tag.0[..4])?;
        file.flush()?;
        Ok(())
    }
}

fn read_framed_records(path: &Path, max_len: usize) -> Result<Vec<Vec<u8>>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(Error::Io(err)),
    };
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 4 <= all.len() {
        let len = u32::from_be_bytes([all[pos], all[pos + 1], all[pos + 2], all[pos + 3]]) as usize;
        if len == 0 || len > max_len {
            return Err(Error::Corruption(
                "corrupt slab metadata record length".into(),
            ));
        }
        let end = pos + 4 + len;
        if end + 4 > all.len() {
            // Incomplete tail frame after crash is ignored safely.
            break;
        }
        let payload = &all[pos + 4..end];
        let tag = &all[end..end + 4];
        let expected = ChunkId::from_bytes(payload);
        if !model::crypto::ct_eq(tag, &expected.0[..4]) {
            break;
        }
        out.push(payload.to_vec());
        pos = end + 4;
    }
    Ok(out)
}

fn encode_stripe_record(rec: &SlabStripeRecord) -> Result<Vec<u8>> {
    let mut w = BinaryWriter::with_capacity(256);
    let hdr = rec.header.encode()?;
    w.write_bytes_u16(&hdr, 1024, "stripe_hdr", Endian::Big)?;
    w.write_str_u16(
        &rec.location.primary_shard_0_node,
        256,
        "shard_0_node",
        Endian::Big,
    )?;
    w.write_bytes(&rec.location.primary_shard_0_replica);
    w.write_u8(
        u8::try_from(rec.location.shards.len())
            .map_err(|_| Error::InvalidArgument("shard count exceeds u8".into()))?,
    );
    for (idx, shard) in rec.location.shards.iter().enumerate() {
        w.write_u8(shard.shard_index);
        w.write_bytes(&shard.replica_id);
        w.write_str_u16(&shard.node_id, 256, "shard_node", Endian::Big)?;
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

fn decode_stripe_record(bytes: &[u8]) -> Result<SlabStripeRecord> {
    let mut r = BinaryReader::new(bytes, "SlabStripeRecord");
    let hdr_bytes = r.read_bytes_u16(1024, "stripe_hdr", Endian::Big)?;
    let header = SlabStripeHeader::decode(hdr_bytes)?;
    let primary_shard_0_node = r.read_str_u16(256, "shard_0_node", Endian::Big)?.to_owned();
    let primary_shard_0_replica = r.read_bytes::<16>()?;
    let shard_count = usize::from(r.read_u8()?);
    let mut shards = Vec::with_capacity(shard_count);
    let mut shard_disk_offsets = Vec::with_capacity(shard_count);
    let mut shard_digests = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let shard_index = r.read_u8()?;
        let replica_id = r.read_bytes::<16>()?;
        let node_id = r.read_str_u16(256, "shard_node", Endian::Big)?.to_owned();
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
        shards.push(SlabShardLocation {
            shard_index,
            replica_id,
            node_id,
        });
        shard_disk_offsets.push(disk_off);
        shard_digests.push(digest);
    }
    r.finish()?;
    Ok(SlabStripeRecord {
        header,
        location: SlabLocation {
            slab_id: header.slab_id,
            primary_shard_0_node,
            primary_shard_0_replica,
            shards,
        },
        shard_disk_offsets,
        shard_digests,
    })
}

fn decode_cas_op(bytes: &[u8]) -> Result<CasLogOp> {
    let mut r = BinaryReader::new(bytes, "CasLogOp");
    let tag = r.read_u8()?;
    let op = match tag {
        1 => CasLogOp::CommitLive(ExtentPtr::decode(r.read_bytes_u16(
            MAX_CAS_OP_BYTES,
            "cas_ptr",
            Endian::Big,
        )?)?),
        2 => CasLogOp::Pin(ContentId(r.read_bytes::<32>()?)),
        3 => CasLogOp::Release(ExtentPtr::decode(r.read_bytes_u16(
            MAX_CAS_OP_BYTES,
            "cas_ptr",
            Endian::Big,
        )?)?),
        4 => CasLogOp::RetireSlab(SlabId(r.read_u64_be()?)),
        5 => {
            let old_ptr =
                ExtentPtr::decode(r.read_bytes_u16(MAX_CAS_OP_BYTES, "old_ptr", Endian::Big)?)?;
            let new_ptr =
                ExtentPtr::decode(r.read_bytes_u16(MAX_CAS_OP_BYTES, "new_ptr", Endian::Big)?)?;
            CasLogOp::CommitRelocated(old_ptr, new_ptr)
        }
        _ => return Err(Error::Corruption("unknown CasLogOp tag".into())),
    };
    r.finish()?;
    Ok(op)
}
