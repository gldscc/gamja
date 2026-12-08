//! Crash-safe embedded `RingLane::MetaWal` (`Magic::SlabMetaWal`) for [`StripeDir`] and
//! [`CasIndex`] recovery, single-`sync_data()` atomic batch commits, and automatic `> 50%`
//! high-watermark checkpointing into `volume::Store` with bounded `logged_slabs` compaction.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    wal_codec::{
        OP_CHECKPOINT_STRIPE, OP_REGISTER_SLAB_TOTAL, OP_RELEASE, OP_RELEASE_TOKEN, OP_RELOCATED,
        OP_RESTORE_LIVE, OP_RETIRE_SLAB, OP_STRIPE, WAL_HEADER_BYTES, WalOp, checked_op_count,
        decode_wal_ops, encode_commit_live, encode_frame_with, encode_idempotent_releases_frame,
        encode_len_ptr, encode_pin, encode_ptr_op, encode_stripe_record,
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
    ChunkId, Error, ErrorKind, Result,
    binary::{
        BLAKE3_TRAILER_LEN, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame,
    },
    crypto::ct_eq_32,
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use volume::{KvOp, Store, block_container::RingWal};

const CKPT_HEAD_KEY: &[u8] = b"\x80slab/meta-ckpt/v1/head";
const CKPT_CHUNK_PREFIX: &[u8] = b"\x80slab/meta-ckpt/v1/chunk/";
const CKPT_CHUNK_MAX_BYTES: usize = 48 * 1024;
const CKPT_HEAD_VERSION: u16 = 1;
const CKPT_HEAD_BODY_BYTES: usize = 8 + 4 + 8 + 32;
const CKPT_STORE_WAIT: Duration = Duration::ZERO;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetaCheckpointHead {
    checkpoint_seq: u64,
    chunk_count: u32,
    total_bytes: u64,
    payload_digest: [u8; 32],
}

impl MetaCheckpointHead {
    fn encode(&self) -> Result<Vec<u8>> {
        seal_versioned_frame(
            Magic::SlabMetaWal.as_bytes(),
            CKPT_HEAD_VERSION,
            Endian::Big,
            CKPT_HEAD_BODY_BYTES,
            |w| {
                w.write_u64_be(self.checkpoint_seq);
                w.write_u32_be(self.chunk_count);
                w.write_u64_be(self.total_bytes);
                w.write_bytes(&self.payload_digest);
                Ok(())
            },
        )
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = open_sealed_frame(
            bytes,
            Magic::SlabMetaWal.as_bytes(),
            CKPT_HEAD_VERSION,
            Endian::Big,
            "MetaCheckpointHead",
        )?;
        let checkpoint_seq = r.read_u64_be()?;
        let chunk_count = r.read_u32_be()?;
        let total_bytes = r.read_u64_be()?;
        let payload_digest = r.read_bytes::<32>()?;
        r.finish()?;
        if (chunk_count == 0) != (total_bytes == 0) {
            return Err(Error::Corruption(
                "inconsistent MetaCheckpointHead chunk_count and total_bytes".into(),
            ));
        }
        Ok(Self {
            checkpoint_seq,
            chunk_count,
            total_bytes,
            payload_digest,
        })
    }
}

fn ckpt_chunk_key(index: u32) -> [u8; CKPT_CHUNK_PREFIX.len() + 4] {
    let mut key = [0u8; CKPT_CHUNK_PREFIX.len() + 4];
    key[..CKPT_CHUNK_PREFIX.len()].copy_from_slice(CKPT_CHUNK_PREFIX);
    key[CKPT_CHUNK_PREFIX.len()..].copy_from_slice(&index.to_be_bytes());
    key
}

struct MetaWalState {
    ring: Arc<RingWal>,
    last_seq: u64,
    logged_slabs: HashSet<SlabId>,
    ckpt_chunks: u32,
}

pub(super) struct MetaWal {
    state: Mutex<MetaWalState>,
}

impl MetaWal {
    pub(super) fn open_and_replay_ring(
        ring: Arc<RingWal>,
        volume_store: Option<&Store>,
        directory: &StripeDir,
        cas: &CasIndex,
    ) -> Result<(Self, u64)> {
        let mut max_slab_id = 0u64;
        let mut logged_slabs = HashSet::new();
        let mut replayed_locations: HashMap<SlabId, Arc<SlabLoc>> = HashMap::new();
        let mut ckpt_seq = 0u64;
        let mut ckpt_chunks = 0u32;

        if let Some(store) = volume_store
            && let Some((head, payload)) = load_store_checkpoint(store)?
        {
            ckpt_seq = head.checkpoint_seq;
            ckpt_chunks = head.chunk_count;
            if let Some(bytes) = payload {
                let ops = decode_wal_ops(&bytes, &mut replayed_locations)?;
                for op in ops {
                    apply_wal_op(op, directory, cas, &mut logged_slabs, &mut max_slab_id);
                }
            }
        }

        for (seq, payload) in ring.replay()? {
            if seq <= ckpt_seq {
                continue;
            }
            let ops = decode_wal_ops(&payload, &mut replayed_locations)?;
            for op in ops {
                apply_wal_op(op, directory, cas, &mut logged_slabs, &mut max_slab_id);
            }
        }

        // Complete any tail advance interrupted after persisting a volume_store checkpoint.
        if ckpt_seq > ring.checkpoint_seq() && ckpt_seq <= ring.last_seq() {
            ring.checkpoint(ckpt_seq, None)?;
        }

        let last_seq = ring.last_seq();
        Ok((
            Self {
                state: Mutex::new(MetaWalState {
                    ring,
                    last_seq,
                    logged_slabs,
                    ckpt_chunks,
                }),
            },
            max_slab_id,
        ))
    }

    pub(super) fn used_bytes(&self) -> u64 {
        self.state.lock().ring.used_bytes()
    }

    pub(super) fn capacity_bytes(&self) -> u64 {
        self.state.lock().ring.data_capacity()
    }

    pub(super) fn checkpoint_seq(&self) -> u64 {
        self.state.lock().ring.checkpoint_seq()
    }

    pub(super) fn logged_slab_count(&self) -> usize {
        self.state.lock().logged_slabs.len()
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

    /// Atomically applies replay-safe idempotent releases under the canonical lock order
    /// (`wal.state` -> `cas.release_tokens`), matching `checkpoint_if_needed` so concurrent
    /// WAL checkpoints and idempotent releases can never deadlock or observe torn state.
    pub(super) fn apply_idempotent_releases(
        &self,
        cas: &CasIndex,
        items: &[([u8; 32], ExtentPtr)],
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock();
        let mut applied = cas.release_tokens.lock();
        let mut batch_seen = HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if !applied.contains(&token) && batch_seen.insert(token) {
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(());
        }
        let frame = encode_idempotent_releases_frame(&to_apply)?;
        // Sync WAL before mutating CAS so a WAL error leaves CAS untouched for retry.
        write_and_sync(&mut st, &frame)?;
        let ptrs: Vec<ExtentPtr> = to_apply.iter().map(|(_, p)| *p).collect();
        cas.release_batch(&ptrs)?;
        for (token, _) in to_apply {
            applied.insert(token);
        }
        Ok(())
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
        seen.remove(&retired_slab);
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
        st.logged_slabs.remove(&retired_slab);
        write_and_sync(&mut st, w.as_bytes())
    }

    /// Proactively checkpoint `StripeDir` + `CasIndex` whenever `RingLane::MetaWal` occupancy
    /// exceeds `50%`, advancing the ring tail and compacting `logged_slabs` to live slabs only.
    pub(super) fn checkpoint_if_needed(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        if st.ring.used_bytes().saturating_mul(2) <= st.ring.data_capacity() {
            return Ok(());
        }
        let (new_logged_slabs, snap) = build_ring_snapshot(directory, cas)?;
        if let Some(store) = volume_store {
            match persist_store_checkpoint(store, st.last_seq, snap.as_deref(), st.ckpt_chunks) {
                Ok(new_chunks) => {
                    st.ring.checkpoint(st.last_seq, None)?;
                    st.last_seq = st.ring.last_seq();
                    st.logged_slabs = new_logged_slabs;
                    st.ckpt_chunks = new_chunks;
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::ResourceExhausted => {
                    // Caller may hold a re-entrant CoW transaction on `volume_store`; fall back
                    // cleanly to embedded ring snapshot compaction without blocking or deadlocking.
                }
                Err(err) => return Err(err),
            }
        }
        st.ring.checkpoint(st.last_seq, snap.as_deref())?;
        st.last_seq = st.ring.last_seq();
        st.logged_slabs = new_logged_slabs;
        Ok(())
    }
}

fn persist_store_checkpoint(
    store: &Store,
    checkpoint_seq: u64,
    snapshot: Option<&[u8]>,
    prev_chunks: u32,
) -> Result<u32> {
    let bytes = snapshot.unwrap_or(&[]);
    let chunks: Vec<&[u8]> = if bytes.is_empty() {
        Vec::new()
    } else {
        bytes.chunks(CKPT_CHUNK_MAX_BYTES).collect()
    };
    let chunk_count = u32::try_from(chunks.len())
        .map_err(|_| Error::InvalidArgument("MetaWal checkpoint chunk count exceeds u32".into()))?;
    let payload_digest = if bytes.is_empty() {
        [0u8; 32]
    } else {
        ChunkId::from_bytes(bytes).0
    };
    let head = MetaCheckpointHead {
        checkpoint_seq,
        chunk_count,
        total_bytes: bytes.len() as u64,
        payload_digest,
    };
    let head_bytes = head.encode()?;
    let chunk_keys: Vec<[u8; CKPT_CHUNK_PREFIX.len() + 4]> =
        (0..chunk_count).map(ckpt_chunk_key).collect();
    let delete_keys: Vec<[u8; CKPT_CHUNK_PREFIX.len() + 4]> =
        (chunk_count..prev_chunks).map(ckpt_chunk_key).collect();

    let mut ops: Vec<KvOp<'_>> = Vec::with_capacity(1 + chunk_keys.len() + delete_keys.len());
    ops.push(KvOp::Put(CKPT_HEAD_KEY, &head_bytes));
    for (key, chunk) in chunk_keys.iter().zip(chunks.iter()) {
        ops.push(KvOp::Put(key, chunk));
    }
    for key in &delete_keys {
        ops.push(KvOp::Delete(key));
    }
    store.commit_kv_ops(&ops, CKPT_STORE_WAIT)?;
    Ok(chunk_count)
}

fn load_store_checkpoint(store: &Store) -> Result<Option<(MetaCheckpointHead, Option<Vec<u8>>)>> {
    let snap = store.snapshot()?;
    let Some(head_raw) = snap.get(CKPT_HEAD_KEY)? else {
        return Ok(None);
    };
    let head = MetaCheckpointHead::decode(head_raw.as_ref())?;
    if head.chunk_count == 0 {
        return Ok(Some((head, None)));
    }
    let total = usize::try_from(head.total_bytes)
        .map_err(|_| Error::Corruption("MetaWal checkpoint total_bytes exceeds usize".into()))?;
    let mut payload = Vec::with_capacity(total);
    for idx in 0..head.chunk_count {
        let key = ckpt_chunk_key(idx);
        let chunk = snap.get(&key)?.ok_or_else(|| {
            Error::Corruption("missing MetaWal checkpoint chunk in volume_store".into())
        })?;
        payload.extend_from_slice(chunk.as_ref());
    }
    if payload.len() as u64 != head.total_bytes {
        return Err(Error::Corruption(
            "MetaWal checkpoint payload length disagrees with header".into(),
        ));
    }
    let actual = ChunkId::from_bytes(&payload).0;
    if !ct_eq_32(&actual, &head.payload_digest) {
        return Err(Error::Corruption(
            "MetaWal checkpoint payload failed BLAKE3 integrity check".into(),
        ));
    }
    Ok(Some((head, Some(payload))))
}

fn build_ring_snapshot(
    directory: &StripeDir,
    cas: &CasIndex,
) -> Result<(HashSet<SlabId>, Option<Vec<u8>>)> {
    let stripes = directory.snapshot_all_stripes();
    let (slab_totals, live_entries) = cas.snapshot_for_checkpoint();
    let release_tokens: Vec<[u8; 32]> = cas.release_tokens.lock().iter().copied().collect();
    let total_ops = stripes.len() + slab_totals.len() + live_entries.len() + release_tokens.len();
    let mut new_logged_slabs = HashSet::new();
    if total_ops == 0 {
        return Ok((new_logged_slabs, None));
    }
    let mut w = BinaryWriter::with_capacity(
        256 + stripes.len() * 320 + live_entries.len() * 88 + release_tokens.len() * 33,
    );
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
    for tok in &release_tokens {
        w.write_u8(OP_RELEASE_TOKEN);
        w.write_bytes(tok);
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
            logged_slabs.remove(&slab_id);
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
        WalOp::ReleaseIdempotent(token, ptr) => {
            if cas.release_tokens.lock().insert(token) {
                let _ = cas.release(&ptr);
            }
        }
        WalOp::ReleaseToken(token) => {
            cas.release_tokens.lock().insert(token);
        }
    }
}

fn write_and_sync(st: &mut MetaWalState, buf: &[u8]) -> Result<()> {
    let payload = &buf[WAL_HEADER_BYTES..buf.len() - BLAKE3_TRAILER_LEN];
    st.last_seq = st.ring.append_frame(payload)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::BaseCodec;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn meta_checkpoint_head_satisfies_codec_contract() {
        let sample = MetaCheckpointHead {
            checkpoint_seq: 42,
            chunk_count: 3,
            total_bytes: 120_000,
            payload_digest: ChunkId::from_bytes(b"ckpt-payload").0,
        };
        assert_codec_contract(
            &sample,
            MetaCheckpointHead::encode,
            MetaCheckpointHead::decode,
        );
        assert_rejects_legacy_json(MetaCheckpointHead::decode);
    }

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
                WalOp::ReleaseIdempotent([0xAB; 32], ptr),
                WalOp::ReleaseToken([0xCD; 32]),
            ],
        };
        assert_codec_contract(&sample, WalFrame::encode, WalFrame::decode);
        assert_rejects_legacy_json(WalFrame::decode);
    }

    #[test]
    fn idempotent_release_tokens_survive_wal_replay_and_prevent_double_release() {
        use crate::slab::block_transport::BlockTransport;
        use contracts::replication::ReplicaId;

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-idempotent.img");
        let replica = ReplicaId([1; 16]);
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"shared-wal-extent"),
            slab_id: SlabId(42),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let token = *blake3::hash(b"mig-release-token-1").as_bytes();
        let live_rc = |cas: &CasIndex| -> Option<u64> {
            cas.snapshot_for_checkpoint()
                .1
                .into_iter()
                .find(|(p, _)| p.content_id == ptr.content_id)
                .map(|(_, rc)| rc)
        };

        // Commit shared extent with refcount=2, then record one idempotent release.
        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let (wal, _) = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas).unwrap();
            cas.register_slab_bytes(ptr.slab_id, 4096);
            cas.insert_live(ptr, None, 2).unwrap();
            wal.record_stripes_and_commits(&[], &[(ptr, 2)], &[])
                .unwrap();
            wal.apply_idempotent_releases(&cas, &[(token, ptr)])
                .unwrap();
            assert_eq!(live_rc(&cas), Some(1));
        }

        // Reopen WAL from disk: replay must restore rc=1 AND the applied token,
        // and replaying the same token again must be a no-op (rc stays 1).
        {
            let transport = BlockTransport::new();
            let ring = transport
                .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
                .unwrap();
            let dir_idx = StripeDir::new();
            let cas = CasIndex::new();
            let (wal, _) = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas).unwrap();
            assert_eq!(live_rc(&cas), Some(1));
            assert!(cas.release_tokens.lock().contains(&token));

            // Replaying the same token through `apply_idempotent_releases` must be a no-op.
            wal.apply_idempotent_releases(&cas, &[(token, ptr)])
                .unwrap();
            assert_eq!(live_rc(&cas), Some(1));
        }
    }

    #[test]
    fn concurrent_wal_checkpoint_and_idempotent_release_never_deadlock() {
        use crate::slab::block_transport::BlockTransport;
        use contracts::replication::ReplicaId;
        use std::sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        };

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("wal-concurrent-ckpt.img");
        let replica = ReplicaId([2; 16]);
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"concurrent-checkpoint-extent"),
            slab_id: SlabId(77),
            byte_offset: 0,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let rounds = 96u64;
        let transport = BlockTransport::new();
        let ring = transport
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_idx = Arc::new(StripeDir::new());
        let cas = Arc::new(CasIndex::new());
        let (wal, _) = MetaWal::open_and_replay_ring(ring, None, &dir_idx, &cas).unwrap();
        let wal = Arc::new(wal);

        // Pin extent with `rounds + 1` references so 1 live ref remains after `rounds` releases.
        cas.register_slab_bytes(ptr.slab_id, 4096);
        cas.insert_live(ptr, None, rounds + 1).unwrap();
        wal.record_stripes_and_commits(&[], &[(ptr, rounds + 1)], &[])
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let w_ckpt = Arc::clone(&wal);
        let d_ckpt = Arc::clone(&dir_idx);
        let c_ckpt = Arc::clone(&cas);
        let b_ckpt = Arc::clone(&barrier);
        let done_ckpt = Arc::clone(&done);
        let ckpt_thread = std::thread::spawn(move || {
            b_ckpt.wait();
            while !done_ckpt.load(Ordering::Acquire) {
                w_ckpt.checkpoint_if_needed(&d_ckpt, &c_ckpt, None).unwrap();
            }
            w_ckpt.checkpoint_if_needed(&d_ckpt, &c_ckpt, None).unwrap();
        });

        let w_rel = Arc::clone(&wal);
        let c_rel = Arc::clone(&cas);
        let b_rel = Arc::clone(&barrier);
        let done_rel = Arc::clone(&done);
        let rel_thread = std::thread::spawn(move || {
            b_rel.wait();
            for i in 0..rounds {
                let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
                // Apply once and immediately replay the same token to verify dedup under overlap.
                w_rel
                    .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                    .unwrap();
                w_rel
                    .apply_idempotent_releases(&c_rel, &[(tok, ptr)])
                    .unwrap();
            }
            done_rel.store(true, Ordering::Release);
        });

        ckpt_thread.join().expect("checkpoint thread completed");
        rel_thread.join().expect("release thread completed");
        assert!(
            wal.checkpoint_seq() > 0,
            "expected overlapping >50% ring checkpoint to execute"
        );
        drop(wal);
        drop(transport);

        // Reopen WAL from disk: exact 1 live ref and all `rounds` tokens must survive checkpoints.
        let transport2 = BlockTransport::new();
        let ring2 = transport2
            .open_or_format_disk(replica, &img, 32 << 20, "disk-0")
            .unwrap();
        let dir_reopen = StripeDir::new();
        let cas_reopen = CasIndex::new();
        let (_wal_reopen, _) =
            MetaWal::open_and_replay_ring(ring2, None, &dir_reopen, &cas_reopen).unwrap();
        let rc = cas_reopen
            .snapshot_for_checkpoint()
            .1
            .into_iter()
            .find(|(p, _)| p.content_id == ptr.content_id)
            .map(|(_, rc)| rc);
        assert_eq!(rc, Some(1));
        assert_eq!(cas_reopen.release_tokens.lock().len(), rounds as usize);
    }
}
