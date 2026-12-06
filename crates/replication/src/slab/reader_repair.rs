//! Hedged `crates/erasure` `RS` and `LRC` stripe reconstruction for [`Reader`].
#![forbid(unsafe_code)]

use super::{
    codec::{DeltaDict, decode_chunk_bytes},
    format::{ErasureProfile, SlabDescribePayload},
    reader::{Reader, borrowed_delta_dict},
    writer::{StripeRecord, get_lrc_codec, get_rs_codec},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabId},
};
use erasure::reconstruct_verified;
use model::{ChunkId, Error, Result, exec::global_fanout_pool};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

struct LrcLocalRepairSpec {
    missing_shard: usize,
    local_off: usize,
    data_shards: u8,
    local_parities: u8,
    global_parities: u8,
}

impl Reader {
    fn try_lrc_local_repair(
        &self,
        ptr: &ExtentPtr,
        record: &StripeRecord,
        delta_dict: Option<&DeltaDict<'_>>,
        failed: &mut Vec<usize>,
        spec: LrcLocalRepairSpec,
    ) -> Option<Bytes> {
        let lrc =
            get_lrc_codec(spec.data_shards, spec.local_parities, spec.global_parities).ok()?;
        let inputs = lrc.local_repair_inputs(spec.missing_shard).ok()?;
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = ptr.slab_id;

        let mut jobs = Vec::with_capacity(inputs.len());
        for &idx in &inputs {
            if failed.contains(&idx) {
                return None;
            }
            let disk_off = record.shard_disk_offsets[idx]?;
            let replica = ReplicaId(record.location.shards[idx].replica);
            if !self.is_replica_available(replica) {
                failed.push(idx);
                return None;
            }
            let transport = Arc::clone(&self.transport);
            jobs.push((idx, disk_off, replica, transport));
        }

        let fetched = global_fanout_pool()
            .map(jobs, move |(idx, disk_off, replica, transport)| {
                let res = transport.read_range(replica, slab_id, idx as u8, disk_off, shard_len);
                (idx, res)
            })
            .ok()?;

        let mut peer_shards = Vec::with_capacity(inputs.len());
        for (idx, res) in fetched {
            match res {
                Ok(buf)
                    if buf.len() == shard_len
                        && ChunkId::from_bytes(&buf) == record.shard_digests[idx] =>
                {
                    peer_shards.push(buf);
                }
                _ => {
                    failed.push(idx);
                    return None;
                }
            }
        }

        let mut recovered = vec![0u8; shard_len];
        if lrc
            .reconstruct_local(spec.missing_shard, &peer_shards, &mut recovered)
            .is_err()
            || ChunkId::from_bytes(&recovered) != record.shard_digests[spec.missing_shard]
        {
            return None;
        }
        let stored = &recovered[spec.local_off..spec.local_off + ptr.stored_len as usize];
        let plaintext = decode_chunk_bytes(
            ptr.codec,
            stored,
            ptr.raw_len,
            borrowed_delta_dict(delta_dict),
        )
        .ok()?;
        verify_plaintext(ptr.content_id, &plaintext).ok()?;
        Some(Bytes::from(plaintext))
    }

    pub(super) fn reconstruct_and_decode(
        &self,
        ptr: &ExtentPtr,
        record: &StripeRecord,
        delta_dict: Option<&DeltaDict<'_>>,
        failed_systematic: &[usize],
    ) -> Result<Bytes> {
        let profile = record.header.profile;
        let total = profile.total_shards();
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = ptr.slab_id;
        let rel_start = (ptr.byte_offset - record.header.logical_offset) as usize;
        let rel_end = rel_start + ptr.stored_len as usize;
        let first_shard = rel_start / shard_len;
        let last_shard = (rel_end - 1) / shard_len;

        let mut skip_shards: Vec<usize> = failed_systematic.to_vec();
        if first_shard == last_shard
            && skip_shards == [first_shard]
            && let ErasureProfile::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } = profile
            && let Some(plaintext) = self.try_lrc_local_repair(
                ptr,
                record,
                delta_dict,
                &mut skip_shards,
                LrcLocalRepairSpec {
                    missing_shard: first_shard,
                    local_off: rel_start % shard_len,
                    data_shards,
                    local_parities,
                    global_parities,
                },
            )
        {
            return Ok(plaintext);
        }

        let mut jobs = Vec::with_capacity(total);
        for s in 0..total {
            if skip_shards.contains(&s) {
                jobs.push((s, None, ReplicaId([0u8; 16]), Arc::clone(&self.transport)));
                continue;
            }
            let disk_off = record.shard_disk_offsets[s];
            let replica = ReplicaId(record.location.shards[s].replica);
            let skip = disk_off.is_none() || !self.is_replica_available(replica);
            let transport = Arc::clone(&self.transport);
            jobs.push((s, if skip { None } else { disk_off }, replica, transport));
        }

        let fetched =
            global_fanout_pool().map(jobs, move |(s, disk_off, replica, transport)| {
                let Some(off) = disk_off else {
                    return (s, None);
                };
                match transport.read_range(replica, slab_id, s as u8, off, shard_len) {
                    Ok(buf) if buf.len() == shard_len => (s, Some(buf)),
                    _ => (s, None),
                }
            })?;

        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| Vec::new()).collect();
        let mut present = vec![false; total];
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                shards[s] = buf;
                present[s] = true;
            }
        }
        for (idx, shard) in shards.iter_mut().enumerate() {
            if !present[idx] {
                shard.resize(shard_len, 0);
            }
        }

        match profile {
            ErasureProfile::Single => {
                return Err(Error::Corruption(
                    "cannot EC-reconstruct single-replica slab".into(),
                ));
            }
            ErasureProfile::Rs {
                data_shards,
                parity_shards,
            } => {
                let rs = get_rs_codec(data_shards, parity_shards)?;
                reconstruct_verified(rs.as_ref(), &mut shards, &present, &record.shard_digests)?;
            }
            ErasureProfile::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
                reconstruct_verified(lrc.as_ref(), &mut shards, &present, &record.shard_digests)?;
            }
        }

        let plaintext = if first_shard == last_shard {
            let local_off = rel_start % shard_len;
            let stored = &shards[first_shard][local_off..local_off + ptr.stored_len as usize];
            decode_chunk_bytes(
                ptr.codec,
                stored,
                ptr.raw_len,
                borrowed_delta_dict(delta_dict),
            )?
        } else {
            let mut stored = Vec::with_capacity(ptr.stored_len as usize);
            for (offset_idx, shard) in shards
                .iter()
                .enumerate()
                .take(last_shard + 1)
                .skip(first_shard)
            {
                let shard_begin = offset_idx * shard_len;
                let s_start = rel_start.saturating_sub(shard_begin);
                let s_end = (rel_end - shard_begin).min(shard_len);
                stored.extend_from_slice(&shard[s_start..s_end]);
            }
            decode_chunk_bytes(
                ptr.codec,
                &stored,
                ptr.raw_len,
                borrowed_delta_dict(delta_dict),
            )?
        };
        verify_plaintext(ptr.content_id, &plaintext)?;
        Ok(Bytes::from(plaintext))
    }

    /// Reconstruct `StripeDir` entries for `slab_id` across surviving cluster peers (`SF-27`).
    pub(super) fn discover_slab_directory(&self, slab_id: SlabId) -> Result<()> {
        let initial_replicas: Vec<ReplicaId> = {
            let cfg = self.config.read();
            let mut reps = Vec::with_capacity(cfg.targets.len());
            for t in &cfg.targets {
                if !t.unhealthy
                    && self.is_replica_available(t.replica)
                    && !reps.contains(&t.replica)
                {
                    reps.push(t.replica);
                }
            }
            reps
        };
        if initial_replicas.is_empty() {
            return Err(Error::NotFound);
        }

        let queried: HashSet<ReplicaId> = initial_replicas.iter().copied().collect();
        let transport = Arc::clone(&self.transport);
        let first_replies: Vec<Option<SlabDescribePayload>> = global_fanout_pool()
            .map(initial_replicas, move |rep| {
                transport.describe_slab(rep, slab_id).ok().flatten()
            })?;

        let mut payloads: Vec<SlabDescribePayload> = first_replies.into_iter().flatten().collect();
        if let Some(first_loc) = payloads.first().map(|p| &p.location) {
            let extra_replicas: Vec<ReplicaId> = first_loc
                .shards
                .iter()
                .map(|s| ReplicaId(s.replica))
                .filter(|rep| !queried.contains(rep) && self.is_replica_available(*rep))
                .collect();
            if !extra_replicas.is_empty() {
                let transport = Arc::clone(&self.transport);
                let extra_replies = global_fanout_pool().map(extra_replicas, move |rep| {
                    transport.describe_slab(rep, slab_id).ok().flatten()
                })?;
                payloads.extend(extra_replies.into_iter().flatten());
            }
        }

        if payloads.is_empty() {
            return Err(Error::NotFound);
        }

        let location = Arc::new(payloads[0].location.clone());
        let total = location.shards.len();
        let mut by_offset: BTreeMap<u32, StripeRecord> = BTreeMap::new();
        for payload in payloads {
            if payload.location.slab_id != slab_id || payload.location.shards.len() != total {
                continue;
            }
            for s in payload.stripes {
                let idx = usize::from(s.shard_index);
                if idx >= total || s.frame.shard_digests.len() != total {
                    continue;
                }
                let rec = by_offset
                    .entry(s.frame.header.logical_offset)
                    .or_insert_with(|| StripeRecord {
                        header: s.frame.header,
                        location: Arc::clone(&location),
                        shard_disk_offsets: vec![None; total],
                        shard_digests: s.frame.shard_digests.iter().copied().map(ChunkId).collect(),
                    });
                rec.shard_disk_offsets[idx] = Some(s.disk_offset);
            }
        }

        if by_offset.is_empty() {
            return Err(Error::NotFound);
        }
        for (_off, rec) in by_offset {
            self.directory.insert(rec);
        }
        Ok(())
    }
}

#[inline]
pub(super) fn verify_plaintext(expected: ContentId, plaintext: &[u8]) -> Result<()> {
    if !model::crypto::ct_eq(&ContentId::from_bytes(plaintext).0, &expected.0) {
        return Err(Error::Corruption(
            "slab chunk failed BLAKE3 plaintext verification".into(),
        ));
    }
    Ok(())
}
