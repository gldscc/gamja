#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and `SlabPort`-backed overflow persistence for Auto-RAG.

use crate::engine::{
    codec::{
        ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, SLAB_SPILL_THRESHOLD_BYTES, decode_raw_or_slab,
        encode_raw_or_slab_owned_tx, release_slab_blob_tx,
    },
    write_tx::TableWriteTx,
};
use contracts::{
    auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
        AutoRagPolicy, AutoRagStats, DocChunkIndexRecord,
        codec::{
            AutoRagDlqRecord, decode_chunk_index, decode_dlq_record, decode_policy, decode_stats,
            encode_policy, encode_stats,
        },
    },
    slab::SlabPort,
};
use model::{Error, Result, hex::encode as hex_encode};
use volume::{Snapshot, tree::MAX_VALUE_BYTES};

const INLINE_TAG: u8 = 0x00;

fn build_prefixed_key(prefix: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + a.len() + 1 + b.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(a);
    if !b.is_empty() {
        out.push(b'/');
        out.extend_from_slice(b);
    }
    out
}

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_STATS_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_IDX_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_IDX_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn object_digest_hex(bucket: &str, object_key: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(object_key.as_bytes());
    hex_encode(hasher.finalize().as_bytes())
}

pub(crate) fn idx_key(policy_id: &str, bucket: &str, object_key: &str) -> Vec<u8> {
    let digest = object_digest_hex(bucket, object_key);
    build_prefixed_key(AUTO_RAG_IDX_PREFIX, policy_id.as_bytes(), digest.as_bytes())
}

pub(crate) fn dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_DLQ_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_DLQ_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DLQ_PREFIX,
        policy_id.as_bytes(),
        entry_id.as_bytes(),
    )
}

fn check_inline_bound(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "serialized Auto-RAG metadata exceeds Store max value bytes".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn encode_policy_inline(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    check_inline_bound(encode_policy(policy)?)
}

pub(crate) fn encode_stats_inline(stats: &AutoRagStats) -> Result<Vec<u8>> {
    check_inline_bound(encode_stats(stats)?)
}

pub(crate) fn encode_tagged_record_tx(
    tx: &mut TableWriteTx,
    payload: Vec<u8>,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if payload.len() < SLAB_SPILL_THRESHOLD_BYTES {
        release_slab_blob_tx(tx, old_raw)?;
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(INLINE_TAG);
        out.extend_from_slice(&payload);
        return Ok(out);
    }
    encode_raw_or_slab_owned_tx(tx, payload, old_raw)
}

fn read_tagged_bytes_snap<T>(
    slab: &dyn SlabPort,
    raw: &[u8],
    decode: fn(&[u8]) -> Result<T>,
) -> Result<T> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty tagged Auto-RAG record".into()));
    };
    match tag {
        INLINE_TAG => decode(rest),
        ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI => {
            let bytes = decode_raw_or_slab(slab, raw)?;
            decode(&bytes)
        }
        _ => Err(Error::Corruption("unknown Auto-RAG record tag".into())),
    }
}

pub(crate) fn read_tagged_dlq_snap(slab: &dyn SlabPort, raw: &[u8]) -> Result<AutoRagDlqRecord> {
    read_tagged_bytes_snap(slab, raw, decode_dlq_record)
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key(policy_id, bucket, object_key);
    snap.get_with(&key, |raw| {
        read_tagged_bytes_snap(slab, raw, decode_chunk_index)
    })
}

pub(crate) fn load_stats_snap(snap: &Snapshot, policy_id: &str) -> Result<AutoRagStats> {
    Ok(snap
        .get_with(&stats_key(policy_id), decode_stats)?
        .unwrap_or_else(|| AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }))
}

pub(crate) fn load_policy_snap(snap: &Snapshot, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
    snap.get_with(&policy_key(policy_id), decode_policy)
}
