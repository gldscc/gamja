#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and 1-hop `\x82ext/` overflow persistence for Auto-RAG.

use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
    AutoRagPolicy, AutoRagStats, DocChunkIndexRecord,
    codec::{
        AutoRagDlqRecord, decode_chunk_index, decode_dlq_record, decode_policy, decode_stats,
        encode_policy, encode_stats,
    },
};
use model::{Error, Result};
use std::time::Duration;
use volume::{
    Snapshot, Store,
    extent::{EXTENT_REF_PREFIX, ExtentRef},
    tree::MAX_VALUE_BYTES,
};

const EXT_IDX_TAG: &[u8] = b"rag_idx/";
const EXT_DLQ_TAG: &[u8] = b"rag_dlq/";
const INLINE_TAG: u8 = 0;
const EXTENT_TAG: u8 = 1;
pub(crate) const INLINE_THRESHOLD_BYTES: usize = 48 * 1024;
const EXTENT_FLAG_AUTO_RAG: u32 = 0x5241;

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes()].concat()
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_STATS_PREFIX, policy_id.as_bytes()].concat()
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_IDX_PREFIX, policy_id.as_bytes(), b"/"].concat()
}

pub(crate) fn object_digest_hex(bucket: &str, object_key: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(object_key.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub(crate) fn idx_key(policy_id: &str, bucket: &str, object_key: &str) -> Vec<u8> {
    [
        idx_policy_prefix(policy_id).as_slice(),
        object_digest_hex(bucket, object_key).as_bytes(),
    ]
    .concat()
}

pub(crate) fn ext_idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    [EXTENT_REF_PREFIX, EXT_IDX_TAG, policy_id.as_bytes(), b"/"].concat()
}

pub(crate) fn ext_idx_key(policy_id: &str, bucket: &str, object_key: &str) -> Vec<u8> {
    [
        ext_idx_policy_prefix(policy_id).as_slice(),
        object_digest_hex(bucket, object_key).as_bytes(),
    ]
    .concat()
}

pub(crate) fn dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_DLQ_PREFIX, policy_id.as_bytes(), b"/"].concat()
}

pub(crate) fn dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    [dlq_policy_prefix(policy_id).as_slice(), entry_id.as_bytes()].concat()
}

pub(crate) fn ext_dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    [EXTENT_REF_PREFIX, EXT_DLQ_TAG, policy_id.as_bytes(), b"/"].concat()
}

pub(crate) fn ext_dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    [
        ext_dlq_policy_prefix(policy_id).as_slice(),
        entry_id.as_bytes(),
    ]
    .concat()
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

pub(crate) fn encode_tagged_inline(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.push(INLINE_TAG);
    out.extend_from_slice(payload);
    out
}

pub(crate) struct ExtentTaggedUpdate<'a> {
    pub(crate) key: &'a [u8],
    pub(crate) ext_key: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) extra_deletes: &'a [&'a [u8]],
    pub(crate) stats_key: &'a [u8],
    pub(crate) encoded_stats: &'a [u8],
}

pub(crate) fn commit_extent_tagged_update(
    store: &Store,
    timeout: Duration,
    update: ExtentTaggedUpdate<'_>,
) -> Result<()> {
    let byte_len = u32::try_from(update.payload.len())
        .map_err(|_| Error::InvalidArgument("Auto-RAG record exceeds u32 extent size".into()))?;
    store.transaction_wait(timeout, |tx| {
        let addr = tx.append_bytes(update.payload)?;
        let ext = ExtentRef {
            address: addr,
            byte_len,
            flags: EXTENT_FLAG_AUTO_RAG,
        };
        tx.put(update.ext_key, &ext.encode())?;
        let mut ptr = Vec::with_capacity(1 + update.ext_key.len());
        ptr.push(EXTENT_TAG);
        ptr.extend_from_slice(update.ext_key);
        tx.put(update.key, &ptr)?;
        for del_key in update.extra_deletes {
            tx.delete(del_key)?;
        }
        tx.put(update.stats_key, update.encoded_stats)
    })
}

fn read_tagged_bytes_snap<T>(
    snap: &Snapshot,
    raw: &[u8],
    decode: fn(&[u8]) -> Result<T>,
) -> Result<T> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty tagged Auto-RAG record".into()));
    };
    match tag {
        INLINE_TAG => decode(rest),
        EXTENT_TAG => {
            let ext = snap
                .get_with(rest, ExtentRef::decode)?
                .ok_or(Error::NotFound)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            decode(&buf)
        }
        _ => Err(Error::Corruption("unknown Auto-RAG record tag".into())),
    }
}

pub(crate) fn read_tagged_dlq_snap(snap: &Snapshot, raw: &[u8]) -> Result<AutoRagDlqRecord> {
    read_tagged_bytes_snap(snap, raw, decode_dlq_record)
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key(policy_id, bucket, object_key);
    snap.get_with(&key, |raw| {
        read_tagged_bytes_snap(snap, raw, decode_chunk_index)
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
