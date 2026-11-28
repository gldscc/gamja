#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and 1-hop `\x82ext/` overflow persistence for Auto-RAG.

use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AutoRagDlqEntry, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
    DocChunkIndexRecord,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use volume::{
    Snapshot, Transaction,
    extent::{EXTENT_REF_PREFIX, ExtentRef},
    tree::MAX_VALUE_BYTES,
};

pub(crate) const POLICY_PREFIX: &[u8] = b"\x82rag_policy/";
pub(crate) const STATS_PREFIX: &[u8] = b"\x82rag_stats/";
pub(crate) const IDX_PREFIX: &[u8] = b"\x82rag_idx/";
const EXT_IDX_TAG: &[u8] = b"rag_idx/";
const EXT_DLQ_TAG: &[u8] = b"rag_dlq/";
const INLINE_TAG: u8 = 0;
const EXTENT_TAG: u8 = 1;
const INLINE_THRESHOLD_BYTES: usize = 48 * 1024;
const EXTENT_FLAG_AUTO_RAG: u32 = 0x5241;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistedDlqRecord {
    pub(crate) entry: AutoRagDlqEntry,
    pub(crate) event: AutoRagObjectEvent,
}

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    [POLICY_PREFIX, policy_id.as_bytes()].concat()
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    [STATS_PREFIX, policy_id.as_bytes()].concat()
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    [IDX_PREFIX, policy_id.as_bytes(), b"/"].concat()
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

pub(crate) fn encode_json_inline<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|e| Error::Backend(Box::new(e)))?;
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "serialized Auto-RAG metadata exceeds Store max value bytes",
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode_json_inline<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| Error::Corruption(format!("invalid rag json: {e}")))
}

pub(crate) fn write_tagged_bytes_tx(
    tx: &mut Transaction<'_>,
    key: &[u8],
    ext_key: &[u8],
    payload: &[u8],
) -> Result<()> {
    if payload.len() < INLINE_THRESHOLD_BYTES {
        let mut out = Vec::with_capacity(payload.len() + 1);
        out.push(INLINE_TAG);
        out.extend_from_slice(payload);
        tx.put(key, &out)?;
        tx.delete(ext_key)?;
        return Ok(());
    }
    let addr = tx.append_bytes(payload)?;
    let ext = ExtentRef {
        address: addr,
        byte_len: u32::try_from(payload.len())
            .map_err(|_| Error::InvalidArgument("Auto-RAG record exceeds u32 extent size"))?,
        flags: EXTENT_FLAG_AUTO_RAG,
    };
    tx.put(ext_key, &ext.encode())?;
    let mut ptr = Vec::with_capacity(1 + ext_key.len());
    ptr.push(EXTENT_TAG);
    ptr.extend_from_slice(ext_key);
    tx.put(key, &ptr)
}

pub(crate) fn delete_tagged_tx(tx: &mut Transaction<'_>, key: &[u8], ext_key: &[u8]) -> Result<()> {
    tx.delete(key)?;
    tx.delete(ext_key)
}

pub(crate) fn read_tagged_json_snap<T: for<'de> Deserialize<'de>>(
    snap: &Snapshot,
    raw: &[u8],
) -> Result<T> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty tagged Auto-RAG record".into()));
    };
    match tag {
        INLINE_TAG => decode_json_inline(rest),
        EXTENT_TAG => {
            let ext_raw = snap.get(rest)?.ok_or(Error::NotFound)?;
            let ext = ExtentRef::decode(&ext_raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            decode_json_inline(&buf)
        }
        _ => Err(Error::Corruption("unknown Auto-RAG record tag".into())),
    }
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key(policy_id, bucket, object_key);
    match snap.get(&key)? {
        Some(raw) => Ok(Some(read_tagged_json_snap(snap, &raw)?)),
        None => Ok(None),
    }
}

pub(crate) fn load_stats_snap(snap: &Snapshot, policy_id: &str) -> Result<AutoRagStats> {
    match snap.get(&stats_key(policy_id))? {
        Some(raw) => decode_json_inline(&raw),
        None => Ok(AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }),
    }
}

pub(crate) fn load_stats_tx(tx: &mut Transaction<'_>, policy_id: &str) -> Result<AutoRagStats> {
    match tx.get(&stats_key(policy_id))? {
        Some(raw) => decode_json_inline(&raw),
        None => Ok(AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }),
    }
}

pub(crate) fn save_stats_tx(tx: &mut Transaction<'_>, stats: &AutoRagStats) -> Result<()> {
    let encoded = encode_json_inline(stats)?;
    tx.put(&stats_key(&stats.policy_id), &encoded)
}

pub(crate) fn load_policy_snap(snap: &Snapshot, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
    match snap.get(&policy_key(policy_id))? {
        Some(raw) => Ok(Some(decode_json_inline(&raw)?)),
        None => Ok(None),
    }
}
