//! Zero-copy `0ms` COW SQL database branching and `AS OF SYSTEM TIME` history I/O
//! built over `crates/branch` (`BranchRef`, `BranchId`, `BranchView`, `branch_overlay_key`)
//! and `volume::Store::commit_kv_ops` + zero-copy `Snapshot::get_with`.

use branch::{BranchView, codec::encode_ref, keys as bkeys};
use contracts::branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus};
use model::{Error, Result, time::now_ms};
use std::{collections::BTreeMap, sync::Arc};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Snapshot, Store};

const RDB_HIST_PREFIX: &[u8] = b"\x83rdb_h/";
const RDB_TS_PREFIX: &[u8] = b"\x83rdb_t/";
/// Persisted monotonic MVCC commit sequence key stored inside each shard [`Store`].
pub const RDB_COMMIT_SEQ_KEY: &[u8] = b"\x83rdb_sys/commit_seq";

/// Read the persisted monotonic MVCC `commit_seq` from `store` (`0` if never written).
pub fn read_persisted_commit_seq(store: &Store) -> Result<u64> {
    let snap = store.snapshot()?;
    read_persisted_commit_seq_snap(&snap)
}

fn read_persisted_commit_seq_snap(snap: &Snapshot) -> Result<u64> {
    snap.get_with(RDB_COMMIT_SEQ_KEY, |raw| {
        if raw.len() != 8 {
            return Err(Error::corruption("corrupt RDB persisted commit_seq length"));
        }
        Ok(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    })
    .map(|opt| opt.unwrap_or(0))
}

/// Create a `0ms` COW branch record in `store` for `CREATE DATABASE <target> TEMPLATE <source>`.
///
/// Zero table rows are copied; only the sealed `GJBR01` [`BranchRef`] metadata entry is persisted.
pub fn create_cow_branch(
    store: &Arc<Store>,
    branch_name: &str,
    parent_branch: Option<&str>,
    scope_name: &str,
    base_commit_seq: u64,
) -> Result<BranchRef> {
    let branch_id = BranchId::parse(branch_name)?;
    let parent_id = parent_branch.map(BranchId::parse).transpose()?;
    let now = now_ms();
    let meta = BranchRef {
        branch_id: branch_id.clone(),
        parent_branch: parent_id,
        scope: BranchScope::Namespace(scope_name.to_owned()),
        base_generation: base_commit_seq,
        base_timestamp_ms: now,
        created_at_ms: now,
        overlay_key_count: 0,
        status: BranchStatus::Active,
    };
    let meta_key = bkeys::branch_meta_key(&branch_id);
    let encoded_meta = encode_ref(&meta)?;
    let ts_key = encode_rdb_ts_key(now, base_commit_seq);
    store.commit_kv_ops(
        &[
            KvOp::Put(&meta_key, &encoded_meta),
            KvOp::Put(&ts_key, &base_commit_seq.to_be_bytes()),
        ],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    Ok(meta)
}

/// Read a single key through optional COW branch overlay + `as_of` MVCC history using zero-copy `get_with`.
pub fn read_key(
    store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    base_snapshot_seq: Option<u64>,
    as_of: Option<AsOfPoint>,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    let effective_as_of = resolve_as_of_seq(snapshot, as_of)?;
    if let Some(bname) = branch_name {
        if effective_as_of.is_none() {
            let bid = BranchId::parse(bname)?;
            let okey = bkeys::branch_overlay_key(&bid, key)?;
            if let Some(entry) = snapshot.get_with(&okey, |raw| {
                Ok(match bkeys::decode_overlay_value(raw)? {
                    bkeys::OverlayEntry::Live(v) => Some(v.to_vec()),
                    bkeys::OverlayEntry::Tombstone => None,
                })
            })? {
                return Ok(entry);
            }
        }
        let target_seq = effective_as_of.or(base_snapshot_seq);
        return read_base_key_at(snapshot, target_seq, key);
    }

    if let Some(seq) = effective_as_of {
        return read_base_key_at(snapshot, Some(seq), key);
    }
    let view = BranchView::open(store, snapshot, None, None)?;
    view.get_with(key, |bytes| Ok(bytes.to_vec()))
}

/// Scan all keys matching `prefix` through optional COW branch overlay + `as_of` MVCC history.
pub fn scan_prefix_all(
    store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    base_snapshot_seq: Option<u64>,
    as_of: Option<AsOfPoint>,
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let effective_as_of = resolve_as_of_seq(snapshot, as_of)?;

    // Fast path: live main trunk with zero branch/as_of overhead via `BranchView::MainFast`.
    if branch_name.is_none() && effective_as_of.is_none() {
        let view = BranchView::open(store, snapshot, None, None)?;
        let mut out = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = view.scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)?;
            if page.is_empty() {
                break;
            }
            let page_len = page.len();
            cursor = page.last().map(|(k, _)| k.clone());
            out.extend(page);
            if page_len < volume::tree::MAX_SCAN {
                break;
            }
        }
        return Ok(out);
    }

    let target_seq = effective_as_of.or(base_snapshot_seq);
    let mut merged = scan_base_prefix_at(snapshot, target_seq, prefix)?;

    if let Some(bname) = branch_name
        && effective_as_of.is_none()
    {
        let bid = BranchId::parse(bname)?;
        let overlay_prefix = bkeys::branch_overlay_key(&bid, prefix)?;
        let branch_strip_len = bkeys::branch_overlay_prefix(&bid).len();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page =
                snapshot.scan_prefix(&overlay_prefix, cursor.as_deref(), volume::tree::MAX_SCAN)?;
            if page.entries.is_empty() {
                break;
            }
            let page_len = page.entries.len();
            cursor = page.entries.last().map(|(k, _)| k.clone());
            for (okey, oval) in &page.entries {
                if okey.len() < branch_strip_len {
                    continue;
                }
                let user_key = okey[branch_strip_len..].to_vec();
                match bkeys::decode_overlay_value(oval)? {
                    bkeys::OverlayEntry::Live(v) => {
                        merged.insert(user_key, v.to_vec());
                    }
                    bkeys::OverlayEntry::Tombstone => {
                        merged.remove(&user_key);
                    }
                }
            }
            if page_len < volume::tree::MAX_SCAN {
                break;
            }
        }
    }

    Ok(merged.into_iter().collect())
}

/// A logical KV mutation to be committed to either the main trunk (with MVCC history)
/// or a COW branch overlay via `Store::commit_kv_ops`.
#[derive(Clone, Debug)]
pub enum LogicalMutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Atomically commit `mutations`, monotonic `RDB_COMMIT_SEQ_KEY`, and any transactional
/// `outbox_records` to `store` at `commit_seq` in a single `Store::commit_kv_ops` WAL batch.
pub fn commit_branch_mutations(
    store: &Arc<Store>,
    branch_name: Option<&str>,
    commit_seq: u64,
    mutations: &[LogicalMutation],
    outbox_records: &[(Vec<u8>, Vec<u8>)],
) -> Result<()> {
    if mutations.is_empty() && outbox_records.is_empty() {
        return Ok(());
    }
    let pre_snap = store.snapshot()?;
    let ts_ms = now_ms();
    let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        Vec::with_capacity(mutations.len() * 2 + outbox_records.len() + 2);

    if let Some(bname) = branch_name {
        let bid = BranchId::parse(bname)?;
        for m in mutations {
            match m {
                LogicalMutation::Put(k, v) => {
                    let okey = bkeys::branch_overlay_key(&bid, k)?;
                    owned_ops.push((okey, Some(bkeys::encode_live_value(v)?)));
                }
                LogicalMutation::Delete(k) => {
                    let okey = bkeys::branch_overlay_key(&bid, k)?;
                    owned_ops.push((okey, Some(bkeys::encode_tombstone().to_vec())));
                }
            }
        }
    } else if !mutations.is_empty() {
        for m in mutations {
            let key = match m {
                LogicalMutation::Put(k, _) | LogicalMutation::Delete(k) => k,
            };
            let hist_key = encode_rdb_hist_key(key, commit_seq);
            let prev = pre_snap.get_with(key, |v| Ok(v.to_vec()))?;
            let hist_val = match prev {
                Some(old) => bkeys::encode_live_value(&old)?,
                None => bkeys::encode_tombstone().to_vec(),
            };
            owned_ops.push((hist_key, Some(hist_val)));
            match m {
                LogicalMutation::Put(k, v) => owned_ops.push((k.clone(), Some(v.clone()))),
                LogicalMutation::Delete(k) => owned_ops.push((k.clone(), None)),
            }
        }
        let ts_key = encode_rdb_ts_key(ts_ms, commit_seq);
        owned_ops.push((ts_key, Some(commit_seq.to_be_bytes().to_vec())));
    }

    let prev_seq = read_persisted_commit_seq_snap(&pre_snap)?;
    if commit_seq > prev_seq {
        owned_ops.push((
            RDB_COMMIT_SEQ_KEY.to_vec(),
            Some(commit_seq.to_be_bytes().to_vec()),
        ));
    }

    for (outbox_key, outbox_val) in outbox_records {
        owned_ops.push((outbox_key.clone(), Some(outbox_val.clone())));
    }

    let kv_ops: Vec<KvOp<'_>> = owned_ops
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => KvOp::Put(k.as_slice(), bytes.as_slice()),
            None => KvOp::Delete(k.as_slice()),
        })
        .collect();
    store.commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    Ok(())
}

fn resolve_as_of_seq(snapshot: &Snapshot, as_of: Option<AsOfPoint>) -> Result<Option<u64>> {
    let Some(point) = as_of else {
        return Ok(None);
    };
    match point {
        AsOfPoint::Latest => Ok(None),
        AsOfPoint::Generation(seq) => Ok(Some(seq)),
        AsOfPoint::TimestampMs(ts) => {
            let bound = encode_rdb_ts_key(ts, u64::MAX);
            let page = snapshot.scan_reverse(Some(&bound), 1)?;
            let Some((k, v)) = page.entries.first() else {
                return Err(Error::NotFound);
            };
            if !k.starts_with(RDB_TS_PREFIX) || v.len() != 8 {
                return Err(Error::NotFound);
            }
            let seq = u64::from_be_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]);
            Ok(Some(seq))
        }
    }
}

fn read_base_key_at(
    snapshot: &Snapshot,
    target_seq: Option<u64>,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    if let Some(seq) = target_seq {
        let hpfx = encode_rdb_hist_prefix(key);
        let after = encode_rdb_hist_key(key, seq);
        let page = snapshot.scan_prefix(&hpfx, Some(&after), 1)?;
        if let Some((hkey, hval)) = page.entries.first()
            && hkey.starts_with(&hpfx)
        {
            return match bkeys::decode_overlay_value(hval)? {
                bkeys::OverlayEntry::Live(v) => Ok(Some(v.to_vec())),
                bkeys::OverlayEntry::Tombstone => Ok(None),
            };
        }
    }
    snapshot.get_with(key, |v| Ok(v.to_vec()))
}

fn scan_base_prefix_at(
    snapshot: &Snapshot,
    target_seq: Option<u64>,
    prefix: &[u8],
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut map = BTreeMap::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snapshot.scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let len = page.entries.len();
        cursor = page.entries.last().map(|(k, _)| k.clone());
        for (k, v) in &page.entries {
            map.insert(k.clone(), v.clone());
        }
        if len < volume::tree::MAX_SCAN {
            break;
        }
    }

    let Some(seq) = target_seq else {
        return Ok(map);
    };

    // Apply earliest pre-image with `write_seq > seq` for every touched key under `prefix`.
    let hist_scan_prefix = encode_rdb_hist_raw_prefix(prefix);
    let mut first_preimage: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut hcursor: Option<Vec<u8>> = None;
    loop {
        let page = snapshot.scan_prefix(
            &hist_scan_prefix,
            hcursor.as_deref(),
            volume::tree::MAX_SCAN,
        )?;
        if page.entries.is_empty() {
            break;
        }
        let len = page.entries.len();
        hcursor = page.entries.last().map(|(k, _)| k.clone());
        for (hk, hv) in &page.entries {
            let Some((user_key, write_seq)) = decode_rdb_hist_key(hk) else {
                continue;
            };
            if write_seq > seq && !first_preimage.contains_key(&user_key) {
                let decoded = match bkeys::decode_overlay_value(hv)? {
                    bkeys::OverlayEntry::Live(v) => Some(v.to_vec()),
                    bkeys::OverlayEntry::Tombstone => None,
                };
                first_preimage.insert(user_key, decoded);
            }
        }
        if len < volume::tree::MAX_SCAN {
            break;
        }
    }

    for (uk, pre) in first_preimage {
        match pre {
            Some(v) => {
                map.insert(uk, v);
            }
            None => {
                map.remove(&uk);
            }
        }
    }
    Ok(map)
}

fn encode_rdb_ts_key(ts_ms: u64, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_TS_PREFIX.len() + 16);
    out.extend_from_slice(RDB_TS_PREFIX);
    out.extend_from_slice(&ts_ms.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

fn encode_rdb_hist_raw_prefix(prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_HIST_PREFIX.len() + prefix.len() + 8);
    out.extend_from_slice(RDB_HIST_PREFIX);
    for &b in prefix {
        if b == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out
}

fn encode_rdb_hist_prefix(key: &[u8]) -> Vec<u8> {
    let mut out = encode_rdb_hist_raw_prefix(key);
    out.push(0x00);
    out.push(0x00);
    out
}

fn encode_rdb_hist_key(key: &[u8], commit_seq: u64) -> Vec<u8> {
    let mut out = encode_rdb_hist_prefix(key);
    out.extend_from_slice(&commit_seq.to_be_bytes());
    out
}

fn decode_rdb_hist_key(hk: &[u8]) -> Option<(Vec<u8>, u64)> {
    let rest = hk.strip_prefix(RDB_HIST_PREFIX)?;
    if rest.len() < 10 {
        return None;
    }
    let seq_start = rest.len() - 8;
    let seq = u64::from_be_bytes(rest[seq_start..].try_into().ok()?);
    let body = &rest[..seq_start];
    if body.len() < 2 || body[body.len() - 2] != 0x00 || body[body.len() - 1] != 0x00 {
        return None;
    }
    let escaped = &body[..body.len() - 2];
    let mut user_key = Vec::with_capacity(escaped.len());
    let mut i = 0;
    while i < escaped.len() {
        if escaped[i] == 0x00 {
            if i + 1 < escaped.len() && escaped[i + 1] == 0xFF {
                user_key.push(0x00);
                i += 2;
            } else {
                return None;
            }
        } else {
            user_key.push(escaped[i]);
            i += 1;
        }
    }
    Some((user_key, seq))
}
