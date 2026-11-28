//! Core `\x82br/<id>\0` COW branch overlay & `\x82branch_hist/` time-travel resolution.

use crate::{
    engine::codec::{
        INLINE_ROW_LIMIT, ROW_TAG_CHUNKED, ROW_TAG_INLINE, ROW_TAG_OVERFLOW, corrupt,
        decode_item_bytes, encode_lsi_value, parse_overflow_ptr,
    },
    engine::store_io::scan_snapshot_range,
    keys,
};
use contracts::{
    branch::{AsOfPoint, BranchId, BranchRef, BranchSelector, BranchStatus, MAIN_BRANCH},
    table::{Item, TableBranchContext, TableId, TableKey, TableSchema, encode_item_into},
};
use model::{Error, Result};
use std::collections::BTreeMap;
use volume::{Snapshot, Transaction, tree::MAX_KEY_BYTES};

pub(crate) const BRANCH_PREFIX: &[u8] = b"\x82branch/";
pub(crate) const BRANCH_PIN_PREFIX: &[u8] = b"\x82branch_pin/";
pub(crate) const BRANCH_TS_PREFIX: &[u8] = b"\x82branch_ts/";
pub(crate) const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
pub(crate) const BRANCH_HIST_PREFIX: &[u8] = b"\x82branch_hist/";
pub(crate) const BRANCH_STATE_PREFIX: &[u8] = b"\x82branch_state/";
pub(crate) const OVERLAY_TOMBSTONE: u8 = 0x00;
const OVERLAY_LIVE: u8 = 0x01;
const MAX_BRANCH_DEPTH: usize = 16;
const BLOB_CHUNK_BYTES: usize = 48 * 1024;

/// Convert a [`TableBranchContext`] into a [`BranchSelector`].
pub fn selector_from_context(ctx: &TableBranchContext) -> BranchSelector {
    BranchSelector {
        branch_name: ctx.branch_name.clone(),
        as_of_ms: ctx.as_of_ms,
    }
}

/// Returns `true` when `ctx` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_context(ctx: Option<&TableBranchContext>) -> bool {
    ctx.is_none_or(|c| {
        c.as_of_ms.is_none()
            && c.branch_name
                .as_deref()
                .is_none_or(|name| name == MAIN_BRANCH)
    })
}

/// Returns `true` when `selector` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_selector(selector: Option<&BranchSelector>) -> bool {
    selector.is_none_or(BranchSelector::is_main_latest)
}

pub(crate) fn branch_meta_key(branch_id: &BranchId) -> Vec<u8> {
    let mut k = Vec::with_capacity(BRANCH_PREFIX.len() + branch_id.as_bytes().len());
    k.extend_from_slice(BRANCH_PREFIX);
    k.extend_from_slice(branch_id.as_bytes());
    k
}

fn branch_state_key(branch_id: &BranchId) -> Vec<u8> {
    let mut k = Vec::with_capacity(BRANCH_STATE_PREFIX.len() + branch_id.as_bytes().len());
    k.extend_from_slice(BRANCH_STATE_PREFIX);
    k.extend_from_slice(branch_id.as_bytes());
    k
}

pub(crate) fn branch_overlay_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut p = Vec::with_capacity(BRANCH_OVERLAY_PREFIX.len() + branch_id.as_bytes().len() + 1);
    p.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    p.extend_from_slice(branch_id.as_bytes());
    p.push(0);
    p
}

pub(crate) fn branch_overlay_key(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    let prefix = branch_overlay_prefix(branch_id);
    if prefix.len() + user_key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch overlay key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(prefix.len() + user_key.len());
    k.extend_from_slice(&prefix);
    k.extend_from_slice(user_key);
    Ok(k)
}

pub(crate) fn branch_ts_key(timestamp_ms: u64, generation: u64) -> [u8; 27] {
    let mut key = [0u8; 27];
    key[..BRANCH_TS_PREFIX.len()].copy_from_slice(BRANCH_TS_PREFIX);
    key[BRANCH_TS_PREFIX.len()..BRANCH_TS_PREFIX.len() + 8]
        .copy_from_slice(&timestamp_ms.to_be_bytes());
    key[BRANCH_TS_PREFIX.len() + 8..].copy_from_slice(&generation.to_be_bytes());
    key
}

fn branch_ts_upper_bound(timestamp_ms: u64) -> [u8; 28] {
    let mut key = [0u8; 28];
    key[..27].copy_from_slice(&branch_ts_key(timestamp_ms, u64::MAX));
    key[27] = 0x00;
    key
}

fn branch_hist_prefix(user_key: &[u8]) -> Result<Vec<u8>> {
    let total = BRANCH_HIST_PREFIX.len() + user_key.len() + 9;
    if total > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch history key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(total - 8);
    k.extend_from_slice(BRANCH_HIST_PREFIX);
    k.extend_from_slice(user_key);
    k.push(0);
    Ok(k)
}

pub(crate) fn branch_hist_key(user_key: &[u8], write_gen: u64) -> Result<Vec<u8>> {
    let mut k = branch_hist_prefix(user_key)?;
    k.extend_from_slice(&write_gen.to_be_bytes());
    Ok(k)
}

fn decode_branch_hist_key(key: &[u8]) -> Result<(&[u8], u64)> {
    let rest = key
        .strip_prefix(BRANCH_HIST_PREFIX)
        .ok_or_else(|| corrupt("invalid branch history key prefix"))?;
    if rest.len() < 9 || rest[rest.len() - 9] != 0 {
        return Err(corrupt("invalid branch history key suffix"));
    }
    let user_key = &rest[..rest.len() - 9];
    let write_gen = model::binary::read_u64_be(&rest[rest.len() - 8..])?;
    Ok((user_key, write_gen))
}

pub(crate) fn decode_overlay_value(raw: &[u8]) -> Result<Option<&[u8]>> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(corrupt("empty branch overlay entry"));
    };
    match tag {
        OVERLAY_TOMBSTONE => {
            if !rest.is_empty() {
                return Err(corrupt("invalid branch tombstone payload"));
            }
            Ok(None)
        }
        OVERLAY_LIVE => Ok(Some(rest)),
        _ => Err(corrupt("unknown branch overlay entry tag")),
    }
}

pub(crate) fn encode_live_overlay(val: &[u8]) -> Result<Vec<u8>> {
    let total = 1usize
        .checked_add(val.len())
        .filter(|&n| n <= volume::tree::MAX_VALUE_BYTES)
        .ok_or(Error::InvalidArgument("branch overlay value exceeds limit"))?;
    let mut out = Vec::with_capacity(total);
    out.push(OVERLAY_LIVE);
    out.extend_from_slice(val);
    Ok(out)
}

pub(crate) fn resolve_as_of_snap(snap: &Snapshot, as_of: AsOfPoint) -> Result<u64> {
    let current_gen = snap.generation();
    match as_of {
        AsOfPoint::Latest => Ok(current_gen),
        AsOfPoint::Generation(g) => {
            if g > current_gen {
                return Err(Error::NotFound);
            }
            Ok(g)
        }
        AsOfPoint::TimestampMs(ts) => {
            if !snap.may_contain_prefix(BRANCH_TS_PREFIX) {
                return Err(Error::NotFound);
            }
            let bound = branch_ts_upper_bound(ts);
            let page = snap.scan_reverse(Some(&bound), 1)?;
            let Some((key, _)) = page.entries.first() else {
                return Err(Error::NotFound);
            };
            let Some(rest) = key.strip_prefix(BRANCH_TS_PREFIX) else {
                return Err(Error::NotFound);
            };
            if rest.len() != 16 {
                return Err(corrupt("invalid branch timestamp key"));
            }
            let entry_ts = model::binary::read_u64_be(&rest[..8])?;
            let entry_gen = model::binary::read_u64_be(&rest[8..])?;
            if entry_ts > ts {
                return Err(Error::NotFound);
            }
            Ok(entry_gen)
        }
    }
}

#[derive(Clone)]
pub(crate) struct ResolvedBranchView {
    pub chain: Vec<BranchId>,
    pub as_of_gen: u64,
}

impl ResolvedBranchView {
    pub(crate) fn open(snap: &Snapshot, selector: &BranchSelector) -> Result<Self> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        if branch_id.is_main() {
            let as_of_gen = resolve_as_of_snap(snap, selector.as_of_point())?;
            return Ok(Self {
                chain: Vec::new(),
                as_of_gen,
            });
        }
        let mut chain = Vec::new();
        let mut cur = branch_id;
        let mut root_base_gen = snap.generation();
        for depth in 0..MAX_BRANCH_DEPTH {
            let raw = snap.get(&branch_meta_key(&cur))?.ok_or(Error::NotFound)?;
            let meta: BranchRef =
                serde_json::from_slice(&raw).map_err(|e| Error::Backend(Box::new(e)))?;
            if meta.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            if depth == 0 {
                root_base_gen = meta.base_generation;
            }
            chain.push(meta.branch_id);
            match meta.parent_branch {
                Some(parent) if !parent.is_main() => cur = parent,
                _ => break,
            }
            if depth + 1 == MAX_BRANCH_DEPTH {
                return Err(Error::InvalidArgument(
                    "branch parent chain exceeds maximum nesting depth",
                ));
            }
        }
        let as_of_gen = match selector.as_of_ms {
            Some(ts) => resolve_as_of_snap(snap, AsOfPoint::TimestampMs(ts))?,
            None => root_base_gen,
        };
        Ok(Self { chain, as_of_gen })
    }

    pub(crate) fn get_key(&self, snap: &Snapshot, user_key: &[u8]) -> Result<Option<Vec<u8>>> {
        for bid in &self.chain {
            let okey = branch_overlay_key(bid, user_key)?;
            if let Some(raw) = snap.get(&okey)? {
                return Ok(decode_overlay_value(&raw)?.map(<[u8]>::to_vec));
            }
        }
        read_base_at(snap, self.as_of_gen, user_key)
    }

    pub(crate) fn decode_row(&self, snap: &Snapshot, raw: &[u8]) -> Result<Item> {
        let (&tag, rest) = raw
            .split_first()
            .ok_or_else(|| corrupt("empty stored branch row"))?;
        match tag {
            ROW_TAG_INLINE => decode_item_bytes(rest),
            ROW_TAG_OVERFLOW => {
                let (addr, len) = parse_overflow_ptr(rest)?;
                let mut buf = vec![0u8; len];
                snap.read_bytes(addr, &mut buf)?;
                decode_item_bytes(&buf)
            }
            ROW_TAG_CHUNKED => {
                if rest.len() < 48 {
                    return Err(corrupt("invalid chunked branch row pointer"));
                }
                let table_id = TableId(model::binary::read_u64_be(&rest[..8])?);
                let total_len = model::binary::read_u32_be(&rest[8..12])? as usize;
                let chunk_count = model::binary::read_u32_be(&rest[12..16])?;
                let mut key_hash = [0u8; 32];
                key_hash.copy_from_slice(&rest[16..48]);
                let mut buf = Vec::with_capacity(total_len);
                for idx in 0..chunk_count {
                    let ckey = branch_blob_chunk_key(table_id, &key_hash, idx)?;
                    let chunk = self
                        .get_key(snap, &ckey)?
                        .ok_or_else(|| corrupt("missing branch blob chunk"))?;
                    buf.extend_from_slice(&chunk);
                }
                if buf.len() != total_len {
                    return Err(corrupt("branch chunked row length mismatch"));
                }
                decode_item_bytes(&buf)
            }
            _ => Err(corrupt("unknown stored branch row tag")),
        }
    }

    pub(crate) fn scan_merged_range(
        &self,
        snap: &Snapshot,
        start_inclusive: &[u8],
        end_exclusive: Option<&[u8]>,
        after_exclusive: Option<&[u8]>,
        forward: bool,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        scan_snapshot_range(snap, start_inclusive, end_exclusive, None, true, |k, v| {
            if !is_internal_branch_key(k) {
                merged.insert(k.to_vec(), Some(v.to_vec()));
            }
            Ok(true)
        })?;
        if snap.generation() != self.as_of_gen && snap.may_contain_prefix(BRANCH_HIST_PREFIX) {
            let mut hist_start =
                Vec::with_capacity(BRANCH_HIST_PREFIX.len() + start_inclusive.len());
            hist_start.extend_from_slice(BRANCH_HIST_PREFIX);
            hist_start.extend_from_slice(start_inclusive);
            let hist_end = end_exclusive.map(|e| {
                let mut v = Vec::with_capacity(BRANCH_HIST_PREFIX.len() + e.len());
                v.extend_from_slice(BRANCH_HIST_PREFIX);
                v.extend_from_slice(e);
                v
            });
            let mut latest_hist: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
            scan_snapshot_range(
                snap,
                &hist_start,
                hist_end.as_deref(),
                None,
                true,
                |hk, hv| {
                    let (uk, wgen) = decode_branch_hist_key(hk)?;
                    if uk >= start_inclusive
                        && end_exclusive.is_none_or(|e| uk < e)
                        && wgen > self.as_of_gen
                        && !latest_hist.contains_key(uk)
                    {
                        latest_hist
                            .insert(uk.to_vec(), decode_overlay_value(hv)?.map(<[u8]>::to_vec));
                    }
                    Ok(true)
                },
            )?;
            for (uk, val_opt) in latest_hist {
                merged.insert(uk, val_opt);
            }
        }

        for bid in self.chain.iter().rev() {
            let bp = branch_overlay_prefix(bid);
            let mut o_start = Vec::with_capacity(bp.len() + start_inclusive.len());
            o_start.extend_from_slice(&bp);
            o_start.extend_from_slice(start_inclusive);
            let o_end = match end_exclusive {
                Some(e) => {
                    let mut v = Vec::with_capacity(bp.len() + e.len());
                    v.extend_from_slice(&bp);
                    v.extend_from_slice(e);
                    Some(v)
                }
                None => keys::prefix_end(&bp),
            };
            scan_snapshot_range(snap, &o_start, o_end.as_deref(), None, true, |ok, ov| {
                if let Some(uk) = ok.strip_prefix(bp.as_slice()) {
                    merged.insert(uk.to_vec(), decode_overlay_value(ov)?.map(<[u8]>::to_vec));
                }
                Ok(true)
            })?;
        }

        if forward {
            for (k, v_opt) in merged {
                if after_exclusive.is_some_and(|a| k.as_slice() <= a) {
                    continue;
                }
                if let Some(v) = v_opt
                    && !visit(&k, &v)?
                {
                    break;
                }
            }
        } else {
            for (k, v_opt) in merged.into_iter().rev() {
                if after_exclusive.is_some_and(|a| k.as_slice() >= a) {
                    continue;
                }
                if let Some(v) = v_opt
                    && !visit(&k, &v)?
                {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn read_base_at(snap: &Snapshot, as_of_gen: u64, key: &[u8]) -> Result<Option<Vec<u8>>> {
    if snap.generation() == as_of_gen {
        return Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()));
    }
    if snap.may_contain_prefix(BRANCH_HIST_PREFIX) {
        let hist_pfx = branch_hist_prefix(key)?;
        let after = branch_hist_key(key, as_of_gen)?;
        let page = snap.scan_prefix(&hist_pfx, Some(&after), 1)?;
        if let Some((hkey, hval)) = page.entries.first()
            && hkey.starts_with(&hist_pfx)
        {
            return Ok(decode_overlay_value(hval)?.map(<[u8]>::to_vec));
        }
    }
    Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
}

fn branch_blob_chunk_key(table_id: TableId, key_hash: &[u8; 32], idx: u32) -> Result<Vec<u8>> {
    let mut out = keys::table_prefix(table_id)?;
    out.extend_from_slice(b"/blob/");
    out.extend_from_slice(key_hash);
    out.push(b'/');
    out.extend_from_slice(&idx.to_be_bytes());
    Ok(out)
}

fn is_internal_branch_key(key: &[u8]) -> bool {
    key.starts_with(BRANCH_PREFIX)
        || key.starts_with(BRANCH_PIN_PREFIX)
        || key.starts_with(BRANCH_TS_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_HIST_PREFIX)
        || key.starts_with(BRANCH_STATE_PREFIX)
        || key == b"\x82branch_main/last_write_gen"
}

pub(crate) fn require_writable_branch(selector: &BranchSelector) -> Result<BranchId> {
    selector.validate()?;
    if selector.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical as_of branch view",
        ));
    }
    let bid = selector.branch_id()?.unwrap_or_else(BranchId::main);
    if bid.is_main() {
        return Err(Error::InvalidArgument(
            "cannot write branch overlay on reserved 'main' branch",
        ));
    }
    Ok(bid)
}

pub(crate) fn get_key_in_tx(
    tx: &mut Transaction<'_>,
    chain: &[BranchId],
    as_of_gen: u64,
    user_key: &[u8],
) -> Result<Option<Vec<u8>>> {
    for bid in chain {
        let okey = branch_overlay_key(bid, user_key)?;
        if let Some(raw) = tx.get(&okey)? {
            return Ok(decode_overlay_value(&raw)?.map(<[u8]>::to_vec));
        }
    }
    if tx.generation() == as_of_gen {
        return Ok(tx.get(user_key)?.map(|v| v.as_slice().to_vec()));
    }
    let hist_pfx = branch_hist_prefix(user_key)?;
    let mut cursor = branch_hist_key(user_key, as_of_gen)?;
    let page = tx.scan(Some(&cursor), 2)?;
    for (hk, hv) in &page.entries {
        if hk.starts_with(&hist_pfx) && hk.as_slice() > cursor.as_slice() {
            return Ok(decode_overlay_value(hv)?.map(<[u8]>::to_vec));
        }
        cursor.clear();
        cursor.extend_from_slice(hk);
    }
    Ok(tx.get(user_key)?.map(|v| v.as_slice().to_vec()))
}

pub(crate) fn decode_row_in_tx(
    tx: &mut Transaction<'_>,
    chain: &[BranchId],
    as_of_gen: u64,
    raw: &[u8],
) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored branch row"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            tx.read_bytes(addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => {
            if rest.len() < 48 {
                return Err(corrupt("invalid chunked branch row pointer"));
            }
            let table_id = TableId(model::binary::read_u64_be(&rest[..8])?);
            let total_len = model::binary::read_u32_be(&rest[8..12])? as usize;
            let chunk_count = model::binary::read_u32_be(&rest[12..16])?;
            let mut key_hash = [0u8; 32];
            key_hash.copy_from_slice(&rest[16..48]);
            let mut buf = Vec::with_capacity(total_len);
            for idx in 0..chunk_count {
                let ckey = branch_blob_chunk_key(table_id, &key_hash, idx)?;
                let chunk = get_key_in_tx(tx, chain, as_of_gen, &ckey)?
                    .ok_or_else(|| corrupt("missing branch blob chunk"))?;
                buf.extend_from_slice(&chunk);
            }
            if buf.len() != total_len {
                return Err(corrupt("branch chunked row length mismatch"));
            }
            decode_item_bytes(&buf)
        }
        _ => Err(corrupt("unknown stored branch row tag")),
    }
}

fn write_overlay_kv(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
    user_key: &[u8],
    val_opt: Option<&[u8]>,
    added_keys: &mut u64,
) -> Result<()> {
    let okey = branch_overlay_key(branch_id, user_key)?;
    if tx.get(&okey)?.is_none() {
        *added_keys = added_keys.saturating_add(1);
    }
    match val_opt {
        Some(v) => tx.put(&okey, &encode_live_overlay(v)?)?,
        None => tx.put(&okey, &[OVERLAY_TOMBSTONE])?,
    }
    Ok(())
}

pub(crate) fn apply_branch_transition(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    let meta_raw = tx
        .get(&branch_meta_key(branch_id))?
        .ok_or(Error::NotFound)?;
    let mut meta: BranchRef =
        serde_json::from_slice(&meta_raw).map_err(|e| Error::Backend(Box::new(e)))?;
    if meta.status != BranchStatus::Active {
        return Err(Error::Conflict(format!(
            "branch '{}' is not active",
            branch_id
        )));
    }
    let write_gen = tx.generation().saturating_add(1);
    let mut added = 0u64;
    let r_key = keys::row_key(schema.id, key)?;

    if let Some(item) = new_item {
        let extracted = TableKey::from_item(item, &schema.key_schema)?;
        if &extracted != key {
            return Err(Error::InvalidArgument(
                "item primary key attributes do not match target key",
            ));
        }
        let mut encoded = Vec::with_capacity(256);
        encoded.push(ROW_TAG_INLINE);
        encode_item_into(item, &mut encoded)?;
        if encoded.len() - 1 <= INLINE_ROW_LIMIT {
            write_overlay_kv(tx, branch_id, &r_key, Some(&encoded), &mut added)?;
        } else {
            let payload = &encoded[1..];
            let key_hash = *blake3::hash(&r_key).as_bytes();
            let chunk_count = u32::try_from(payload.chunks(BLOB_CHUNK_BYTES).len())
                .map_err(|_| Error::InvalidArgument("branch row chunks exceed u32"))?;
            for (idx, chunk) in payload.chunks(BLOB_CHUNK_BYTES).enumerate() {
                let ckey = branch_blob_chunk_key(schema.id, &key_hash, idx as u32)?;
                write_overlay_kv(tx, branch_id, &ckey, Some(chunk), &mut added)?;
            }
            let mut ptr = Vec::with_capacity(49);
            ptr.push(ROW_TAG_CHUNKED);
            ptr.extend_from_slice(&schema.id.get().to_be_bytes());
            ptr.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            ptr.extend_from_slice(&chunk_count.to_be_bytes());
            ptr.extend_from_slice(&key_hash);
            write_overlay_kv(tx, branch_id, &r_key, Some(&ptr), &mut added)?;
        }
    } else if old_item.is_some() {
        write_overlay_kv(tx, branch_id, &r_key, None, &mut added)?;
    }

    if !schema.lsis.is_empty() {
        let base_sk = key
            .sk
            .as_ref()
            .ok_or_else(|| Error::InvalidArgument("table with LSIs requires a base sort key"))?;
        for lsi in &schema.lsis {
            let lsi_id = keys::deterministic_index_id(&lsi.name);
            let old_sk = old_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .and_then(|v| v.as_key_scalar(lsi.sort_key.kind).ok());
            let new_sk = new_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .map(|v| v.as_key_scalar(lsi.sort_key.kind))
                .transpose()?;
            let old_k = old_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            let new_k = new_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            if let Some(ok) = &old_k
                && new_k.as_ref() != Some(ok)
            {
                write_overlay_kv(tx, branch_id, ok, None, &mut added)?;
            }
            if let (Some(nk), Some(item)) = (&new_k, new_item) {
                let enc = encode_lsi_value(item)?;
                write_overlay_kv(tx, branch_id, nk, Some(&enc), &mut added)?;
            }
        }
    }

    meta.overlay_key_count = meta.overlay_key_count.saturating_add(added);
    let encoded_meta = serde_json::to_vec(&meta).map_err(|e| Error::Backend(Box::new(e)))?;
    tx.put(&branch_meta_key(branch_id), &encoded_meta)?;
    let state_key = branch_state_key(branch_id);
    let mut state_bytes = [0u8; 24];
    if let Some(existing) = tx.get(&state_key)?
        && existing.len() == 24
    {
        state_bytes.copy_from_slice(&existing);
    }
    state_bytes[16..].copy_from_slice(&write_gen.to_be_bytes());
    tx.put(&state_key, &state_bytes)?;
    Ok(())
}
