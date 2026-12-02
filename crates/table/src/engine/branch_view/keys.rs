//! Key encoding, overlay value codecs, and `as_of` timestamp resolution for branch views.

use crate::{engine::codec::corrupt, keys};
use bytes::Bytes;
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus, MAIN_BRANCH,
        MAX_BRANCH_ID_BYTES, MAX_BRANCH_SCOPE_BYTES,
    },
    table::{TableBranchContext, TableId},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, seal_blake3_frame_with, verify_blake3_frame},
};
use volume::{Snapshot, Value, tree::MAX_KEY_BYTES};

const BRANCH_REF_MAGIC: &[u8; 6] = b"GJBR01";
const BRANCH_REF_VERSION: u16 = 1;
const BRANCH_REF_MIN_BODY_BYTES: usize = 2 + 2 + 1 + 1 + 2 + 8 * 4 + 1;

const BRANCH_PREFIX: &[u8] = b"\x82branch/";
pub(crate) const BRANCH_PIN_PREFIX: &[u8] = b"\x82branch_pin/";
pub(crate) const BRANCH_TS_PREFIX: &[u8] = b"\x82branch_ts/";
const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
pub(super) const BRANCH_HIST_PREFIX: &[u8] = b"\x82branch_hist/";
const BRANCH_STATE_PREFIX: &[u8] = b"\x82branch_state/";
pub(crate) const OVERLAY_TOMBSTONE: u8 = 0x00;
const OVERLAY_LIVE: u8 = 0x01;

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

pub(super) fn branch_state_key(branch_id: &BranchId) -> Vec<u8> {
    let mut k = Vec::with_capacity(BRANCH_STATE_PREFIX.len() + branch_id.as_bytes().len());
    k.extend_from_slice(BRANCH_STATE_PREFIX);
    k.extend_from_slice(branch_id.as_bytes());
    k
}

pub(super) fn branch_overlay_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut p = Vec::with_capacity(BRANCH_OVERLAY_PREFIX.len() + branch_id.as_bytes().len() + 1);
    p.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    p.extend_from_slice(branch_id.as_bytes());
    p.push(0);
    p
}

pub(crate) fn branch_overlay_key(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    let bid = branch_id.as_bytes();
    let total = BRANCH_OVERLAY_PREFIX.len() + bid.len() + 1 + user_key.len();
    if total > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch overlay key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(total);
    k.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    k.extend_from_slice(bid);
    k.push(0);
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

pub(super) fn branch_hist_prefix(user_key: &[u8]) -> Result<Vec<u8>> {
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
    let total = BRANCH_HIST_PREFIX.len() + user_key.len() + 9;
    if total > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch history key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(total);
    k.extend_from_slice(BRANCH_HIST_PREFIX);
    k.extend_from_slice(user_key);
    k.push(0);
    k.extend_from_slice(&write_gen.to_be_bytes());
    Ok(k)
}

pub(super) fn decode_branch_hist_key(key: &[u8]) -> Result<(&[u8], u64)> {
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

/// Validates and slices an owned [`volume::Value`] overlay entry into a zero-copy [`Bytes`] payload.
pub(super) fn decode_overlay_value_owner(raw: Value) -> Result<Option<Bytes>> {
    let is_live = decode_overlay_value(&raw)?.is_some();
    if is_live {
        Ok(Some(Bytes::from_owner(raw).slice(1..)))
    } else {
        Ok(None)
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

pub(super) fn branch_blob_chunk_key(
    table_id: TableId,
    key_hash: &[u8; 32],
    idx: u32,
) -> Result<Vec<u8>> {
    let mut out = keys::table_prefix(table_id)?;
    out.extend_from_slice(b"/blob/");
    out.extend_from_slice(key_hash);
    out.push(b'/');
    out.extend_from_slice(&idx.to_be_bytes());
    Ok(out)
}

pub(super) fn is_internal_branch_key(key: &[u8]) -> bool {
    key.starts_with(BRANCH_PREFIX)
        || key.starts_with(BRANCH_PIN_PREFIX)
        || key.starts_with(BRANCH_TS_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_HIST_PREFIX)
        || key.starts_with(BRANCH_STATE_PREFIX)
        || key == b"\x82branch_main/last_write_gen"
}

/// Encodes a [`BranchRef`] into the canonical `GJBR01` BLAKE3-sealed binary frame shared with `pool`.
pub(crate) fn encode_branch_ref(meta: &BranchRef) -> Result<Vec<u8>> {
    meta.scope.validate()?;
    seal_blake3_frame_with(BRANCH_REF_MAGIC, 96, |out| {
        let mut w = BinaryWriter::from_vec(std::mem::take(out));
        let res = (|| -> Result<()> {
            w.write_u16_be(BRANCH_REF_VERSION);
            w.write_str_u16(
                meta.branch_id.as_str(),
                MAX_BRANCH_ID_BYTES,
                "branch_id",
                Endian::Big,
            )?;
            w.write_opt_str_u16(
                meta.parent_branch.as_ref().map(BranchId::as_str),
                MAX_BRANCH_ID_BYTES,
                "parent_branch",
                Endian::Big,
            )?;
            let scope_tag = match &meta.scope {
                BranchScope::Bucket(_) => 0u8,
                BranchScope::Table(_) => 1u8,
                BranchScope::Volume(_) => 2u8,
                BranchScope::Namespace(_) => 3u8,
            };
            w.write_u8(scope_tag);
            w.write_str_u16(
                meta.scope.target(),
                MAX_BRANCH_SCOPE_BYTES,
                "branch_scope",
                Endian::Big,
            )?;
            w.write_u64_be(meta.base_generation);
            w.write_u64_be(meta.base_timestamp_ms);
            w.write_u64_be(meta.created_at_ms);
            w.write_u64_be(meta.overlay_key_count);
            w.write_u8(match meta.status {
                BranchStatus::Active => 0,
                BranchStatus::Merged => 1,
                BranchStatus::Deleted => 2,
            });
            Ok(())
        })();
        *out = w.into_bytes();
        res
    })
}

/// Decodes and BLAKE3-verifies a `GJBR01` [`BranchRef`] frame (hard-cut: rejects legacy JSON).
pub(crate) fn decode_branch_ref(bytes: &[u8]) -> Result<BranchRef> {
    let body = verify_blake3_frame(bytes, BRANCH_REF_MAGIC, BRANCH_REF_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "BranchRef");
    let version = r.read_u16_be()?;
    if version != BRANCH_REF_VERSION {
        return Err(Error::Corruption(format!(
            "corrupt BranchRef: unsupported version {version}"
        )));
    }
    let branch_id_str = r.read_str_u16(MAX_BRANCH_ID_BYTES, "branch_id", Endian::Big)?;
    let branch_id = BranchId::parse(branch_id_str)
        .map_err(|_| corrupt("invalid branch_id in BranchRef frame"))?;
    let parent_branch = r
        .read_opt_str_u16(MAX_BRANCH_ID_BYTES, "parent_branch", Endian::Big)?
        .map(|s| {
            BranchId::parse(s).map_err(|_| corrupt("invalid parent_branch in BranchRef frame"))
        })
        .transpose()?;
    let scope_tag = r.read_u8()?;
    let target = r
        .read_str_u16(MAX_BRANCH_SCOPE_BYTES, "branch_scope", Endian::Big)?
        .to_owned();
    let scope = match scope_tag {
        0 => BranchScope::Bucket(target),
        1 => BranchScope::Table(target),
        2 => BranchScope::Volume(target),
        3 => BranchScope::Namespace(target),
        other => {
            return Err(Error::Corruption(format!(
                "corrupt BranchRef: unknown scope tag {other}"
            )));
        }
    };
    scope
        .validate()
        .map_err(|_| corrupt("invalid scope in BranchRef frame"))?;
    let base_generation = r.read_u64_be()?;
    let base_timestamp_ms = r.read_u64_be()?;
    let created_at_ms = r.read_u64_be()?;
    let overlay_key_count = r.read_u64_be()?;
    let status = match r.read_u8()? {
        0 => BranchStatus::Active,
        1 => BranchStatus::Merged,
        2 => BranchStatus::Deleted,
        other => {
            return Err(Error::Corruption(format!(
                "corrupt BranchRef: unknown status tag {other}"
            )));
        }
    };
    r.finish()?;
    Ok(BranchRef {
        branch_id,
        parent_branch,
        scope,
        base_generation,
        base_timestamp_ms,
        created_at_ms,
        overlay_key_count,
        status,
    })
}
