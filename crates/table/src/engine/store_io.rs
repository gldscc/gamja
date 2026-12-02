//! Bounded `volume::Store` range-scan utilities and SPFresh posting-list / directory I/O helpers.

use crate::{
    engine::{
        codec::{
            ROW_TAG_CHUNKED, decode_raw_or_chunked_snap, encode_raw_or_chunked_owned_tx,
            stored_row_logical_bytes,
        },
        write_tx::{TableWriteTx, load_extent_snap},
    },
    keys,
};
use contracts::table::TableId;
use model::Result;
use vector::spfresh::{CentroidDirectory, DIRECTORY_MAGIC, PostingList, PostingListId};
use volume::{Address, Snapshot, Transaction, extent::ExtentRef, tree::MAX_SCAN};

const EXTENT_FLAG_VEC_LIST: u32 = 1;
const EXTENT_FLAG_VEC_RAW: u32 = 2;

/// Scans keys in `[start_inclusive, end_exclusive)` (forward or reverse) across `volume::Snapshot`
/// pages bounded by `volume::tree::MAX_SCAN` (`128`), invoking `visit(key, value) -> Ok(true_to_continue)`.
pub fn scan_snapshot_range(
    snap: &Snapshot,
    start_inclusive: &[u8],
    end_exclusive: Option<&[u8]>,
    after_exclusive: Option<&[u8]>,
    forward: bool,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let mut cursor_buf = Vec::new();
    let mut has_cursor = true;
    if forward {
        match after_exclusive {
            Some(a) if a >= start_inclusive => cursor_buf.extend_from_slice(a),
            _ => {
                if let Some(val) = snap.get(start_inclusive)?
                    && !visit(start_inclusive, &val)?
                {
                    return Ok(());
                }
                cursor_buf.extend_from_slice(start_inclusive);
            }
        }
    } else {
        match after_exclusive {
            Some(b) => cursor_buf.extend_from_slice(b),
            None => match end_exclusive {
                Some(end) => cursor_buf.extend_from_slice(end),
                None => has_cursor = false,
            },
        }
    }

    loop {
        let cursor = has_cursor.then_some(cursor_buf.as_slice());
        let page = if forward {
            snap.scan(cursor, MAX_SCAN)?
        } else {
            snap.scan_reverse(cursor, MAX_SCAN)?
        };
        if page.entries.is_empty() {
            break;
        }
        let mut stop = false;
        for (k, v) in &page.entries {
            if forward {
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    stop = true;
                    break;
                }
            } else {
                if k.as_slice() < start_inclusive {
                    stop = true;
                    break;
                }
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    continue;
                }
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
                has_cursor = true;
            }
            None => break,
        }
    }
    Ok(())
}

/// Scans all `(key, value)` pairs strictly matching `prefix` in a `volume::Snapshot`.
pub fn scan_snapshot_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    after_exclusive: Option<&[u8]>,
    forward: bool,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    if forward {
        if after_exclusive.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
            || !snap.may_contain_prefix(prefix)
        {
            return Ok(());
        }
        let mut cursor_buf = Vec::new();
        let mut use_owned_cursor = false;
        loop {
            let cursor = if use_owned_cursor {
                Some(cursor_buf.as_slice())
            } else {
                after_exclusive
            };
            let page = snap.scan_prefix(prefix, cursor, MAX_SCAN)?;
            if page.entries.is_empty() {
                break;
            }
            for (k, v) in &page.entries {
                if !visit(k, v)? {
                    return Ok(());
                }
            }
            match page.next_cursor.as_deref() {
                Some(next) => {
                    cursor_buf.clear();
                    cursor_buf.extend_from_slice(next);
                    use_owned_cursor = true;
                }
                None => break,
            }
        }
        return Ok(());
    }

    let end = keys::prefix_end(prefix);
    scan_snapshot_range(
        snap,
        prefix,
        end.as_deref(),
        after_exclusive,
        forward,
        visit,
    )
}

/// Scans all `(key, value)` pairs strictly matching `prefix` inside an active `volume::Transaction`.
pub fn scan_tx_prefix(
    tx: &mut Transaction<'_>,
    prefix: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let end = keys::prefix_end(prefix);
    if let Some(val) = tx.get(prefix)?
        && !visit(prefix, &val)?
    {
        return Ok(());
    }
    let mut cursor_buf = Vec::new();
    let mut use_owned_cursor = false;
    loop {
        let cursor = if use_owned_cursor {
            cursor_buf.as_slice()
        } else {
            prefix
        };
        let page = tx.scan(Some(cursor), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let mut stop = false;
        for (k, v) in &page.entries {
            if let Some(end_bound) = end.as_deref()
                && k.as_slice() >= end_bound
            {
                stop = true;
                break;
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
                use_owned_cursor = true;
            }
            None => break,
        }
    }
    Ok(())
}

fn stored_spfresh_payload_bytes(raw: &[u8]) -> Result<u64> {
    if raw.first().copied() == Some(ROW_TAG_CHUNKED) {
        Ok(stored_row_logical_bytes(raw)? as u64)
    } else {
        Ok(raw.len() as u64)
    }
}

/// Codes-only `PostingList` loaded into RAM alongside its on-disk companion raw extent pointer.
pub struct LoadedPostingListCodes {
    pub list: PostingList,
    pub raw_base_addr: Option<Address>,
    pub raw_byte_len: u32,
}

/// Persists an encoded `PostingList` (`GJSPFR01`) as a 1-hop `\x82ext/vec/...` extent AND its
/// contiguous raw rerank vectors as a companion `\x82ext/vraw/...` extent (if non-empty),
/// returning `(old_logical_bytes, new_logical_bytes)` for incremental manifest byte accounting.
pub fn write_posting_list(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    list: &PostingList,
) -> Result<(u64, u64)> {
    let encoded = list.encode()?;
    let list_key = keys::vec_list_extent_key(table_id, vidx_id, list.list_id)?;
    let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list.list_id)?;

    let old_list_bytes = tx.extent_byte_len(&list_key)?.unwrap_or(0);
    let old_raw_bytes = tx.extent_byte_len(&raw_key)?.unwrap_or(0);
    let old_bytes = old_list_bytes.saturating_add(old_raw_bytes);

    let new_bytes = (encoded.len() as u64).saturating_add(list.raw_vecs.len() as u64);
    tx.put_extent_owned(list_key, encoded, EXTENT_FLAG_VEC_LIST)?;
    if !list.raw_vecs.is_empty() {
        tx.put_extent(&raw_key, &list.raw_vecs, EXTENT_FLAG_VEC_RAW)?;
    } else if old_raw_bytes > 0 {
        tx.delete_extent(&raw_key)?;
    }

    Ok((old_bytes, new_bytes))
}

/// Loads and verifies (`GJSPFR01` + BLAKE3) one full `PostingList` from its 1-hop `\x82ext/vec/` extent.
pub fn load_posting_list(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<PostingList> {
    let key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
    let (_ext, bytes) = load_extent_snap(snap, &key)?;
    PostingList::decode(&bytes)
}

/// Loads a `PostingList` for search, stripping `raw_vecs` from RAM and returning the companion
/// `\x82ext/vraw/` physical `Address` for batched direct-I/O reranking.
pub fn load_posting_list_codes_only(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<LoadedPostingListCodes> {
    let mut list = load_posting_list(snap, table_id, vidx_id, list_id)?;
    list.raw_vecs.clear();
    list.raw_vecs.shrink_to_fit();
    let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list_id)?;
    let (raw_base_addr, raw_byte_len) = match snap.get(&raw_key)? {
        Some(raw_ref) => {
            let ext = ExtentRef::decode(&raw_ref)?;
            (Some(ext.address), ext.byte_len)
        }
        None => (None, 0),
    };
    Ok(LoadedPostingListCodes {
        list,
        raw_base_addr,
        raw_byte_len,
    })
}

/// Deletes both `\x82ext/vec/...` and `\x82ext/vraw/...` 1-hop extent keys inside `tx`,
/// returning `old_logical_bytes`.
pub fn delete_posting_list(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<u64> {
    let list_key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
    let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list_id)?;
    let old_list_bytes = tx.extent_byte_len(&list_key)?.unwrap_or(0);
    let old_raw_bytes = tx.extent_byte_len(&raw_key)?.unwrap_or(0);
    if old_list_bytes > 0 {
        tx.delete_extent(&list_key)?;
    }
    if old_raw_bytes > 0 {
        tx.delete_extent(&raw_key)?;
    }
    Ok(old_list_bytes.saturating_add(old_raw_bytes))
}

/// Persists `CentroidDirectory` (`GJSPCD01`) under `\x82tbl/<tid>/meta/spfresh_dir/<vidx>`,
/// returning `(old_logical_bytes, new_logical_bytes)`.
pub fn write_centroid_directory_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    dir: &CentroidDirectory,
) -> Result<(u64, u64)> {
    let encoded = dir.encode()?;
    let new_bytes = encoded.len() as u64;
    let key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let old_raw = tx.get(&key)?;
    let old_bytes = old_raw
        .as_deref()
        .map(stored_spfresh_payload_bytes)
        .transpose()?
        .unwrap_or(0);
    let stored = encode_raw_or_chunked_owned_tx(tx, table_id, &key, encoded, old_raw.as_deref())?;
    tx.put_owned(key, stored)?;
    Ok((old_bytes, new_bytes))
}

/// Loads and verifies (`GJSPCD01` + BLAKE3) the `CentroidDirectory` from `snap`, if present.
pub fn load_centroid_directory(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<CentroidDirectory>> {
    let key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    let bytes = decode_raw_or_chunked_snap(snap, &raw)?;
    CentroidDirectory::decode(&bytes).map(Some)
}

/// Reads `CentroidDirectory::global_version` from `snap` without decoding centroids when inline.
pub fn peek_centroid_directory_version(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<u64>> {
    let key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    if raw.first().copied() != Some(ROW_TAG_CHUNKED)
        && raw.len() >= 56
        && raw[..8] == DIRECTORY_MAGIC
    {
        return Ok(Some(model::binary::read_u64_le(&raw[44..52])?));
    }
    let bytes = decode_raw_or_chunked_snap(snap, &raw)?;
    let dir = CentroidDirectory::decode(&bytes)?;
    Ok(Some(dir.global_version))
}
