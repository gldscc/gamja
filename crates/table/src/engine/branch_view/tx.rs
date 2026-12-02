//! Transaction-scoped branch overlay reads, row decoding, and mutation transitions.

use super::{branch_blob_chunk_key, decode_branch_row};
use crate::{
    engine::codec::{INLINE_ROW_LIMIT, ROW_TAG_CHUNKED, ROW_TAG_INLINE, encode_lsi_value},
    keys,
};
use branch::{
    codec::{BranchInternalState, decode_branch_ref, encode_branch_ref},
    keys::{
        self as br_keys, OverlayEntry, branch_hist_key, branch_hist_prefix, branch_meta_key,
        branch_overlay_key, branch_state_key, decode_overlay_value, decode_overlay_value_owner,
    },
};
use bytes::Bytes;
use contracts::{
    branch::{BranchId, BranchSelector, BranchStatus},
    table::{Item, TableKey, TableSchema, encode_item_into},
};
use model::{Error, Result};
use volume::Transaction;

const BLOB_CHUNK_BYTES: usize = 48 * 1024;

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
) -> Result<Option<Bytes>> {
    for bid in chain {
        let okey = branch_overlay_key(bid, user_key)?;
        if let Some(raw) = tx.get(&okey)? {
            return decode_overlay_value_owner(raw);
        }
    }
    if tx.generation() == as_of_gen {
        return Ok(tx.get(user_key)?.map(Bytes::from_owner));
    }
    let hist_pfx = branch_hist_prefix(user_key)?;
    let mut cursor = branch_hist_key(user_key, as_of_gen)?;
    let page = tx.scan(Some(&cursor), 2)?;
    for (hk, hv) in &page.entries {
        if hk.starts_with(&hist_pfx) && hk.as_slice() > cursor.as_slice() {
            return match decode_overlay_value(hv)? {
                OverlayEntry::Live(bytes) => Ok(Some(Bytes::copy_from_slice(bytes))),
                OverlayEntry::Tombstone => Ok(None),
            };
        }
        cursor.clear();
        cursor.extend_from_slice(hk);
    }
    Ok(tx.get(user_key)?.map(Bytes::from_owner))
}

pub(crate) fn decode_row_in_tx(
    tx: &mut Transaction<'_>,
    chain: &[BranchId],
    as_of_gen: u64,
    raw: &[u8],
) -> Result<Item> {
    decode_branch_row(
        tx,
        raw,
        |tx, addr, buf| tx.read_bytes(addr, buf),
        |tx, ckey| get_key_in_tx(tx, chain, as_of_gen, ckey),
    )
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
        Some(v) => tx.put(&okey, &br_keys::encode_live_value(v)?)?,
        None => tx.put(&okey, &br_keys::encode_tombstone())?,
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
    let mut meta = decode_branch_ref(&meta_raw)?;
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
    let encoded_meta = encode_branch_ref(&meta)?;
    tx.put(&branch_meta_key(branch_id), &encoded_meta)?;
    let state_key = branch_state_key(branch_id);
    let mut state = match tx.get(&state_key)? {
        Some(existing) if existing.len() == BranchInternalState::ENCODED_BYTES => {
            BranchInternalState::decode(&existing)?
        }
        _ => BranchInternalState::default(),
    };
    state.last_overlay_gen = write_gen;
    tx.put(&state_key, &state.encode())?;
    Ok(())
}
