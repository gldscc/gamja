use crate::{
    engine::{
        codec::{decode_row_from_write_tx_with_limit, row_is_expired, stored_row_logical_bytes},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{Item, MAX_ITEM_BYTES, TableId, TableKey};
use model::Result;

/// The physical row is retained for projections, byte accounting, and Slab release.
#[derive(Default)]
pub(crate) struct RowPreimage {
    pub(crate) item: Option<Item>,
    pub(crate) logical_bytes: usize,
    expired: bool,
}

impl RowPreimage {
    pub(crate) fn logical_item(&self) -> Option<&Item> {
        if self.expired {
            None
        } else {
            self.item.as_ref()
        }
    }
}

pub(crate) fn load_row_preimage_tx(
    tx: &TableWriteTx,
    row_key: &[u8],
    max_item_bytes: usize,
) -> Result<RowPreimage> {
    Ok(tx
        .with_value(row_key, |raw| {
            Ok(RowPreimage {
                item: Some(decode_row_from_write_tx_with_limit(
                    tx,
                    raw,
                    max_item_bytes,
                )?),
                logical_bytes: stored_row_logical_bytes(raw)?,
                expired: row_is_expired(raw),
            })
        })?
        .unwrap_or_default())
}

/// Reads an existing `Item` at `(table_id, key)` inside `tx`, returning `(old_item, logical_bytes)`.
pub fn load_row_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<(Item, usize)>> {
    load_row_tx_with_limit(tx, table_id, key, MAX_ITEM_BYTES)
}

/// Reads an existing `Item` at `(table_id, key)` inside `tx` enforcing `max_item_bytes`.
pub fn load_row_tx_with_limit(
    tx: &TableWriteTx,
    table_id: TableId,
    key: &TableKey,
    max_item_bytes: usize,
) -> Result<Option<(Item, usize)>> {
    let preimage = load_row_preimage_tx(tx, &keys::row_key(table_id, key)?, max_item_bytes)?;
    Ok(preimage.item.map(|item| (item, preimage.logical_bytes)))
}
