//! Split-fence loading and partition range checks for transactions and snapshots.

use crate::{
    engine::{codec::SplitFenceState, write_tx::TableWriteTx},
    keys,
};
use contracts::table::{KeyScalar, TableId};
use model::Result;

/// Loads `SplitFenceState` from `tx`, defaulting to unbounded epoch 1 if unset.
pub fn load_split_state_tx(tx: &TableWriteTx, table_id: TableId) -> Result<SplitFenceState> {
    let key = keys::meta_key(table_id, b"split_state")?;
    Ok(tx
        .with_value(&key, SplitFenceState::decode)?
        .unwrap_or_default())
}

/// Loads `SplitFenceState` from `snap`, defaulting to unbounded epoch 1 if unset.
pub fn load_split_state_snapshot(
    snap: &volume::Snapshot,
    table_id: TableId,
) -> Result<SplitFenceState> {
    let key = keys::meta_key(table_id, b"split_state")?;
    Ok(snap
        .get_with(&key, SplitFenceState::decode)?
        .unwrap_or_default())
}

/// Verifies that `pk` falls inside `fence`'s active split range for `table_id`.
pub fn check_split_range(fence: &SplitFenceState, table_id: TableId, pk: &KeyScalar) -> Result<()> {
    let pk_ord = pk.encode_order_key()?;
    if !fence.contains(&pk_ord) {
        return Err(contracts::table::partition_out_of_split_range(
            table_id,
            fence.epoch,
        ));
    }
    Ok(())
}

/// Verifies that `pk` is within the active non-sealed split range for `table_id`.
pub fn enforce_split_range_tx(tx: &TableWriteTx, table_id: TableId, pk: &KeyScalar) -> Result<()> {
    let fence = load_split_state_tx(tx, table_id)?;
    check_split_range(&fence, table_id, pk)
}

/// Verifies against a `volume::Snapshot` that `pk` is within the active non-sealed split range.
pub fn enforce_split_range_snapshot(
    snap: &volume::Snapshot,
    table_id: TableId,
    pk: &KeyScalar,
) -> Result<()> {
    let fence = load_split_state_snapshot(snap, table_id)?;
    check_split_range(&fence, table_id, pk)
}
