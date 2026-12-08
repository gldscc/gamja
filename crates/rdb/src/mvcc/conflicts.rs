//! SI write-write and SSI rw-antidependency conflict validation for committed MVCC history.

use super::{TxState, UniqueReservationKey};
use contracts::rdb::{RdbError, RdbIsolationLevel, RdbResult, RdbTxId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Default)]
pub(super) struct LockEntry {
    pub(super) exclusive: Option<RdbTxId>,
    pub(super) shared: BTreeSet<RdbTxId>,
}

pub(super) fn release_unique_reservations_keys<'a>(
    reservations: &mut BTreeMap<UniqueReservationKey, RdbTxId>,
    tx_id: RdbTxId,
    keys: impl IntoIterator<Item = &'a UniqueReservationKey>,
) {
    for key in keys {
        if reservations.get(key) == Some(&tx_id) {
            reservations.remove(key);
        }
    }
}

pub(super) fn release_locks_inner(locks: &mut BTreeMap<Vec<u8>, LockEntry>, tx_id: RdbTxId) {
    locks.retain(|_, entry| {
        if entry.exclusive == Some(tx_id) {
            entry.exclusive = None;
        }
        entry.shared.remove(&tx_id);
        entry.exclusive.is_some() || !entry.shared.is_empty()
    });
}

#[derive(Clone, Debug)]
pub(super) struct CommittedTxRecord {
    pub(super) commit_seq: u64,
    pub(super) start_seq: u64,
    pub(super) write_keys: BTreeSet<Vec<u8>>,
    pub(super) read_keys: BTreeSet<Vec<u8>>,
    pub(super) read_prefixes: BTreeSet<Vec<u8>>,
}

fn key_matches_reads(
    key: &[u8],
    read_keys: &BTreeSet<Vec<u8>>,
    read_prefixes: &BTreeSet<Vec<u8>>,
) -> bool {
    if read_keys.contains(key) {
        return true;
    }
    read_prefixes.iter().any(|pfx| key.starts_with(pfx))
}

pub(super) fn validate_mvcc_conflicts(
    tx: &TxState,
    history: &VecDeque<CommittedTxRecord>,
) -> RdbResult<()> {
    if tx.writes.is_empty() {
        return Ok(());
    }
    for committed in history {
        if committed.commit_seq <= tx.start_seq {
            continue;
        }
        if matches!(
            tx.isolation,
            RdbIsolationLevel::RepeatableRead | RdbIsolationLevel::Serializable
        ) && tx.writes.keys().any(|k| committed.write_keys.contains(k))
        {
            return Err(RdbError::serialization_failure(
                "could not serialize access due to concurrent update (write-write conflict)",
            ));
        }

        if tx.isolation == RdbIsolationLevel::Serializable {
            let concurrent_overlap = committed.commit_seq > tx.start_seq;
            if concurrent_overlap {
                let tx_read_conflict = committed
                    .write_keys
                    .iter()
                    .any(|wk| key_matches_reads(wk, &tx.read_keys, &tx.read_prefixes));
                let committed_read_conflict = tx.writes.keys().any(|wk| {
                    key_matches_reads(wk, &committed.read_keys, &committed.read_prefixes)
                });
                if tx_read_conflict
                    && (committed_read_conflict || committed.start_seq <= tx.start_seq)
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to read/write dependencies among transactions (SSI)",
                    ));
                }
            }
        }
    }
    Ok(())
}
