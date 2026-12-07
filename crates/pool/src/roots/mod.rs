//! Authoritative body roots from one immutable owner snapshot. No new Store admission or recovery.
use crate::owner::format::{self, FORMAT_KEY};
use model::{DatasetId, Error, PreparedReceipt, Result};

use crate::filesystem::{CATALOGUE, namespace, read_registration};
pub use crate::projection::visit_projection_live_receipts;
const PAGE: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootReason {
    Live,
    DecisionReplay,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootReference {
    pub receipt: PreparedReceipt,
    pub reason: RootReason,
}

/// Stream only current namespace objects, all persisted inode bases/dirty blocks, and replay
/// notifications. Historical operation/publication result pointers do not retain object bodies.
/// Pending Blob manifests are a separate collector responsibility. `source` must stay admitted
/// for this call; bounded clones share its fixed generation, even after ordinary admission closes.
pub fn visit_live_receipts(
    source: &volume::Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    if source
        .get_with(FORMAT_KEY, |raw| format::check(Some(raw)))?
        .is_none()
    {
        format::check(None)?;
    }
    crate::branch::visit_branch_live_receipts(source, emit)?;
    crate::backup::visit_worm_live_receipts(source, emit)?;
    visit_projection_live_receipts(source, emit)?;
    for namespace in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
        let transaction = kv::Database::read_from_snapshot(source.try_clone()?, namespace)?;
        metadata::visit_snapshot_receipts(&transaction, &mut |receipt| {
            emit(RootReference {
                receipt,
                reason: RootReason::Live,
            })
        })?;
        metadata::visit_snapshot_outbox_receipts(&transaction, &mut |receipt| {
            emit(RootReference {
                receipt,
                reason: RootReason::DecisionReplay,
            })
        })?;
    }
    if source.get_with(CATALOGUE, |_| Ok(()))?.is_some() {
        return Err(Error::Corruption(
            "filesystem catalogue key lacks dataset identity".into(),
        ));
    }
    let mut cursor = source.retain_bytes(CATALOGUE)?;
    loop {
        let page = source.scan(Some(cursor.as_slice()), PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(CATALOGUE) {
                return Ok(());
            }
            if key.len() != CATALOGUE.len() + 8 {
                return Err(Error::Corruption(
                    "invalid filesystem catalogue record".into(),
                ));
            }
            read_registration(Some(value.as_slice()))?;
            let dataset = DatasetId(model::binary::read_u64_be(&key[CATALOGUE.len()..])?);
            if dataset == crate::SYSTEM_DATASET {
                return Err(Error::Corruption(
                    "filesystem catalogue uses reserved protocol dataset".into(),
                ));
            }
            let transaction =
                kv::Database::read_from_snapshot(source.try_clone()?, &namespace(dataset))?;
            filesystem::roots::visit_snapshot_receipts(&transaction, dataset, &mut |root| {
                emit(RootReference {
                    receipt: root.receipt,
                    reason: match root.reason {
                        filesystem::roots::ReceiptReason::Live => RootReason::Live,
                        filesystem::roots::ReceiptReason::DecisionReplay => {
                            RootReason::DecisionReplay
                        }
                    },
                })
            })?;
        }
        let Some(last) = page.entries.last() else {
            break;
        };
        cursor = source.retain_bytes(&last.0)?;
        if page.next_cursor.is_none() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
