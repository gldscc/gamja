//! Authoritative body roots from one immutable owner snapshot. No new Store admission or recovery.
use model::{DatasetId, Error, PreparedReceipt, Result};

const CATALOGUE: &[u8] = b"\x80pool/filesystem/";
const PAGE: usize = 128;
const PROTOCOL: &[u8] = b"\x81pool/protocol/v1/";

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
    if source.get(b"\x80pool/format")?.as_deref() != Some(b"gamja-native-pool/v1".as_slice()) {
        return Err(Error::Corruption("unsupported native pool snapshot".into()));
    }
    visit_protocol_receipts(source, emit)?;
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
    if source.get(CATALOGUE)?.is_some() {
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
            if key.len() != CATALOGUE.len() + 8 || value.as_slice() != b"v1" {
                return Err(Error::Corruption(
                    "invalid filesystem catalogue record".into(),
                ));
            }
            let dataset = DatasetId(u64::from_be_bytes(
                key[CATALOGUE.len()..].try_into().unwrap(),
            ));
            if dataset == crate::SYSTEM_DATASET {
                return Err(Error::Corruption(
                    "filesystem catalogue uses reserved protocol dataset".into(),
                ));
            }
            let mut namespace = [0; 19];
            namespace[..11].copy_from_slice(b"filesystem/");
            namespace[11..].copy_from_slice(&dataset.0.to_be_bytes());
            let transaction = kv::Database::read_from_snapshot(source.try_clone()?, &namespace)?;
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
        cursor = source.retain_bytes(&page.entries.last().unwrap().0)?;
        if page.next_cursor.is_none() {
            break;
        }
    }
    Ok(())
}

fn visit_protocol_receipts(
    source: &volume::Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    if source.get(PROTOCOL)?.is_some() {
        return Err(Error::Corruption("protocol record lacks scope".into()));
    }
    let mut after = source.retain_bytes(PROTOCOL)?;
    loop {
        let page = source.scan(Some(after.as_slice()), PAGE)?;
        for (key, row) in &page.entries {
            let Some(suffix) = key.strip_prefix(PROTOCOL) else {
                return Ok(());
            };
            let Some(&length) = suffix.first() else {
                return Err(Error::Corruption("protocol record lacks scope".into()));
            };
            let length = length as usize;
            if length == 0
                || length > 64
                || suffix.len() <= length + 2
                || suffix[length + 1] != 0
                || !suffix[1..=length]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                || std::str::from_utf8(&suffix[length + 2..]).is_err()
            {
                return Err(Error::Corruption(
                    "invalid protocol record scope/key".into(),
                ));
            }
            if let Some(receipt) = crate::protocol::Records::root_receipt(row)? {
                emit(RootReference {
                    receipt,
                    reason: RootReason::Live,
                })?;
            }
        }
        if page.next_cursor.is_none() {
            break;
        }
        let Some((last, _)) = page.entries.last() else {
            break;
        };
        after = source.retain_bytes(last)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
