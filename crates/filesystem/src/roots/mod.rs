//! Receipt reachability from one supplied immutable table snapshot. No open/reconcile/write path.
use crate::{format::*, model::Kind, store::export_identity_in};
use ::model::{DatasetId, Error, PreparedReceipt, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptReason {
    Live,
    DecisionReplay,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRoot {
    pub receipt: PreparedReceipt,
    pub reason: ReceiptReason,
}
fn corrupt(message: &str) -> Error {
    Error::Corruption(message.to_owned())
}
fn decode_error(error: crate::model::Error) -> Error {
    match error {
        crate::model::Error::Storage(error) => error,
        _ => corrupt("invalid filesystem snapshot record"),
    }
}
fn emit_receipt(
    receipt: PreparedReceipt,
    dataset: DatasetId,
    reason: ReceiptReason,
    emit: &mut dyn FnMut(ReceiptRoot) -> Result<()>,
) -> Result<()> {
    if receipt.dataset_id != dataset {
        return Err(corrupt(
            "filesystem root receipt belongs to another dataset",
        ));
    }
    emit(ReceiptRoot { receipt, reason })
}

/// All persisted inode bases and dirty blocks remain roots, including private stages and unlinked
/// open/grace-protected inodes. Outstanding finalization notifications are replay-only references.
pub fn visit_snapshot_receipts(
    tx: &kv::ReadTransaction,
    dataset: DatasetId,
    emit: &mut dyn FnMut(ReceiptRoot) -> Result<()>,
) -> Result<()> {
    let system = tx.open_table(SYSTEM)?;
    export_identity_in(&system, dataset).map_err(decode_error)?;
    if system
        .get("object_publication_version")?
        .is_some_and(|v| v.value() != 1)
    {
        return Err(corrupt("unsupported filesystem publication feature"));
    }
    let nodes = tx.open_table(NODES)?;
    let mut count = 0u64;
    let mut root = false;
    for row in nodes.iter()? {
        let (key, value) = row?;
        let node = decode_node(value.value()).map_err(decode_error)?;
        if key.value() != node.attrs.inode {
            return Err(corrupt("inode key/identity mismatch"));
        }
        if node.attrs.inode == 1 {
            if node.attrs.kind != Kind::Directory || node.parent != 1 {
                return Err(corrupt("invalid filesystem root inode"));
            }
            root = true;
        }
        if let Some(receipt) = node.base {
            emit_receipt(receipt, dataset, ReceiptReason::Live, emit)?;
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("inode row count overflow"))?;
    }
    if !root || count != nodes.len()? {
        return Err(corrupt("filesystem inode roots incomplete"));
    }
    let blocks = tx.open_table(BLOCKS)?;
    count = 0;
    // Byte-ordered block keys group rows by their big-endian inode prefix.
    let mut validated_inode = None;
    for row in blocks.iter()? {
        let (key, value) = row?;
        let key = key.value();
        if key.len() != 16 {
            return Err(corrupt("invalid dirty block key"));
        }
        let inode = u64::from_be_bytes(key[..8].try_into().unwrap());
        if validated_inode != Some(inode) {
            let owner = nodes
                .get(inode)?
                .ok_or_else(|| corrupt("dirty block points to missing inode"))?;
            let node = decode_node(owner.value()).map_err(decode_error)?;
            if node.attrs.inode != inode || node.attrs.kind != Kind::File {
                return Err(corrupt("invalid dirty block owner"));
            }
            validated_inode = Some(inode);
        }
        let receipt = decode_receipt(value.value()).map_err(decode_error)?;
        if receipt.logical_bytes > BLOCK_BYTES as u64 {
            return Err(corrupt("oversized dirty block receipt"));
        }
        emit_receipt(receipt, dataset, ReceiptReason::Live, emit)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("block row count overflow"))?;
    }
    if count != blocks.len()? {
        return Err(corrupt("dirty block row count mismatch"));
    }
    let stages = tx.open_table(STAGES)?;
    count = 0;
    for row in stages.iter()? {
        let (key, value) = row?;
        if value.value() != [1] {
            return Err(corrupt("invalid private stage marker"));
        }
        let node = nodes
            .get(key.value())?
            .ok_or_else(|| corrupt("private stage has no inode"))?;
        let node = decode_node(node.value()).map_err(decode_error)?;
        if node.attrs.inode != key.value() || node.attrs.kind != Kind::File || node.attrs.nlink != 0
        {
            return Err(corrupt("invalid private stage inode"));
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("stage row count overflow"))?;
    }
    if count != stages.len()? {
        return Err(corrupt("private stage row count mismatch"));
    }
    let decisions = tx.open_table(DECISIONS)?;
    count = 0;
    for row in decisions.iter()? {
        let (key, value) = row?;
        let key = key.value();
        if key.len() != 24 {
            return Err(corrupt("invalid decision replay key"));
        }
        let receipt = decode_receipt(value.value()).map_err(decode_error)?;
        if key[..8] != receipt.dataset_id.0.to_be_bytes()
            || key[8..] != receipt.operation_id.0.to_be_bytes()
        {
            return Err(corrupt("decision replay receipt identity mismatch"));
        }
        emit_receipt(receipt, dataset, ReceiptReason::DecisionReplay, emit)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("decision row count overflow"))?;
    }
    if count != decisions.len()? {
        return Err(corrupt("decision replay row count mismatch"));
    }
    Ok(())
}
