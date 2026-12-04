//! Codec, key envelopes, and Send+Sync trait adapters for object branches.

use contracts::{BlobPort, NamespacePort, shard::ReadBody};
use model::{
    ChunkId, DatasetId, Error, FileReference, MAX_META_BYTES, ObjectInfo, PreparedReceipt, Result,
};
use std::{io::Write, sync::Arc};

use super::branch::is_main_latest_selector;
use contracts::branch::{
    BRANCH_ENVELOPE_PREFIX, BRANCH_RECEIPT_MAGIC, BranchId, BranchSelector, MAIN_BRANCH,
};

const BRANCH_OBJ_PREFIX: &[u8] = b"\x82obj/";
const BRANCH_OBJ_RECORD_MAGIC: &[u8; 8] = &model::binary::Magic::BranchObjectRecord.as_8();
const TAG_DELETED: u8 = 0;
const TAG_LIVE_INLINE: u8 = 1;

/// Maximum inline object payload stored directly in a branch overlay entry.
/// Larger payloads use `BlobPort` + `put_receipt` when available.
pub const MAX_INLINE_BRANCH_OBJECT_BYTES: usize = 48 * 1024;

/// `BlobPort` adapter with `Send + Sync` bounds required by `ReadBody` and `ObjectService`.
pub trait SyncBlobPort: BlobPort + Send + Sync {}
impl<T: BlobPort + Send + Sync + ?Sized> SyncBlobPort for T {}

/// `NamespacePort` adapter with `Send + Sync` bounds required by `ObjectService`.
pub trait SyncNamespacePort: NamespacePort + Send + Sync {}
impl<T: NamespacePort + Send + Sync + ?Sized> SyncNamespacePort for T {}

/// Encode `(selector, key)` into an internal `ObjectService` branch envelope string.
pub fn encode_branch_object_key(selector: &BranchSelector, key: &str) -> Result<String> {
    selector.validate()?;
    if is_main_latest_selector(Some(selector)) {
        return Ok(key.to_owned());
    }
    if key.contains('\x1e') {
        return Err(Error::InvalidArgument(
            "object key must not contain control separator".into(),
        ));
    }
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    let encoded = format!("{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e{key}");
    if encoded.len() > 4096 {
        return Err(Error::InvalidArgument(
            "branch-qualified object key exceeds 4096 bytes".into(),
        ));
    }
    Ok(encoded)
}

/// Decode a branch-prefixed key envelope if present, returning `Ok(None)` for ordinary `main` keys.
pub fn decode_branch_object_key(raw_key: &str) -> Result<Option<(BranchSelector, &str)>> {
    let Some(rest) = raw_key.strip_prefix(BRANCH_ENVELOPE_PREFIX) else {
        return Ok(None);
    };
    let Some((branch_raw, rest)) = rest.split_once('\x1e') else {
        return Err(Error::InvalidArgument(
            "malformed branch key envelope".into(),
        ));
    };
    let Some((as_of_raw, inner_key)) = rest.split_once('\x1e') else {
        return Err(Error::InvalidArgument(
            "malformed branch key envelope".into(),
        ));
    };
    let branch_id = BranchId::parse(branch_raw)?;
    let as_of_ms = if as_of_raw.is_empty() {
        None
    } else {
        if !as_of_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidArgument(
                "invalid branch envelope as_of_ms".into(),
            ));
        }
        Some(
            as_of_raw
                .parse::<u64>()
                .map_err(|_| Error::InvalidArgument("invalid branch envelope as_of_ms".into()))?,
        )
    };
    let branch_name = (!branch_id.is_main()).then(|| branch_id.as_str().to_owned());
    Ok(Some((
        BranchSelector {
            branch_name,
            as_of_ms,
        },
        inner_key,
    )))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BranchObjectEntry {
    Deleted,
    LiveInline {
        size: u64,
        modified_secs: Option<u64>,
        content_hash: Option<ChunkId>,
        application_metadata: Vec<u8>,
        payload: Vec<u8>,
    },
    LiveReceipt {
        modified_secs: Option<u64>,
        application_metadata: Vec<u8>,
        receipt: PreparedReceipt,
    },
}

pub(crate) fn dataset_obj_prefix(dataset: DatasetId) -> Vec<u8> {
    let mut out = Vec::with_capacity(BRANCH_OBJ_PREFIX.len() + 9);
    out.extend_from_slice(BRANCH_OBJ_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out
}

pub(crate) fn dataset_obj_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    if key.is_empty() || key.len() > 4096 {
        return Err(Error::InvalidArgument(
            "object key must contain 1..=4096 UTF-8 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(BRANCH_OBJ_PREFIX.len() + 9 + key.len());
    out.extend_from_slice(BRANCH_OBJ_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(key.as_bytes());
    Ok(out)
}

pub(crate) fn encode_deleted_entry() -> Vec<u8> {
    let mut out = Vec::with_capacity(BRANCH_OBJ_RECORD_MAGIC.len() + 1);
    out.extend_from_slice(BRANCH_OBJ_RECORD_MAGIC);
    out.push(TAG_DELETED);
    out
}

pub(crate) fn encode_inline_entry(
    size: u64,
    modified_secs: Option<u64>,
    content_hash: Option<ChunkId>,
    application_metadata: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    model::validate_meta(application_metadata)?;
    if payload.len() > MAX_INLINE_BRANCH_OBJECT_BYTES {
        return Err(Error::InvalidArgument(
            "inline branch object payload exceeds limit".into(),
        ));
    }
    let total = BRANCH_OBJ_RECORD_MAGIC.len()
        + 1
        + 8
        + 1
        + 8
        + 1
        + 32
        + 4
        + application_metadata.len()
        + 4
        + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BRANCH_OBJ_RECORD_MAGIC);
    out.push(TAG_LIVE_INLINE);
    out.extend_from_slice(&size.to_be_bytes());
    match modified_secs {
        Some(ts) => {
            out.push(1);
            out.extend_from_slice(&ts.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    match content_hash {
        Some(h) => {
            out.push(1);
            out.extend_from_slice(&h.0);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
    out.extend_from_slice(
        &model::binary::checked_u32_len(
            application_metadata.len(),
            "branch object application metadata",
        )?
        .to_be_bytes(),
    );
    out.extend_from_slice(application_metadata);
    out.extend_from_slice(
        &model::binary::checked_u32_len(payload.len(), "branch object inline payload")?
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn encode_receipt_entry_meta(
    modified_secs: Option<u64>,
    application_metadata: &[u8],
) -> Result<Vec<u8>> {
    model::validate_meta(application_metadata)?;
    let mut out = Vec::with_capacity(1 + 8 + 4 + application_metadata.len());
    match modified_secs {
        Some(ts) => {
            out.push(1);
            out.extend_from_slice(&ts.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    out.extend_from_slice(
        &model::binary::checked_u32_len(
            application_metadata.len(),
            "branch receipt application metadata",
        )?
        .to_be_bytes(),
    );
    out.extend_from_slice(application_metadata);
    Ok(out)
}

fn decode_receipt_payload_bytes(raw: &[u8]) -> Result<Option<(PreparedReceipt, &[u8])>> {
    const HEADER: usize = BRANCH_RECEIPT_MAGIC.len() + 8 + 16 + 32 + 8;
    let Some(rest) = raw.strip_prefix(BRANCH_RECEIPT_MAGIC) else {
        return Ok(None);
    };
    if rest.len() < HEADER - BRANCH_RECEIPT_MAGIC.len() {
        return Err(Error::Corruption("truncated branch receipt payload".into()));
    }
    let dataset_id = DatasetId(model::binary::read_u64_be(&rest[..8])?);
    let operation_id = model::OperationId(model::binary::read_u128_be(&rest[8..24])?);
    let content_hash = ChunkId(model::binary::read_bytes::<32>(&rest[24..56])?);
    let logical_bytes = model::binary::read_u64_be(&rest[56..64])?;
    Ok(Some((
        PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash,
            logical_bytes,
        },
        &rest[64..],
    )))
}

pub(crate) fn decode_branch_entry(raw: &[u8]) -> Result<BranchObjectEntry> {
    if let Some((receipt, meta_bytes)) = decode_receipt_payload_bytes(raw)? {
        if meta_bytes.len() < 13 {
            return Err(Error::Corruption("truncated branch receipt meta".into()));
        }
        let modified_secs = match meta_bytes[0] {
            0 => None,
            1 => Some(model::binary::read_u64_be(&meta_bytes[1..9])?),
            _ => return Err(Error::Corruption("invalid modified flag".into())),
        };
        let meta_len =
            u32::from_be_bytes(model::binary::read_bytes::<4>(&meta_bytes[9..13])?) as usize;
        if meta_len > MAX_META_BYTES || meta_bytes.len() != 13 + meta_len {
            return Err(Error::Corruption("invalid branch receipt meta len".into()));
        }
        return Ok(BranchObjectEntry::LiveReceipt {
            modified_secs,
            application_metadata: meta_bytes[13..].to_vec(),
            receipt,
        });
    }

    let Some(rest) = raw.strip_prefix(BRANCH_OBJ_RECORD_MAGIC) else {
        return Err(Error::Corruption(
            "invalid branch object record magic".into(),
        ));
    };
    let Some((&tag, body)) = rest.split_first() else {
        return Err(Error::Corruption("truncated branch object tag".into()));
    };
    match tag {
        TAG_DELETED => {
            if !body.is_empty() {
                return Err(Error::Corruption("invalid branch object delete tag".into()));
            }
            Ok(BranchObjectEntry::Deleted)
        }
        TAG_LIVE_INLINE => {
            if body.len() < 8 + 1 + 8 + 1 + 32 + 4 + 4 {
                return Err(Error::Corruption("truncated inline branch object".into()));
            }
            let size = model::binary::read_u64_be(&body[..8])?;
            let modified_secs = match body[8] {
                0 => None,
                1 => Some(model::binary::read_u64_be(&body[9..17])?),
                _ => return Err(Error::Corruption("invalid modified flag".into())),
            };
            let content_hash = match body[17] {
                0 => None,
                1 => Some(ChunkId(model::binary::read_bytes::<32>(&body[18..50])?)),
                _ => return Err(Error::Corruption("invalid hash flag".into())),
            };
            let meta_len =
                u32::from_be_bytes(model::binary::read_bytes::<4>(&body[50..54])?) as usize;
            let meta_end = 54usize
                .checked_add(meta_len)
                .filter(|&end| meta_len <= MAX_META_BYTES && end + 4 <= body.len())
                .ok_or_else(|| Error::Corruption("invalid branch object metadata len".into()))?;
            let application_metadata = body[54..meta_end].to_vec();
            let payload_len = u32::from_be_bytes(model::binary::read_bytes::<4>(
                &body[meta_end..meta_end + 4],
            )?) as usize;
            if meta_end + 4 + payload_len != body.len() {
                return Err(Error::Corruption(
                    "invalid branch object payload len".into(),
                ));
            }
            Ok(BranchObjectEntry::LiveInline {
                size,
                modified_secs,
                content_hash,
                application_metadata,
                payload: body[meta_end + 4..].to_vec(),
            })
        }
        _ => Err(Error::Corruption("unknown branch object tag".into())),
    }
}

pub(crate) fn entry_to_object_info(
    dataset: DatasetId,
    key: &str,
    as_of_gen: u64,
    entry: &BranchObjectEntry,
) -> Result<Option<ObjectInfo>> {
    match entry {
        BranchObjectEntry::Deleted => Ok(None),
        BranchObjectEntry::LiveInline {
            size,
            modified_secs,
            content_hash,
            application_metadata,
            ..
        } => {
            let hash_bytes = content_hash.unwrap_or_else(|| ChunkId::from_bytes(key.as_bytes()));
            let info = ObjectInfo::from_file(
                dataset,
                key.to_owned(),
                FileReference {
                    export_id: [0xB4; 16],
                    inode: u64::from_be_bytes(model::binary::read_bytes::<8>(&hash_bytes.0[..8])?)
                        .max(1),
                    generation: as_of_gen.max(1),
                    change: 1,
                },
                *size,
                *content_hash,
                application_metadata.clone(),
                *modified_secs,
            )?;
            Ok(Some(info))
        }
        BranchObjectEntry::LiveReceipt {
            modified_secs: _,
            application_metadata,
            receipt,
        } => {
            let info = ObjectInfo::from_blob(
                model::CommittedObject {
                    dataset_id: dataset,
                    key: key.to_owned(),
                    generation: as_of_gen.max(1),
                    receipt: receipt.clone(),
                },
                application_metadata.clone(),
            )?;
            Ok(Some(info))
        }
    }
}

pub(crate) struct InlineReadBody {
    pub(crate) object: ObjectInfo,
    pub(crate) payload: Arc<Vec<u8>>,
}

impl ReadBody for InlineReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|&e| e <= self.object.size)
            .ok_or(Error::InvalidArgument("read exceeds object size".into()))?;
        output.write_all(&self.payload[offset as usize..end as usize])?;
        Ok(())
    }
}

pub(crate) struct ReceiptReadBody {
    pub(crate) blob: Arc<dyn SyncBlobPort>,
    pub(crate) receipt: PreparedReceipt,
}

impl ReadBody for ReceiptReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.blob.read_range(&self.receipt, offset, length, output)
    }
}
