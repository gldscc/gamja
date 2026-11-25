//! Typed collector access to native records; source reads never reopen Store admission.
pub(crate) use super::format::{
    Block, Locator, ManifestId, SCHEMA, SharedManifest, Stage, StageKind, handle,
};
pub(crate) use super::keys::{
    INDEX, LOCATOR, MANIFEST, PREFIX, SHARED_MANIFEST, STAGE, decode_locator,
    decode_shared_manifest_key, decode_stage, index, kind_prefix, locator, manifest_prefix, offset,
    shared_manifest, stage,
};
pub(crate) use super::read::{chunk, locator as read_locator};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use volume::Snapshot;

pub(crate) const RETIRED: &[u8] = b"\x80pool/retired-body/v1/";
pub(crate) fn retired_key(dataset: DatasetId, operation: OperationId) -> [u8; RETIRED.len() + 24] {
    let mut key = [0; RETIRED.len() + 24];
    key[..RETIRED.len()].copy_from_slice(RETIRED);
    key[RETIRED.len()..RETIRED.len() + 8].copy_from_slice(&dataset.0.to_be_bytes());
    key[RETIRED.len() + 8..].copy_from_slice(&operation.0.to_be_bytes());
    key
}
pub(crate) fn retired(
    snapshot: &Snapshot,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Option<PreparedReceipt>> {
    snapshot
        .get(&retired_key(dataset, operation))?
        .map(|value| decode_retired(dataset, operation, &value))
        .transpose()
}
pub(crate) fn encode_retired(receipt: &PreparedReceipt) -> [u8; 41] {
    let mut bytes = [0; 41];
    bytes[0] = 1;
    bytes[1..33].copy_from_slice(&receipt.content_hash.0);
    bytes[33..].copy_from_slice(&receipt.logical_bytes.to_be_bytes());
    bytes
}
pub(crate) fn decode_retired(
    dataset: DatasetId,
    operation: OperationId,
    bytes: &[u8],
) -> Result<PreparedReceipt> {
    if bytes.len() != 41 || bytes[0] != 1 {
        return Err(Error::Corruption("invalid retired body identity".into()));
    }
    Ok(PreparedReceipt {
        dataset_id: dataset,
        operation_id: operation,
        content_hash: ChunkId(bytes[1..33].try_into().unwrap()),
        logical_bytes: u64::from_be_bytes(bytes[33..].try_into().unwrap()),
    })
}
pub(crate) fn decode_retired_key(key: &[u8]) -> Result<(DatasetId, OperationId)> {
    let key = key
        .strip_prefix(RETIRED)
        .filter(|key| key.len() == 24)
        .ok_or_else(|| Error::Corruption("invalid retired body key".into()))?;
    Ok((
        DatasetId(u64::from_be_bytes(key[..8].try_into().unwrap())),
        OperationId(u128::from_be_bytes(key[8..].try_into().unwrap())),
    ))
}
pub(crate) fn decode_manifest_key(key: &[u8]) -> Result<(DatasetId, OperationId, u64)> {
    let prefix = kind_prefix(MANIFEST);
    let key = key
        .strip_prefix(prefix.as_slice())
        .filter(|key| key.len() == 32)
        .ok_or_else(|| Error::Corruption("invalid Manifest key".into()))?;
    Ok((
        DatasetId(u64::from_be_bytes(key[..8].try_into().unwrap())),
        OperationId(u128::from_be_bytes(key[8..24].try_into().unwrap())),
        u64::from_be_bytes(key[24..].try_into().unwrap()),
    ))
}
pub(crate) fn decode_index_key(key: &[u8]) -> Result<(DatasetId, ChunkId)> {
    let prefix = kind_prefix(INDEX);
    let key = key
        .strip_prefix(prefix.as_slice())
        .filter(|key| key.len() == 40)
        .ok_or_else(|| Error::Corruption("invalid native hash-index key".into()))?;
    Ok((
        DatasetId(u64::from_be_bytes(key[..8].try_into().unwrap())),
        ChunkId(key[8..].try_into().unwrap()),
    ))
}

pub(crate) fn encoded_chunk(source: &Snapshot, location: Locator) -> Result<Vec<u8>> {
    let mut encoded = vec![0; location.stored_bytes as usize];
    source.read_bytes(location.address, &mut encoded)?;
    let raw = ::blob::compression::decode_borrowed(
        location.codec,
        &encoded,
        location.logical_bytes as usize,
    )?;
    if ChunkId::from_bytes(&raw) != location.hash {
        return Err(Error::Corruption(
            "relocation source chunk digest mismatch".into(),
        ));
    }
    Ok(encoded)
}
