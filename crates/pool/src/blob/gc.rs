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

/// Marker of every "verified native chunk was retired" `Conflict`: a GC retired the chunk a
/// prepared/encoded body still referenced, so the caller must encode/prepare again.
pub(crate) const CHUNK_RETIRED: &str = "verified native chunk was retired";

/// What the caller must do after a [`CHUNK_RETIRED`] conflict (selects the exact wire text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChunkRetired {
    /// Clone source chunk vanished from the index.
    Source,
    /// Encoded body must be encoded again after GC.
    EncodeAgain,
    /// Prepared body must be prepared again.
    PrepareAgain,
    /// The bounded re-encode retry loop gave up.
    RetryExhausted,
}

impl ChunkRetired {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Source => "verified native chunk was retired",
            Self::EncodeAgain => "verified native chunk was retired; encode again after GC",
            Self::PrepareAgain => "verified native chunk was retired; prepare again",
            Self::RetryExhausted => "verified native chunk was retired; retry exhausted",
        }
    }
}

impl From<ChunkRetired> for Error {
    fn from(retired: ChunkRetired) -> Self {
        Error::Conflict(retired.message().into())
    }
}

/// Returns `true` when `error` is a retired-native-chunk conflict (any [`ChunkRetired`] text).
pub(crate) fn is_chunk_retired(error: &Error) -> bool {
    matches!(error, Error::Conflict(m) if m.starts_with(CHUNK_RETIRED))
}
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
        content_hash: ChunkId(model::binary::read_bytes::<32>(&bytes[1..33])?),
        logical_bytes: model::binary::read_u64_be(&bytes[33..])?,
    })
}
pub(crate) fn decode_retired_key(key: &[u8]) -> Result<(DatasetId, OperationId)> {
    let key = key
        .strip_prefix(RETIRED)
        .filter(|key| key.len() == 24)
        .ok_or_else(|| Error::Corruption("invalid retired body key".into()))?;
    Ok((
        DatasetId(model::binary::read_u64_be(&key[..8])?),
        OperationId(model::binary::read_u128_be(&key[8..])?),
    ))
}
pub(crate) fn decode_manifest_key(key: &[u8]) -> Result<(DatasetId, OperationId, u64)> {
    let prefix = kind_prefix(MANIFEST);
    let key = key
        .strip_prefix(prefix.as_slice())
        .filter(|key| key.len() == 32)
        .ok_or_else(|| Error::Corruption("invalid Manifest key".into()))?;
    Ok((
        DatasetId(model::binary::read_u64_be(&key[..8])?),
        OperationId(model::binary::read_u128_be(&key[8..24])?),
        model::binary::read_u64_be(&key[24..])?,
    ))
}
pub(crate) fn decode_index_key(key: &[u8]) -> Result<(DatasetId, ChunkId)> {
    let prefix = kind_prefix(INDEX);
    let key = key
        .strip_prefix(prefix.as_slice())
        .filter(|key| key.len() == 40)
        .ok_or_else(|| Error::Corruption("invalid native hash-index key".into()))?;
    Ok((
        DatasetId(model::binary::read_u64_be(&key[..8])?),
        ChunkId(model::binary::read_bytes::<32>(&key[8..])?),
    ))
}

pub(crate) fn encoded_chunk(source: &Snapshot, location: Locator) -> Result<Vec<u8>> {
    let mut encoded = vec![0; location.stored_bytes as usize];
    source.read_bytes(location.address, &mut encoded)?;
    let raw = super::compression::decode_borrowed(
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

#[cfg(test)]
mod chunk_retired_tests {
    use super::*;

    #[test]
    fn every_chunk_retired_text_is_classified() {
        for retired in [
            ChunkRetired::Source,
            ChunkRetired::EncodeAgain,
            ChunkRetired::PrepareAgain,
            ChunkRetired::RetryExhausted,
        ] {
            assert!(retired.message().starts_with(CHUNK_RETIRED));
            assert!(is_chunk_retired(&retired.into()));
        }
        assert!(!is_chunk_retired(&Error::Corruption(CHUNK_RETIRED.into())));
        assert!(!is_chunk_retired(&Error::Conflict("other".into())));
    }
}
