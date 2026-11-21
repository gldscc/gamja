use ::blob::{chunking, compression};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use volume::Address;

pub const LEGACY_SCHEMA: &[u8] = b"native-blob-v1;cdc=16384/65536/262144;codec=zstd\n";
pub const SCHEMA: &[u8] = b"native-blob-v2;cdc=16384/65536/262144;codec=zstd;shared-manifest=2\n";
pub const MAX_BLOCK_CHUNKS: usize = 16;
pub(crate) fn corrupt(message: &str) -> Error {
    Error::Corruption(message.into())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageKind {
    Pending,
    Prepared,
    Committed,
    Aborted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ManifestId(pub u128);
impl From<OperationId> for ManifestId {
    fn from(operation: OperationId) -> Self {
        Self(operation.0)
    }
}
#[derive(Clone, Debug)]
pub(crate) struct Stage {
    pub kind: StageKind,
    pub epoch: u64,
    pub logical: u64,
    pub chunks: u64,
    pub hash: ChunkId,
    pub shared: Option<ManifestId>,
}
impl Stage {
    pub(crate) const INLINE_BYTES: usize = 61;
    pub fn pending(epoch: u64) -> Self {
        Self {
            kind: StageKind::Pending,
            epoch,
            logical: 0,
            chunks: 0,
            hash: ChunkId([0; 32]),
            shared: None,
        }
    }
    pub fn manifest_id(&self, operation: OperationId) -> ManifestId {
        self.shared.unwrap_or(operation.into())
    }
    pub fn encode(&self) -> Encoded<77> {
        let mut b = [0; 77];
        b[..4].copy_from_slice(if self.shared.is_some() {
            b"NBS2"
        } else {
            b"NBS1"
        });
        b[4] = match self.kind {
            StageKind::Pending => 0,
            StageKind::Prepared => 1,
            StageKind::Committed => 2,
            StageKind::Aborted => 3,
        };
        b[5..13].copy_from_slice(&self.epoch.to_be_bytes());
        b[13..21].copy_from_slice(&self.logical.to_be_bytes());
        b[21..29].copy_from_slice(&self.chunks.to_be_bytes());
        b[29..61].copy_from_slice(&self.hash.0);
        if let Some(id) = self.shared {
            b[61..].copy_from_slice(&id.0.to_be_bytes());
        }
        Encoded {
            bytes: b,
            length: if self.shared.is_some() {
                77
            } else {
                Self::INLINE_BYTES
            },
        }
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if !((b.len() == 61 && &b[..4] == b"NBS1") || (b.len() == 77 && &b[..4] == b"NBS2")) {
            return Err(corrupt("invalid native stage format"));
        }
        let kind = match b[4] {
            0 => StageKind::Pending,
            1 => StageKind::Prepared,
            2 => StageKind::Committed,
            3 => StageKind::Aborted,
            _ => return Err(corrupt("invalid native stage kind")),
        };
        let stage = Self {
            kind,
            epoch: u64::from_be_bytes(b[5..13].try_into().unwrap()),
            logical: u64::from_be_bytes(b[13..21].try_into().unwrap()),
            chunks: u64::from_be_bytes(b[21..29].try_into().unwrap()),
            hash: ChunkId(b[29..61].try_into().unwrap()),
            shared: if b.len() == 77 {
                Some(ManifestId(u128::from_be_bytes(b[61..].try_into().unwrap())))
            } else {
                None
            },
        };
        if stage.shared.is_some() && kind == StageKind::Pending {
            return Err(corrupt("shared native stage cannot be pending"));
        }
        if stage.epoch == 0
            || (stage.logical == 0) != (stage.chunks == 0)
            || stage.chunks > stage.logical
        {
            return Err(corrupt("invalid native stage counters"));
        }
        if matches!(kind, StageKind::Prepared | StageKind::Committed)
            && stage.logical == 0
            && stage.hash != ChunkId::from_bytes(&[])
        {
            return Err(corrupt("invalid empty stream digest"));
        }
        Ok(stage)
    }
    pub fn receipt(
        &self,
        dataset_id: DatasetId,
        operation_id: OperationId,
    ) -> Result<PreparedReceipt> {
        if !matches!(self.kind, StageKind::Prepared | StageKind::Committed) {
            return Err(Error::NotFound);
        }
        Ok(PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash: self.hash,
            logical_bytes: self.logical,
        })
    }
}
pub(crate) struct Encoded<const CAPACITY: usize> {
    bytes: [u8; CAPACITY],
    length: usize,
}
impl<const CAPACITY: usize> std::ops::Deref for Encoded<CAPACITY> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedManifest {
    pub logical: u64,
    pub chunks: u64,
    pub hash: ChunkId,
}
impl SharedManifest {
    pub(crate) fn from_stage(stage: &Stage) -> Self {
        Self {
            logical: stage.logical,
            chunks: stage.chunks,
            hash: stage.hash,
        }
    }
    pub(crate) fn check_stage(&self, stage: &Stage) -> Result<()> {
        if *self != Self::from_stage(stage) {
            return Err(corrupt("shared Manifest and stage dimensions differ"));
        }
        Ok(())
    }
    pub fn encode(&self) -> [u8; 49] {
        let mut bytes = [0; 49];
        bytes[0] = 1;
        bytes[1..9].copy_from_slice(&self.logical.to_be_bytes());
        bytes[9..17].copy_from_slice(&self.chunks.to_be_bytes());
        bytes[17..].copy_from_slice(&self.hash.0);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 49 || bytes[0] != 1 {
            return Err(corrupt("invalid shared Manifest header"));
        }
        let value = Self {
            logical: u64::from_be_bytes(bytes[1..9].try_into().unwrap()),
            chunks: u64::from_be_bytes(bytes[9..17].try_into().unwrap()),
            hash: ChunkId(bytes[17..].try_into().unwrap()),
        };
        if (value.logical == 0) != (value.chunks == 0)
            || value.chunks > value.logical
            || (value.logical == 0 && value.hash != ChunkId::from_bytes(&[]))
        {
            return Err(corrupt("invalid shared Manifest dimensions"));
        }
        Ok(value)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locator {
    pub dataset_id: DatasetId,
    pub handle: u64,
    pub address: Address,
    pub stored_bytes: u32,
    pub logical_bytes: u32,
    pub codec: u8,
    pub hash: ChunkId,
}
impl Locator {
    pub(crate) const ENCODED_BYTES: usize = 66;
    pub(crate) fn encode(&self) -> [u8; 66] {
        let mut b = [0; Self::ENCODED_BYTES];
        b[0] = 1;
        b[1] = self.codec;
        b[2..6].copy_from_slice(&self.logical_bytes.to_be_bytes());
        b[6..10].copy_from_slice(&self.stored_bytes.to_be_bytes());
        b[10..42].copy_from_slice(&self.hash.0);
        b[42..].copy_from_slice(&self.address.encode());
        b
    }
    pub(crate) fn decode(dataset_id: DatasetId, handle: u64, b: &[u8]) -> Result<Self> {
        if b.len() != 66 || b[0] != 1 || handle == 0 {
            return Err(corrupt("invalid native locator format"));
        }
        let location = Self {
            dataset_id,
            handle,
            codec: b[1],
            logical_bytes: u32::from_be_bytes(b[2..6].try_into().unwrap()),
            stored_bytes: u32::from_be_bytes(b[6..10].try_into().unwrap()),
            hash: ChunkId(b[10..42].try_into().unwrap()),
            address: Address::decode(&b[42..])?,
        };
        if location.logical_bytes == 0
            || location.logical_bytes as usize > chunking::MAX_BYTES
            || location.stored_bytes == 0
            || location.stored_bytes as usize > chunking::MAX_BYTES
            || !matches!(location.codec, compression::RAW | compression::ZSTD)
            || (location.codec == compression::RAW
                && location.logical_bytes != location.stored_bytes)
            || u64::from(location.address.offset) + u64::from(location.stored_bytes)
                > volume::SEGMENT_BYTES
        {
            return Err(corrupt("invalid native locator bounds"));
        }
        Ok(location)
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Item {
    pub handle: u64,
    pub length: u32,
}
#[derive(Clone, Debug)]
pub(crate) struct Block {
    pub entries: [Item; MAX_BLOCK_CHUNKS],
    pub count: usize,
}
impl Block {
    const MAX_ENCODED_BYTES: usize = Self::encoded_len(MAX_BLOCK_CHUNKS);

    pub(crate) const fn encoded_len(items: usize) -> usize {
        2 + 12 * items
    }

    pub fn encode(items: &[Item]) -> Result<Encoded<{ Self::MAX_ENCODED_BYTES }>> {
        if items.is_empty() || items.len() > MAX_BLOCK_CHUNKS {
            return Err(corrupt("invalid Manifest block count"));
        }
        let mut bytes = [0; Self::MAX_ENCODED_BYTES];
        let length = Self::encoded_len(items.len());
        bytes[..2].copy_from_slice(&[1, items.len() as u8]);
        for (entry, item) in bytes[2..length].chunks_exact_mut(12).zip(items) {
            if item.handle == 0 || item.length == 0 || item.length as usize > chunking::MAX_BYTES {
                return Err(corrupt("invalid Manifest chunk"));
            }
            entry[..8].copy_from_slice(&item.handle.to_be_bytes());
            entry[8..].copy_from_slice(&item.length.to_be_bytes());
        }
        Ok(Encoded { bytes, length })
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 2
            || b[0] != 1
            || b[1] == 0
            || b[1] as usize > MAX_BLOCK_CHUNKS
            || b.len() != 2 + usize::from(b[1]) * 12
        {
            return Err(corrupt("invalid native Manifest block"));
        }
        let mut block = Self {
            entries: [Item::default(); MAX_BLOCK_CHUNKS],
            count: usize::from(b[1]),
        };
        for (index, entry) in b[2..].as_chunks::<12>().0.iter().enumerate() {
            let item = Item {
                handle: u64::from_be_bytes(entry[..8].try_into().unwrap()),
                length: u32::from_be_bytes(entry[8..].try_into().unwrap()),
            };
            if item.handle == 0 || item.length == 0 || item.length as usize > chunking::MAX_BYTES {
                return Err(corrupt("invalid native Manifest entry"));
            }
            block.entries[index] = item;
        }
        Ok(block)
    }
    pub fn bytes(&self) -> u64 {
        self.entries[..self.count]
            .iter()
            .map(|e| u64::from(e.length))
            .sum()
    }
}
pub(crate) fn handle(b: &[u8]) -> Result<u64> {
    if b.len() != 8 {
        return Err(corrupt("invalid native handle record"));
    }
    let value = u64::from_be_bytes(b.try_into().unwrap());
    if value == 0 {
        return Err(corrupt("zero native handle"));
    }
    Ok(value)
}

#[cfg(test)]
mod shared_tests {
    use super::*;
    #[test]
    fn direct_stage_encoding_stays_byte_compatible_and_shared_is_one_hop() {
        let direct = Stage {
            kind: StageKind::Committed,
            epoch: 7,
            logical: 100,
            chunks: 5,
            hash: ChunkId([9; 32]),
            shared: None,
        };
        let bytes = direct.encode();
        assert_eq!(bytes.len(), 61);
        assert_eq!(&bytes[..4], b"NBS1");
        let read = Stage::decode(&bytes).unwrap();
        assert_eq!(read.shared, None);
        assert_eq!(read.manifest_id(OperationId(31)), ManifestId(31));
        let shared = Stage {
            shared: Some(ManifestId(31)),
            ..direct.clone()
        };
        let bytes = shared.encode();
        assert_eq!(bytes.len(), 77);
        assert_eq!(&bytes[..4], b"NBS2");
        let read = Stage::decode(&bytes).unwrap();
        assert_eq!(read.manifest_id(OperationId(88)), ManifestId(31));
        let header = SharedManifest::from_stage(&direct);
        assert_eq!(header.encode().len(), 49);
        assert_eq!(SharedManifest::decode(&header.encode()).unwrap(), header);
        header.check_stage(&shared).unwrap();
        assert!(
            header
                .check_stage(&Stage {
                    chunks: 6,
                    ..direct.clone()
                })
                .is_err()
        );
        let mut bad = bytes.to_vec();
        bad[4] = 0;
        assert!(Stage::decode(&bad).is_err());
        assert!(Stage::decode(&bytes[..61]).is_err());
        assert!(Stage::decode(&direct.encode()[..60]).is_err());
        let mut bad = header.encode();
        bad[0] = 2;
        assert!(SharedManifest::decode(&bad).is_err());
    }
}
