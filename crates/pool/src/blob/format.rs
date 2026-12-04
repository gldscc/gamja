use super::compression;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result, cdc};
use volume::Address;

pub const SCHEMA: &[u8] = b"native-blob-v2;cdc=16384/65536/262144;codec=zstd;shared-manifest=2\n";
pub const MAX_BLOCK_CHUNKS: usize = 16;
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
            model::binary::Magic::PoolBlobStageV2.as_bytes()
        } else {
            model::binary::Magic::PoolBlobStageV1.as_bytes()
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
        if !((b.len() == 61 && &b[..4] == model::binary::Magic::PoolBlobStageV1.as_bytes())
            || (b.len() == 77 && &b[..4] == model::binary::Magic::PoolBlobStageV2.as_bytes()))
        {
            return Err(Error::corruption("invalid native stage format"));
        }
        let kind = match b[4] {
            0 => StageKind::Pending,
            1 => StageKind::Prepared,
            2 => StageKind::Committed,
            3 => StageKind::Aborted,
            _ => return Err(Error::corruption("invalid native stage kind")),
        };
        let stage = Self {
            kind,
            epoch: model::binary::read_u64_be(&b[5..13])?,
            logical: model::binary::read_u64_be(&b[13..21])?,
            chunks: model::binary::read_u64_be(&b[21..29])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&b[29..61])?),
            shared: if b.len() == 77 {
                Some(ManifestId(model::binary::read_u128_be(&b[61..])?))
            } else {
                None
            },
        };
        if stage.shared.is_some() && kind == StageKind::Pending {
            return Err(Error::corruption("shared native stage cannot be pending"));
        }
        if stage.epoch == 0
            || (stage.logical == 0) != (stage.chunks == 0)
            || stage.chunks > stage.logical
        {
            return Err(Error::corruption("invalid native stage counters"));
        }
        if matches!(kind, StageKind::Prepared | StageKind::Committed)
            && stage.logical == 0
            && stage.hash != ChunkId::from_bytes(&[])
        {
            return Err(Error::corruption("invalid empty stream digest"));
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
            return Err(Error::corruption(
                "shared Manifest and stage dimensions differ",
            ));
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
            return Err(Error::corruption("invalid shared Manifest header"));
        }
        let value = Self {
            logical: model::binary::read_u64_be(&bytes[1..9])?,
            chunks: model::binary::read_u64_be(&bytes[9..17])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&bytes[17..])?),
        };
        if (value.logical == 0) != (value.chunks == 0)
            || value.chunks > value.logical
            || (value.logical == 0 && value.hash != ChunkId::from_bytes(&[]))
        {
            return Err(Error::corruption("invalid shared Manifest dimensions"));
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
            return Err(Error::corruption("invalid native locator format"));
        }
        let location = Self {
            dataset_id,
            handle,
            codec: b[1],
            logical_bytes: model::binary::read_u32_be(&b[2..6])?,
            stored_bytes: model::binary::read_u32_be(&b[6..10])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&b[10..42])?),
            address: Address::decode(&b[42..])?,
        };
        if location.logical_bytes == 0
            || location.logical_bytes as usize > cdc::MAX_BYTES
            || location.stored_bytes == 0
            || location.stored_bytes as usize > cdc::MAX_BYTES
            || !matches!(location.codec, compression::RAW | compression::ZSTD)
            || (location.codec == compression::RAW
                && location.logical_bytes != location.stored_bytes)
            || u64::from(location.address.offset) + u64::from(location.stored_bytes)
                > volume::SEGMENT_BYTES
        {
            return Err(Error::corruption("invalid native locator bounds"));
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
            return Err(Error::corruption("invalid Manifest block count"));
        }
        let mut bytes = [0; Self::MAX_ENCODED_BYTES];
        let length = Self::encoded_len(items.len());
        let item_count = model::binary::checked_u8_len(items.len(), "manifest_block_items")?;
        bytes[..2].copy_from_slice(&[1, item_count]);
        for (entry, item) in bytes[2..length]
            .as_chunks_mut::<12>()
            .0
            .iter_mut()
            .zip(items)
        {
            if item.handle == 0 || item.length == 0 || item.length as usize > cdc::MAX_BYTES {
                return Err(Error::corruption("invalid Manifest chunk"));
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
            return Err(Error::corruption("invalid native Manifest block"));
        }
        let mut block = Self {
            entries: [Item::default(); MAX_BLOCK_CHUNKS],
            count: usize::from(b[1]),
        };
        for (index, entry) in b[2..].as_chunks::<12>().0.iter().enumerate() {
            let item = Item {
                handle: model::binary::read_u64_be(&entry[..8])?,
                length: model::binary::read_u32_be(&entry[8..])?,
            };
            if item.handle == 0 || item.length == 0 || item.length as usize > cdc::MAX_BYTES {
                return Err(Error::corruption("invalid native Manifest entry"));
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
        return Err(Error::corruption("invalid native handle record"));
    }
    let value = model::binary::read_u64_be(b)?;
    if value == 0 {
        return Err(Error::corruption("zero native handle"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_encode_fails_closed_when_item_count_exceeds_bound() {
        let items = vec![
            Item {
                handle: 1,
                length: 64,
            };
            usize::from(u8::MAX) + 1
        ];
        assert!(matches!(Block::encode(&items), Err(Error::Corruption(_))));
    }
}
