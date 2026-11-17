use ::blob::{chunking, compression};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use volume::Address;

pub(crate) const SCHEMA: &[u8] = b"native-blob-v1;cdc=16384/65536/262144;codec=zstd\n";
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
#[derive(Clone, Debug)]
pub(crate) struct Stage {
    pub kind: StageKind,
    pub epoch: u64,
    pub logical: u64,
    pub chunks: u64,
    pub hash: ChunkId,
}
impl Stage {
    pub fn pending(epoch: u64) -> Self {
        Self {
            kind: StageKind::Pending,
            epoch,
            logical: 0,
            chunks: 0,
            hash: ChunkId([0; 32]),
        }
    }
    pub fn encode(&self) -> [u8; 61] {
        let mut b = [0; 61];
        b[..4].copy_from_slice(b"NBS1");
        b[4] = match self.kind {
            StageKind::Pending => 0,
            StageKind::Prepared => 1,
            StageKind::Committed => 2,
            StageKind::Aborted => 3,
        };
        b[5..13].copy_from_slice(&self.epoch.to_be_bytes());
        b[13..21].copy_from_slice(&self.logical.to_be_bytes());
        b[21..29].copy_from_slice(&self.chunks.to_be_bytes());
        b[29..].copy_from_slice(&self.hash.0);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 61 || &b[..4] != b"NBS1" {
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
            hash: ChunkId(b[29..].try_into().unwrap()),
        };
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
    pub(crate) fn encode(&self) -> [u8; 66] {
        let mut b = [0; 66];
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
    pub fn encode(items: &[Item]) -> Result<Vec<u8>> {
        if items.is_empty() || items.len() > MAX_BLOCK_CHUNKS {
            return Err(corrupt("invalid Manifest block count"));
        }
        let mut b = Vec::with_capacity(2 + 12 * items.len());
        b.push(1);
        b.push(items.len() as u8);
        for item in items {
            if item.handle == 0 || item.length == 0 || item.length as usize > chunking::MAX_BYTES {
                return Err(corrupt("invalid Manifest chunk"));
            }
            b.extend_from_slice(&item.handle.to_be_bytes());
            b.extend_from_slice(&item.length.to_be_bytes());
        }
        Ok(b)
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
