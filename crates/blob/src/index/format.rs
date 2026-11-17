use super::{HEADER_BYTES, HEADER_COPY, Header, Location, SLOT_BYTES};
use crate::{chunking, format as disk_format, format::corrupt};
use model::{ChunkId, DatasetId, OperationId, Result};
use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
};
pub(super) fn slot_offset(slot: u64) -> Result<u64> {
    slot.checked_mul(SLOT_BYTES as u64)
        .and_then(|n| n.checked_add(HEADER_BYTES))
        .ok_or_else(|| corrupt("index slot overflow"))
}
pub(super) fn encode_slot(
    dataset: DatasetId,
    hash: ChunkId,
    location: Location,
) -> [u8; SLOT_BYTES] {
    let mut b = [0; SLOT_BYTES];
    b[..8].copy_from_slice(&dataset.0.to_le_bytes());
    b[8..40].copy_from_slice(&hash.0);
    b[40..56].copy_from_slice(&location.pack.0.to_le_bytes());
    b[56..64].copy_from_slice(&location.offset.to_le_bytes());
    b[64..68].copy_from_slice(&location.stored.to_le_bytes());
    b[68..72].copy_from_slice(&location.logical.to_le_bytes());
    b[72] = location.codec;
    let h = blake3::hash(&b[..80]);
    b[80..].copy_from_slice(&h.as_bytes()[..8]);
    b
}
pub(super) fn decode_slot(b: &[u8; SLOT_BYTES]) -> Result<Option<(DatasetId, ChunkId, Location)>> {
    if b.iter().all(|x| *x == 0) {
        return Ok(None);
    }
    if blake3::hash(&b[..80]).as_bytes()[..8] != b[80..] {
        return Err(corrupt("index slot checksum mismatch"));
    }
    let location = Location {
        pack: OperationId(u128::from_le_bytes(b[40..56].try_into().unwrap())),
        offset: u64::from_le_bytes(b[56..64].try_into().unwrap()),
        stored: u32::from_le_bytes(b[64..68].try_into().unwrap()),
        logical: u32::from_le_bytes(b[68..72].try_into().unwrap()),
        codec: b[72],
    };
    if location.pack.0 >= 256
        || location.logical == 0
        || location.logical as usize > chunking::MAX_BYTES
        || location.stored == 0
        || location.stored as usize > chunking::MAX_BYTES
        || location.codec > 1
    {
        return Err(corrupt("invalid index chunk bounds"));
    }
    Ok(Some((
        DatasetId(u64::from_le_bytes(b[..8].try_into().unwrap())),
        ChunkId(b[8..40].try_into().unwrap()),
        location,
    )))
}
pub(super) fn read_slot(
    file: &mut File,
    slot: u64,
) -> Result<Option<(DatasetId, ChunkId, Location)>> {
    file.seek(SeekFrom::Start(slot_offset(slot)?))?;
    let mut b = [0; SLOT_BYTES];
    disk_format::read_exact(file, &mut b)?;
    decode_slot(&b)
}
pub(super) fn write_slot(file: &mut File, slot: u64, entry: &[u8; SLOT_BYTES]) -> Result<()> {
    file.seek(SeekFrom::Start(slot_offset(slot)?))?;
    file.write_all(entry)?;
    Ok(())
}
pub(super) fn encode_header(h: Header) -> [u8; HEADER_COPY] {
    let mut b = [0; HEADER_COPY];
    b[..8].copy_from_slice(b"GAMJAI02");
    b[8..12].copy_from_slice(&2u32.to_le_bytes());
    b[12..20].copy_from_slice(&h.capacity.to_le_bytes());
    b[20..28].copy_from_slice(&h.count.to_le_bytes());
    b[28..36].copy_from_slice(&h.epoch.to_le_bytes());
    let hash = blake3::hash(&b[..96]);
    b[96..].copy_from_slice(hash.as_bytes());
    b
}
pub(super) fn decode_header(b: &[u8; HEADER_COPY]) -> Option<Header> {
    if &b[..8] != b"GAMJAI02"
        || b[8..12] != 2u32.to_le_bytes()
        || blake3::hash(&b[..96]).as_bytes() != &b[96..]
    {
        return None;
    }
    let h = Header {
        capacity: u64::from_le_bytes(b[12..20].try_into().ok()?),
        count: u64::from_le_bytes(b[20..28].try_into().ok()?),
        epoch: u64::from_le_bytes(b[28..36].try_into().ok()?),
    };
    (h.capacity >= 64 && h.count < h.capacity).then_some(h)
}
pub(super) fn write_header(file: &mut File, h: Header) -> Result<()> {
    file.seek(SeekFrom::Start((h.epoch % 2) * HEADER_COPY as u64))?;
    file.write_all(&encode_header(h))?;
    Ok(())
}
