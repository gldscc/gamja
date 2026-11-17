use super::format::{decode_header, read_slot, slot_offset};
use super::wal::replay_wal;
use super::{HEADER_COPY, Header, Location};
use crate::{format as disk_format, format::corrupt};
use model::{ChunkId, DatasetId, Result};
use std::{
    fs::{File, OpenOptions},
    path::Path,
};
fn hash_slot(dataset: DatasetId, hash: ChunkId, capacity: u64) -> u64 {
    (u64::from_le_bytes(hash.0[8..16].try_into().unwrap())
        ^ dataset.0.wrapping_mul(0x9e3779b97f4a7c15))
        % capacity
}
pub(super) fn find(
    file: &mut File,
    header: Header,
    dataset: DatasetId,
    hash: ChunkId,
) -> Result<(u64, Option<Location>)> {
    let start = hash_slot(dataset, hash, header.capacity);
    for distance in 0..header.capacity {
        let slot = (start + distance) % header.capacity;
        match read_slot(file, slot)? {
            Some((scope, key, location)) if scope == dataset && key == hash => {
                return Ok((slot, Some(location)));
            }
            None => return Ok((slot, None)),
            _ => {}
        }
    }
    Err(corrupt("index has no empty slot"))
}
pub(super) fn open(path: &Path) -> Result<(File, Header)> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut a = [0; HEADER_COPY];
    let mut b = [0; HEADER_COPY];
    disk_format::read_exact(&mut file, &mut a)?;
    disk_format::read_exact(&mut file, &mut b)?;
    let h = match (decode_header(&a), decode_header(&b)) {
        (Some(a), Some(b)) => {
            if a.epoch >= b.epoch {
                a
            } else {
                b
            }
        }
        (Some(h), None) | (None, Some(h)) => h,
        _ => return Err(corrupt("invalid index headers")),
    };
    if file.metadata()?.len() != slot_offset(h.capacity)? {
        return Err(corrupt("index file length mismatch"));
    }
    let h = replay_wal(path, &mut file, h)?;
    Ok((file, h))
}
