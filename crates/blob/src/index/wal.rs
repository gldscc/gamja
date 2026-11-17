use super::format::{decode_slot, write_header, write_slot};
use super::{Header, SLOT_BYTES, WAL_BYTES};
use crate::{format as disk_format, format::corrupt};
use model::Result;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
};
pub(super) fn write_wal(
    path: &Path,
    file: &mut File,
    h: Header,
    slot: u64,
    entry: [u8; SLOT_BYTES],
) -> Result<()> {
    let b = encode_wal(h, slot, entry)?;
    let walpath = path.with_extension("wal");
    let mut wal = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&walpath)?;
    wal.write_all(&b)?;
    wal.sync_all()?;
    disk_format::sync_directory(path.parent().unwrap())?;
    replay_wal(path, file, h)?;
    Ok(())
}
pub(super) fn encode_wal(h: Header, slot: u64, entry: [u8; SLOT_BYTES]) -> Result<[u8; WAL_BYTES]> {
    let mut b = [0; WAL_BYTES];
    b[..8].copy_from_slice(b"GAMJAW02");
    b[8..96].copy_from_slice(&entry);
    b[96..104].copy_from_slice(&slot.to_le_bytes());
    b[104..112].copy_from_slice(&(h.count + 1).to_le_bytes());
    b[112..120].copy_from_slice(
        &h.epoch
            .checked_add(1)
            .ok_or_else(|| corrupt("index epoch exhausted"))?
            .to_le_bytes(),
    );
    let checksum = blake3::hash(&b[..120]);
    b[120..].copy_from_slice(checksum.as_bytes());
    Ok(b)
}
pub(super) fn replay_wal(path: &Path, file: &mut File, h: Header) -> Result<Header> {
    let walpath = path.with_extension("wal");
    let mut wal = match OpenOptions::new().read(true).write(true).open(&walpath) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(h),
        Err(e) => return Err(e.into()),
    };
    let length = wal.metadata()?.len();
    if length == 0 {
        return Ok(h);
    }
    if length < WAL_BYTES as u64 {
        wal.set_len(0)?;
        wal.sync_all()?;
        return Ok(h);
    }
    if length != WAL_BYTES as u64 {
        return Err(corrupt("invalid index WAL length"));
    }
    let mut b = [0; WAL_BYTES];
    disk_format::read_exact(&mut wal, &mut b)?;
    if &b[..8] != b"GAMJAW02" || blake3::hash(&b[..120]).as_bytes() != &b[120..] {
        return Err(corrupt("index WAL checksum mismatch"));
    }
    let entry: [u8; SLOT_BYTES] = b[8..96].try_into().unwrap();
    decode_slot(&entry)?.ok_or_else(|| corrupt("empty WAL slot"))?;
    let slot = u64::from_le_bytes(b[96..104].try_into().unwrap());
    let count = u64::from_le_bytes(b[104..112].try_into().unwrap());
    let epoch = u64::from_le_bytes(b[112..120].try_into().unwrap());
    if slot >= h.capacity
        || count >= h.capacity
        || !(epoch == h.epoch || Some(epoch) == h.epoch.checked_add(1))
        || (epoch == h.epoch && count != h.count)
        || (epoch != h.epoch && Some(count) != h.count.checked_add(1))
    {
        return Err(corrupt("invalid WAL transition"));
    }
    write_slot(file, slot, &entry)?;
    file.sync_all()?;
    let next = Header {
        capacity: h.capacity,
        count,
        epoch,
    };
    write_header(file, next)?;
    file.sync_all()?;
    wal.set_len(0)?;
    wal.sync_all()?;
    disk_format::sync_directory(path.parent().unwrap())?;
    Ok(next)
}
