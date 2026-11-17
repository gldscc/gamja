use super::Header;
use super::format::{encode_header, encode_slot, read_slot, slot_offset, write_slot};
use super::lookup::find;
use crate::{format as disk_format, format::corrupt};
use model::Result;
use std::{
    fs::{self, File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::Path,
};
pub(super) fn create_table(path: &Path, capacity: u64) -> Result<()> {
    let temp = path.with_extension("creating");
    disk_format::remove(&temp)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)?;
    initialize(
        &mut file,
        Header {
            capacity,
            count: 0,
            epoch: 0,
        },
    )?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)?;
    disk_format::sync_directory(path.parent().unwrap())
}
fn initialize(file: &mut File, h: Header) -> Result<()> {
    file.set_len(slot_offset(h.capacity)?)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&encode_header(h))?;
    file.write_all(&encode_header(h))?;
    Ok(())
}
pub(super) fn rehash(path: &Path, old: &mut File, h: Header, capacity: u64) -> Result<()> {
    let temp = path.with_extension("resizing");
    disk_format::remove(&temp)?;
    let mut new = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let next = Header {
        capacity,
        count: h.count,
        epoch: 0,
    };
    initialize(&mut new, next)?;
    let mut count = 0;
    for slot in 0..h.capacity {
        if let Some((dataset, hash, location)) = read_slot(old, slot)? {
            let (target, found) = find(&mut new, next, dataset, hash)?;
            if found.is_some() {
                return Err(corrupt("duplicate key in index"));
            }
            write_slot(&mut new, target, &encode_slot(dataset, hash, location))?;
            count += 1;
        }
    }
    if count != h.count {
        return Err(corrupt("index count mismatch during resize"));
    }
    new.sync_all()?;
    drop(new);
    fs::rename(temp, path)?;
    disk_format::sync_directory(path.parent().unwrap())
}
