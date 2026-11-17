//! Select only configured identities in the latest root; retired physical aliases never reopen.
use model::{Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use volume::{
    PAGE_BYTES,
    format::{
        self, DeviceHeader, Root,
        transition::{INTENT_OFFSET, Record, TARGET_OFFSET},
    },
};
fn page(path: &Path, offset: u64) -> Result<[u8; PAGE_BYTES]> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = [0; PAGE_BYTES];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn record(path: &Path, at: u64) -> Option<Record> {
    Record::decode(&page(path, at).ok()?).ok()
}
fn header(path: &Path) -> Option<DeviceHeader> {
    DeviceHeader::decode(&page(path, 0).ok()?).ok()
}
pub(super) fn identity(path: &Path) -> Result<[u8; 16]> {
    header(path)
        .map(|h| h.group)
        .ok_or(Error::Corruption("active member header unavailable".into()))
}
fn root(path: &Path, h: &DeviceHeader) -> Result<Root> {
    format::ROOT_OFFSETS
        .iter()
        .filter_map(|at| Root::decode(&page(path, *at).ok()?).ok())
        .filter(|r| r.group == h.group && r.control == h.uuid)
        .max_by_key(|r| r.generation)
        .ok_or(Error::Corruption("no authoritative control root".into()))
}
fn paths(devices: &[PathBuf], candidates: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = devices.to_vec();
    for p in candidates {
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}
fn anchor(devices: &[PathBuf], all: &[PathBuf]) -> Result<[u8; 16]> {
    for p in devices {
        if let Some(h) = header(p) {
            return Ok(h.group);
        }
        if let Some(r) = record(p, INTENT_OFFSET) {
            return Ok(r.header.group);
        }
    }
    for p in all {
        if let Some(r) = record(p, TARGET_OFFSET)
            && devices.iter().any(|old| old == Path::new(&r.source))
        {
            return Ok(r.header.group);
        }
    }
    Err(Error::Corruption(
        "no configured group identity or replacement proof".into(),
    ))
}
pub(super) fn recover(devices: &[PathBuf], candidates: &[PathBuf]) -> Result<()> {
    let all = paths(devices, candidates);
    let group = anchor(devices, &all)?;
    for target in candidates {
        if header(target).is_some() {
            continue;
        }
        let Some(pending) =
            record(target, TARGET_OFFSET).filter(|r| r.phase == 1 && r.header.group == group)
        else {
            continue;
        };
        let Some(source) = all.iter().find(|source| {
            header(source).is_none()
                && record(source, INTENT_OFFSET)
                    .is_some_and(|r| r.phase == 2 && r.same_transfer(&pending))
        }) else {
            continue;
        };
        let authoritative = if pending.header.control {
            root(source, &pending.header)?
        } else {
            let (path, h) = all
                .iter()
                .find_map(|p| {
                    header(p)
                        .filter(|h| h.control && h.group == group)
                        .map(|h| (p, h))
                })
                .ok_or(Error::Corruption(
                    "replacement has no active control member".into(),
                ))?;
            root(path, &h)?
        };
        volume::device::Group::recover_replacement(source, target, &authoritative)?;
    }
    Ok(())
}
pub(super) fn resolve(devices: &[PathBuf], candidates: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let all = paths(devices, candidates);
    let group = anchor(devices, &all)?;
    let mut controls = all.iter().filter_map(|p| {
        header(p)
            .filter(|h| h.control && h.group == group)
            .map(|h| (p, h))
    });
    let (control, h) = controls.next().ok_or(Error::Corruption(
        "no active configured control device".into(),
    ))?;
    if controls.next().is_some() {
        return Err(Error::Conflict("ambiguous control device aliases".into()));
    }
    let authoritative = root(control, &h)?;
    let mut selected = Vec::new();
    for member in &authoritative.members {
        let matches: Vec<_> = all
            .iter()
            .filter(|p| {
                header(p)
                    .is_some_and(|h| h.group == group && h.id == member.id && h.uuid == member.uuid)
            })
            .collect();
        if matches.len() != 1 {
            return Err(Error::Conflict(
                "missing or ambiguous authoritative member".into(),
            ));
        }
        selected.push(matches[0].clone());
    }
    Ok(selected)
}
