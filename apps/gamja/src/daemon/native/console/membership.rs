//! Select only configured identities in the latest root; retired physical aliases never reopen.
pub(super) mod inventory;
use model::{Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use volume::{
    PAGE_BYTES,
    device::Group,
    format::{
        DeviceHeader,
        transition::{INTENT_OFFSET, Phase, Record, TARGET_OFFSET},
    },
};
fn page(path: &Path, offset: u64) -> Result<[u8; PAGE_BYTES]> {
    let kind = std::fs::metadata(path)?.file_type();
    #[cfg(target_os = "linux")]
    let raw = std::os::unix::fs::FileTypeExt::is_block_device(&kind);
    #[cfg(not(target_os = "linux"))]
    let raw = false;
    if !kind.is_file() && !raw {
        return Err(Error::InvalidArgument(
            "membership requires a regular image or Linux block device",
        ));
    }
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
    let mut configured_group = None;
    for p in devices {
        let identity = header(p)
            .map(|h| h.group)
            .or_else(|| record(p, INTENT_OFFSET).map(|r| r.header.group));
        if let Some(id) = identity {
            if configured_group.is_some_and(|previous| previous != id) {
                return Err(Error::Conflict(
                    "configured devices disagree on Pool identity".into(),
                ));
            }
            configured_group = Some(id);
        }
    }
    if let Some(id) = configured_group {
        return Ok(id);
    }
    let mut anchored = None;
    for p in all {
        let Some(proof) = record(p, TARGET_OFFSET) else {
            continue;
        };
        if devices.iter().any(|old| old == Path::new(&proof.source))
            || (matches!(proof.phase, Phase::PendingTarget | Phase::ActivatedTarget)
                && devices.iter().any(|old| proof.matches_original_path(old))
                && header(p).is_some_and(|header| header == proof.target_header()))
        {
            if anchored.is_some_and(|group| group != proof.header.group) {
                return Err(Error::Conflict(
                    "replacement proofs disagree on configured group identity".into(),
                ));
            }
            anchored = Some(proof.header.group);
        }
    }
    anchored.ok_or_else(|| {
        Error::Corruption("no configured group identity or replacement proof".into())
    })
}
#[cfg(test)]
fn recover(devices: &[PathBuf], candidates: &[PathBuf]) -> Result<()> {
    recover_with_identity(devices, candidates, None)
}
pub(super) fn recover_with_identity(
    devices: &[PathBuf],
    candidates: &[PathBuf],
    expected: Option<[u8; 16]>,
) -> Result<()> {
    let all = paths(devices, candidates);
    let group = expected.map_or_else(|| anchor(devices, &all), Ok)?;
    for target in candidates {
        if header(target).is_some() {
            continue;
        }
        let Some(pending) = record(target, TARGET_OFFSET)
            .filter(|r| r.phase == Phase::PendingTarget && r.header.group == group)
        else {
            continue;
        };
        let Some(source) = all.iter().find(|source| {
            header(source).is_none()
                && record(source, INTENT_OFFSET)
                    .is_some_and(|retired| pending.matches_retired_source(&retired))
        }) else {
            continue;
        };
        let authoritative = if pending.header.control {
            Group::inspect_authoritative_root(source, &pending.header)?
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
            Group::inspect_authoritative_root(path, &h)?
        };
        Group::recover_replacement(source, target, &authoritative)?;
    }
    Ok(())
}
#[cfg(test)]
fn resolve(devices: &[PathBuf], candidates: &[PathBuf]) -> Result<Vec<PathBuf>> {
    resolve_with_identity(devices, candidates, None)
}
pub(super) fn resolve_with_identity(
    devices: &[PathBuf],
    candidates: &[PathBuf],
    expected: Option<[u8; 16]>,
) -> Result<Vec<PathBuf>> {
    let all = paths(devices, candidates);
    let group = expected.map_or_else(|| anchor(devices, &all), Ok)?;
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
    let authoritative = Group::inspect_authoritative_root(control, &h)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, os::unix::fs::FileExt};
    use volume::format;

    #[test]
    fn repeated_control_replacement_keeps_discovery_anchored_after_both_donors_unplug() -> Result<()>
    {
        use std::{fs, time::Duration};
        use volume::{Limits, Store};

        let directory = tempfile::tempdir()?;
        let a = directory.path().join("original.img");
        let b = directory.path().join("first.img");
        let c = directory.path().join("last.img");
        let configured = [a.clone()];
        let candidates = [b.clone(), c.clone()];
        let limits = Limits::default();
        let first = Store::new(Group::create_image(&a, 16 << 20)?, limits.clone())?;
        let group = first.id();
        first.transaction(|tx| tx.put(b"acknowledged", b"before both replacements"))?;

        let replace = |store: Store, destination: &Path| {
            store.drain(Duration::from_secs(1))?;
            store.maintenance(|maintenance| {
                let _memory = maintenance.reserve_memory(3 << 20)?;
                maintenance
                    .group()
                    .replace_device(0, destination, Some(16 << 20), |_, _| Ok(()))
            })?;
            Ok::<_, Error>(())
        };
        replace(first, &b)?;
        fs::remove_file(&a)?;
        recover(&configured, &candidates)?;
        let members = resolve(&configured, &candidates)?;
        assert_eq!(members, [b.clone()]);

        let second = Store::new(Group::open(&members)?, limits.clone())?;
        replace(second, &c)?;
        let proof = record(&c, TARGET_OFFSET).unwrap();
        assert_eq!(Path::new(&proof.source), b.as_path());
        assert!(proof.matches_original_path(&a));
        fs::remove_file(&b)?;

        recover(&configured, &candidates)?;
        let members = resolve(&configured, &candidates)?;
        assert_eq!(members, [c]);
        let final_store = Store::new(Group::open(&members)?, limits.clone())?;
        assert_eq!(final_store.id(), group);
        assert_eq!(
            final_store.get(b"acknowledged")?.unwrap().as_ref(),
            b"before both replacements"
        );
        let unrelated = [directory.path().join("unrelated.img")];
        assert!(matches!(
            resolve(&unrelated, &candidates),
            Err(Error::Corruption(_))
        ));

        // A separately provisioned group can have reused the configured pathname.
        let d = directory.path().join("other-group.img");
        let other = Store::new(Group::create_image(&a, 16 << 20)?, limits)?;
        replace(other, &d)?;
        fs::remove_file(&a)?;
        assert!(matches!(
            resolve(&configured, &[members[0].clone(), d]),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn membership_discovery_uses_volume_witness_authority() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.img");
        drop(Group::create_image_with_banked_witnesses(&path, 1 << 20)?);
        let header = header(&path).expect("formatted control");
        let committed = Group::inspect_authoritative_root(&path, &header)?;
        let mut staged = committed.clone();
        staged.generation += 1;
        staged.requires_witness = true;
        let mut absent = staged.members[0].clone();
        absent.id = staged.next_device;
        absent.uuid[0] ^= 1;
        staged.next_device += 1;
        staged.members.push(absent);
        let file = OpenOptions::new().write(true).open(&path)?;
        file.write_all_at(&staged.encode()?, format::ROOT_OFFSETS[1])?;
        file.sync_all()?;
        let devices = [path];

        assert_eq!(resolve(&devices, &[])?, devices);
        assert_eq!(
            Group::open_without_repair(&devices)?.generation(),
            committed.generation
        );

        // An intact but unwitnessed candidate cannot substitute for a damaged
        // acknowledged root.
        file.write_all_at(&[0; PAGE_BYTES], format::ROOT_OFFSETS[0])?;
        file.sync_all()?;
        assert!(matches!(resolve(&devices, &[]), Err(Error::Corruption(_))));
        assert!(matches!(Group::open(&devices), Err(Error::Corruption(_))));
        Ok(())
    }
}
