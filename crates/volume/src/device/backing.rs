//! Off-path backing identity from the same Linux device mapping used by I/O queues.
use super::Group;
use crate::{Error, Result, Store};
use std::collections::BTreeSet;

#[cfg(any(target_os = "linux", test))]
use {
    super::IoDomain,
    std::path::{Path, PathBuf},
};

impl Group {
    /// One ID per distinct backing device. None means at least one member is unknown.
    fn stable_backing_ids(&self) -> Option<BTreeSet<String>> {
        self.devices
            .iter()
            .map(|device| device.physical.file.stable_backing_id())
            .collect()
    }
}

impl Store {
    /// Inspect kernel block identities from open handles and collapse partition aliases.
    /// Namespaces and virtualized devices may share physical media.
    pub fn stable_backing_ids(&self) -> Result<Option<BTreeSet<String>>> {
        Ok(self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .stable_backing_ids())
    }

    /// Bind an offline Store open to its approved Group members before opening its journals.
    pub fn approve_backings(&self, expected: &BTreeSet<String>) -> Result<()> {
        if expected.is_empty() || self.stable_backing_ids()?.as_ref() != Some(expected) {
            return Err(Error::Conflict(
                "opened Store backing devices do not match the approved identities".into(),
            ));
        }
        self.inner
            .approved_backings
            .set(expected.clone())
            .map_err(|_| Error::Conflict("Store backing devices are already approved".into()))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) struct LinuxDevice {
    pub(super) domain: IoDomain,
    path: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
impl LinuxDevice {
    pub(super) fn stable_id(&self) -> Option<String> {
        ["wwid", "device/wwid"].into_iter().find_map(|name| {
            use std::io::Read;
            let mut value = String::new();
            std::fs::File::open(self.path.join(name))
                .ok()?
                .take(257)
                .read_to_string(&mut value)
                .ok()?;
            wwid_id(&value)
        })
    }
}

#[cfg(any(target_os = "linux", test))]
fn wwid_id(value: &str) -> Option<String> {
    let wwid = value.trim();
    if value.len() > 256
        || wwid.is_empty()
        || !wwid
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    Some(format!("wwid-{}", blake3::hash(wwid.as_bytes()).to_hex()))
}

#[cfg(target_os = "linux")]
pub(super) fn linux_device(dev: Option<u64>) -> Option<LinuxDevice> {
    let dev = dev?;
    sysfs_device(
        Path::new("/sys"),
        rustix::fs::major(dev),
        rustix::fs::minor(dev),
    )
}

#[cfg(any(target_os = "linux", test))]
fn sysfs_device(sysfs: &Path, major: u32, minor: u32) -> Option<LinuxDevice> {
    let link = sysfs.join(format!("dev/block/{major}:{minor}"));
    let mut path = std::fs::canonicalize(link).ok()?;
    if path.join("partition").is_file() {
        path.pop();
    }
    // Loop, DM/MD and filesystems without a block identity may share other backing.
    if path
        .strip_prefix(sysfs)
        .ok()?
        .starts_with("devices/virtual")
    {
        return None;
    }
    let dev = std::fs::read_to_string(path.join("dev")).ok()?;
    let (major, minor) = dev.trim().split_once(':')?;
    Some(LinuxDevice {
        domain: IoDomain::LinuxBlock {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        },
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions_use_the_parent_wwid_and_virtual_devices_remain_unknown() -> std::io::Result<()> {
        use std::{fs, os::unix::fs::symlink};
        let temp = tempfile::tempdir()?;
        let sysfs = temp.path().canonicalize()?;
        let block = sysfs.join("dev/block");
        let disk = sysfs.join("devices/pci/block/sda");
        let partition = disk.join("sda1");
        let virtual_disk = sysfs.join("devices/virtual/block/dm-0");
        fs::create_dir_all(&block)?;
        fs::create_dir_all(&partition)?;
        fs::create_dir_all(&virtual_disk)?;
        fs::create_dir_all(disk.join("device"))?;
        fs::write(disk.join("dev"), "8:0\n")?;
        fs::write(disk.join("device/wwid"), "naa.0123\n")?;
        fs::write(partition.join("partition"), "1\n")?;
        fs::write(virtual_disk.join("dev"), "253:0\n")?;
        fs::write(virtual_disk.join("wwid"), "naa.0999\n")?;
        symlink(&disk, block.join("8:0"))?;
        symlink(&partition, block.join("8:1"))?;
        symlink(&virtual_disk, block.join("253:0"))?;

        let parent = sysfs_device(&sysfs, 8, 0).unwrap();
        let child = sysfs_device(&sysfs, 8, 1).unwrap();
        assert_eq!(child.domain, IoDomain::LinuxBlock { major: 8, minor: 0 });
        assert_eq!(child.stable_id(), parent.stable_id());
        assert_eq!(child.stable_id(), wwid_id("naa.0123"));
        assert!(sysfs_device(&sysfs, 253, 0).is_none());
        fs::remove_file(disk.join("device/wwid"))?;
        assert!(child.stable_id().is_none());
        Ok(())
    }

    #[test]
    fn wwid_is_bounded_and_stable_across_sysfs_line_endings() {
        assert_eq!(wwid_id("naa.0123\n"), wwid_id("naa.0123"));
        assert_ne!(wwid_id("naa.0123"), wwid_id("naa.0124"));
        assert!(wwid_id("\n").is_none());
        assert!(wwid_id("naa.01\n23").is_none());
        assert!(wwid_id(&"a".repeat(257)).is_none());
    }
}
