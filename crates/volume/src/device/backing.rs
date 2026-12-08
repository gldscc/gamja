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
            .journal
            .approved_backings
            .set(expected.clone())
            .map_err(|_| Error::Conflict("Store backing devices are already approved".into()))
    }

    /// Verify that the Store has recorded backing approval and that `file` resides on an
    /// approved physical backing device.
    pub(crate) fn verify_approved_backing(&self, file: &super::IoFile) -> Result<()> {
        let approved = self.inner.journal.approved_backings.get().ok_or_else(|| {
            Error::Conflict(
                "Store backing devices must be approved before opening embedded journals".into(),
            )
        })?;
        verify_backing_in_approved(approved, file.stable_backing_id().as_deref())
    }

    /// Verify that `container` resides on a backing device approved for this Store.
    pub(crate) fn verify_approved_container(
        &self,
        container: &crate::block_container::BlockContainer,
    ) -> Result<()> {
        self.verify_approved_backing(container.file())
    }
}

fn verify_backing_in_approved(approved: &BTreeSet<String>, candidate: Option<&str>) -> Result<()> {
    let Some(backing_id) = candidate else {
        return Err(Error::Conflict(
            "embedded journal container has unknown backing identity".into(),
        ));
    };
    if !approved.contains(backing_id) {
        return Err(Error::Conflict(
            "embedded journal container backing does not match approved Store identities".into(),
        ));
    }
    Ok(())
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
            let value = model::fs::read_text(&self.path.join(name), 256).ok()?;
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
    let dev = model::fs::read_text(&path.join("dev"), 64 * 1024).ok()?;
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
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn sysfs_backing_resolves_parent_wwid_rejects_virtual_and_bounds_wwid() -> std::io::Result<()> {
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

        assert_eq!(wwid_id("naa.0123\n"), wwid_id("naa.0123"));
        assert_ne!(wwid_id("naa.0123"), wwid_id("naa.0124"));
        assert!(wwid_id("\n").is_none());
        assert!(wwid_id("naa.01\n23").is_none());
        assert!(wwid_id(&"a".repeat(257)).is_none());
        Ok(())
    }

    #[test]
    fn backing_approval_check_rejects_unknown_and_mismatched_identities() {
        let approved = BTreeSet::from(["wwid-approved".to_owned()]);
        assert!(matches!(
            verify_backing_in_approved(&approved, None),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            verify_backing_in_approved(&approved, Some("wwid-other")),
            Err(Error::Conflict(_))
        ));
        assert!(verify_backing_in_approved(&approved, Some("wwid-approved")).is_ok());
    }
}
