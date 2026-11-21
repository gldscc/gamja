//! Publish the started ublk device and clean up only a node this process created.
use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(super) struct DeviceNode {
    path: PathBuf,
    created: Option<(u64, u64)>,
}

impl DeviceNode {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            created: None,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn publish(&mut self) -> io::Result<()> {
        // START can finish before an isolated /dev sees the block device.
        let expected = block_device_number(&self.path)?;
        if let Some(number) = expected
            && std::fs::symlink_metadata(&self.path)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            && rustix::fs::mknodat(
                rustix::fs::CWD,
                &self.path,
                rustix::fs::FileType::BlockDevice,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                number,
            )
            .is_ok()
        {
            let info = std::fs::symlink_metadata(&self.path)?;
            if info.file_type().is_block_device() && info.rdev() == number {
                self.created = Some((info.dev(), info.ino()));
            }
        }
        // Device management may publish the node itself or our namespace may
        // lack mknod permission. Keep the same bounded wait in either case.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match std::fs::symlink_metadata(&self.path) {
                Ok(info)
                    if info.file_type().is_block_device()
                        && expected.is_none_or(|number| info.rdev() == number) =>
                {
                    return Ok(());
                }
                Ok(_) => {
                    return Err(io::Error::other(
                        "ublk path does not match its block device",
                    ));
                }
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for DeviceNode {
    fn drop(&mut self) {
        if let Some(identity) = self.created
            && std::fs::symlink_metadata(&self.path)
                .is_ok_and(|info| (info.dev(), info.ino()) == identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn block_device_number(path: &Path) -> io::Result<Option<u64>> {
    let attribute = Path::new("/sys/class/block")
        .join(path.file_name().expect("ublk device name"))
        .join("dev");
    let value = match std::fs::read_to_string(attribute) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let number = value.trim().split_once(':').and_then(|(major, minor)| {
        Some(rustix::fs::makedev(
            major.parse().ok()?,
            minor.parse().ok()?,
        ))
    });
    number
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid ublk device number"))
}
