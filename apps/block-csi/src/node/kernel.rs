//! CSI management of kernel-owned devices. The helper exits after handing off sockets.
use crate::{config::Credentials, kernel_map, protocol::PublishGrant};
use contracts::block::VolumeId;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

const HELPER: &str = "/usr/local/bin/gamja-kernel-attach";
const MAX_IO_BYTES: u32 = 128 * 1024;

pub(super) struct Device {
    path: PathBuf,
}

pub(super) fn configure(prefer_kernel: bool) -> io::Result<bool> {
    if prefer_kernel {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/gamja-block-control")
        {
            Ok(control)
                if control.metadata()?.file_type().is_char_device()
                    && fs::metadata(HELPER)?.is_file() =>
            {
                return Ok(true);
            }
            Ok(_) => {
                return Err(io::Error::other(
                    "invalid Gamja kernel control or connection helper",
                ));
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) => {}
            Err(error) => return Err(error),
        }
    }
    fs::metadata("/dev/ublk-control")?;
    Ok(false)
}

fn map_file(
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
) -> io::Result<tempfile::NamedTempFile> {
    let encoded =
        kernel_map::encode(grant, volume, writer, MAX_IO_BYTES).map_err(io::Error::other)?;
    let mut map = tempfile::NamedTempFile::new_in(root)?;
    map.write_all(&encoded)?;
    Ok(map)
}

fn helper_error(operation: &str, output: &Output) -> io::Error {
    io::Error::other(format!(
        "kernel Block {operation} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

impl Device {
    fn from_output(operation: &str, output: Output) -> io::Result<Self> {
        if !output.status.success() {
            return Err(helper_error(operation, &output));
        }
        let minor = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            .filter(|minor| *minor < super::MAX_VOLUMES as u32)
            .ok_or_else(|| io::Error::other("invalid kernel Block minor"))?;
        Ok(Self {
            path: PathBuf::from(format!("/dev/gamja{minor}")),
        })
    }

    pub(super) fn open(
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        credentials: &Credentials,
    ) -> io::Result<Option<Self>> {
        let map = map_file(root, volume, grant, writer)?;
        let output = Command::new(HELPER)
            .arg("open")
            .arg(map.path())
            .args([
                &credentials.token,
                &credentials.ca,
                &credentials.certificate,
                &credentials.key,
            ])
            .output()?;
        if output.status.code() == Some(4) {
            return Ok(None);
        }
        let device = Self::from_output("open", output)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match fs::metadata(&device.path) {
                Ok(metadata) if metadata.file_type().is_block_device() => return Ok(Some(device)),
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error),
                Ok(_) => return Err(io::Error::other("kernel Block path is not a block device")),
            }
        }
    }

    pub(super) fn adopt(
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        rdev: u64,
        credentials: Option<&Credentials>,
    ) -> io::Result<Option<Self>> {
        let map = map_file(root, volume, grant, writer)?;
        let mut command = Command::new(HELPER);
        let action = if credentials.is_some() {
            "recover"
        } else {
            "find"
        };
        command.arg(action).arg(map.path());
        if let Some(credentials) = credentials {
            command.args([
                &credentials.token,
                &credentials.ca,
                &credentials.certificate,
                &credentials.key,
            ]);
        }
        let output = command.output()?;
        if output.status.code() == Some(3) {
            return Ok(None);
        }
        let device = Self::from_output(action, output)?;
        let metadata = fs::metadata(&device.path)?;
        if !metadata.file_type().is_block_device() || metadata.rdev() != rdev {
            return Err(io::Error::other(
                "kernel Block grant does not own the staged block device",
            ));
        }
        Ok(Some(device))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

pub(super) fn detach(
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
) -> io::Result<()> {
    let map = map_file(root, volume, grant, writer)?;
    let output = Command::new(HELPER)
        .arg("detach-grant")
        .arg(map.path())
        .output()?;
    if output.status.success() || output.status.code() == Some(3) {
        Ok(())
    } else {
        Err(helper_error("detach", &output))
    }
}

pub(super) fn queue(
    action: &str,
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
    lane: Option<usize>,
) -> io::Result<()> {
    let map = map_file(root, volume, grant, writer)?;
    let mut command = Command::new(HELPER);
    if let Some(lane) = lane {
        command
            .arg(format!("{action}-lane"))
            .arg(map.path())
            .arg(lane.to_string());
    } else {
        command.arg(action).arg(map.path());
    }
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(helper_error(action, &output))
    }
}

pub(super) fn rebind(
    root: &Path,
    volume: VolumeId,
    previous: &PublishGrant,
    next: &PublishGrant,
    writer: [u8; 16],
    credentials: &Credentials,
    lane: Option<usize>,
) -> io::Result<()> {
    let previous = map_file(root, volume, previous, writer)?;
    let next = map_file(root, volume, next, writer)?;
    let mut command = Command::new(HELPER);
    command
        .arg(if lane.is_some() {
            "rebind-lane"
        } else {
            "rebind"
        })
        .arg(previous.path())
        .arg(next.path())
        .args([
            &credentials.token,
            &credentials.ca,
            &credentials.certificate,
            &credentials.key,
        ]);
    if let Some(lane) = lane {
        command.arg(lane.to_string());
    }
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(helper_error("rebind", &output))
    }
}
