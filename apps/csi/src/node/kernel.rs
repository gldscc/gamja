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

pub(super) fn configure() -> io::Result<()> {
    let control = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/gamja-block-control")?;
    if control.metadata()?.file_type().is_char_device() && fs::metadata(HELPER)?.is_file() {
        Ok(())
    } else {
        Err(io::Error::other(
            "invalid Gamja kernel control or connection helper",
        ))
    }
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

fn token_file(root: &Path) -> io::Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    file.write_all(b"spiffe-mtls")?;
    Ok(file)
}

fn helper_error(operation: &str, output: &Output) -> io::Error {
    io::Error::other(format!(
        "kernel Block {operation} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn device_ready_backoff(attempt: usize) -> Duration {
    let millis = match attempt {
        0 => 2,
        1 => 5,
        2 => 10,
        _ => 20,
    };
    Duration::from_millis(millis)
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
    ) -> io::Result<Self> {
        let map = map_file(root, volume, grant, writer)?;
        let token_guard = token_file(root)?;
        let output = Command::new(HELPER)
            .arg("open")
            .arg(map.path())
            .args([
                token_guard.path(),
                &credentials.ca,
                &credentials.certificate,
                &credentials.key,
            ])
            .output()?;
        let device = Self::from_output("open", output)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut attempt = 0;
        loop {
            match fs::metadata(&device.path) {
                Ok(metadata) if metadata.file_type().is_block_device() => return Ok(device),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(error);
                    }
                    // Dedicated sync CSI node device-readiness backoff loop.
                    #[allow(clippy::disallowed_methods)]
                    std::thread::sleep(device_ready_backoff(attempt).min(remaining));
                    attempt = attempt.saturating_add(1);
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
    ) -> io::Result<Option<Self>> {
        let map = map_file(root, volume, grant, writer)?;
        let output = Command::new(HELPER).arg("find").arg(map.path()).output()?;
        if output.status.code() == Some(3) {
            return Ok(None);
        }
        let device = Self::from_output("find", output)?;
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
    let token_guard = token_file(root)?;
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
            token_guard.path(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ready_backoff_progresses_and_clamps() {
        let actual: Vec<Duration> = (0..5).map(device_ready_backoff).collect();
        let expected = vec![
            Duration::from_millis(2),
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(20),
        ];
        assert_eq!(actual, expected);
    }
}
