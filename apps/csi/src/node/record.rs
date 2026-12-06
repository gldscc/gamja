//! Host-local attachment bookkeeping survives the CSI node process.
use crate::{controller::LiveRelocation, protocol::PublishGrant};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
pub(super) struct Record {
    pub grant: PublishGrant,
    pub stage: PathBuf,
    pub device: u64,
    pub kernel_writer: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relocation: Option<KernelRelocation>,
    pub targets: Vec<PathBuf>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct KernelRelocation {
    pub intent: LiveRelocation,
    pub next: Option<PublishGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

impl Record {
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        let raw = match model::fs::read_bounded(path, 32 * 1024) {
            Ok(raw) => raw,
            Err(model::Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(io::Error::other(error)),
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(io::Error::other)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .is_none()
        {
            return Err(io::Error::other("private record has no parent"));
        }
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        model::fs::atomic_write(path, &bytes, Some(0o600)).map_err(io::Error::other)
    }

    pub fn remove(path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| io::Error::other("private record has no parent"))?;
        std::fs::remove_file(path)?;
        model::fs::sync_dir(parent).map_err(io::Error::other)
    }
}
