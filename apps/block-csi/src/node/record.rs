//! Host-local attachment bookkeeping survives the CSI node process.
use crate::protocol::PublishGrant;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
pub(super) struct Record {
    pub grant: PublishGrant,
    pub stage: PathBuf,
    pub device: u64,
    pub targets: Vec<PathBuf>,
}

impl Record {
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        let raw = match crate::config::read_file(path, 32 * 1024) {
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
        let parent = path.parent().expect("private record has parent");
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer(&mut temporary, self).map_err(io::Error::other)?;
        temporary.flush()?;
        temporary.as_file().sync_all()?;
        temporary.persist(path).map_err(|error| error.error)?;
        File::open(parent)?.sync_all()
    }

    pub fn remove(path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)?;
        File::open(path.parent().expect("private record has parent"))?.sync_all()
    }
}
