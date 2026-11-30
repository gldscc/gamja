use std::{
    fs,
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use s3s::S3Result;

use super::{internal, sync_dir};

pub(crate) struct Quota {
    pub(super) used: AtomicU64,
    limit: u64,
}

impl Quota {
    pub fn open(path: &Path, limit: u64) -> model::Result<Self> {
        fn count(path: &Path, depth: usize) -> std::io::Result<u64> {
            if depth > 3 {
                return Err(std::io::Error::other("invalid S3 workspace nesting"));
            }
            let mut bytes = 0u64;
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_symlink() {
                    return Err(std::io::Error::other("symlinks forbidden in S3 workspace"));
                }
                let size = if kind.is_dir() {
                    count(&entry.path(), depth + 1)?
                } else {
                    entry.metadata()?.len()
                };
                bytes = bytes
                    .checked_add(size)
                    .ok_or_else(|| std::io::Error::other("spool size overflow"))?;
            }
            Ok(bytes)
        }
        let used = count(path, 0)?;
        if used > limit {
            return Err(model::Error::ResourceExhausted(
                "S3 spool already exceeds configured quota".to_owned(),
            ));
        }
        Ok(Self {
            used: AtomicU64::new(used),
            limit,
        })
    }

    pub fn reserve(&self, bytes: u64) -> S3Result<()> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|value| *value <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| s3s::s3_error!(SlowDown, "Spool quota exhausted"))
    }

    pub fn release(&self, bytes: u64) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }

    pub fn remove(&self, path: &Path) -> S3Result<()> {
        match fs::metadata(path) {
            Ok(metadata) => match fs::remove_file(path) {
                Ok(()) => {
                    self.release(metadata.len());
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(internal(error)),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(internal(error)),
        }
    }

    pub fn save_json(&self, path: &Path, value: &impl serde::Serialize) -> S3Result<()> {
        let bytes = serde_json::to_vec(value).map_err(internal)?;
        if bytes.len() > 64 * 1024 {
            return Err(s3s::s3_error!(InvalidRequest, "Metadata too large"));
        }
        let previous = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        self.reserve(bytes.len() as u64)?;
        let parent = path.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
        let mut published = false;
        let result = (|| {
            let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(internal)?;
            temporary.write_all(&bytes).map_err(internal)?;
            temporary.as_file().sync_all().map_err(internal)?;
            temporary.persist(path).map_err(internal)?;
            published = true;
            sync_dir(parent)
        })();
        match result {
            Ok(()) => {
                self.release(previous);
                Ok(())
            }
            Err(error) => {
                self.release(if published {
                    previous
                } else {
                    bytes.len() as u64
                });
                Err(error)
            }
        }
    }
}
