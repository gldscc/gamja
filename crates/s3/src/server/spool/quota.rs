use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use s3s::S3Result;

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
}
