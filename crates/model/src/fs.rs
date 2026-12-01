//! Crash-safe filesystem durability helpers (POSIX parent-directory `fsync` after rename).

use crate::{Error, Result};
use std::{fs, path::Path};

/// Return the parent directory to `fsync` for `dst`, falling back to `.` for
/// bare relative paths (`dst.parent() == Some("")` or `None`).
#[cfg(any(unix, test))]
fn parent_dir_for_sync(dst: &Path) -> &Path {
    match dst.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Flush directory metadata changes (file creations, renames, unlinks) to durable storage.
///
/// On Unix, opens the directory and invokes `File::sync_all` (`fsync(2)`).
/// On non-Unix targets, this is a no-op because directory handles cannot be opened
/// with standard `File::open`.
pub fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let handle = fs::File::open(dir)?;
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Atomically rename `src` to `dst` and `fsync` the destination's parent directory on Unix
/// so the directory entry update survives sudden power loss or kernel crash.
///
/// Callers remain responsible for calling `sync_data`/`sync_all` on `src` (and `sync_dir`
/// on `src` when renaming a newly populated directory) prior to invoking this function.
pub fn atomic_rename_durable(src: &Path, dst: &Path) -> Result<()> {
    fs::rename(src, dst)?;
    #[cfg(unix)]
    {
        sync_dir(parent_dir_for_sync(dst))?;
    }
    Ok(())
}

fn create_private_dir_once(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Ensure directory `dir` exists, creating it with mode `0o700` on Unix (or creating
/// missing ancestors via `create_dir_all` when the parent does not yet exist).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    match create_private_dir_once(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Ensure directory `dir` exists durably with mode `0o700` on Unix, rejecting non-directory
/// files at `dir` with `Error::InvalidArgument(not_dir_err)` and syncing directory metadata.
pub fn ensure_private_dir_durable(dir: &Path, not_dir_err: &'static str) -> Result<()> {
    match create_private_dir_once(dir) {
        Ok(()) => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(Error::InvalidArgument(not_dir_err));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            sync_dir(dir)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use std::{
        io::ErrorKind,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "gamja-model-fs-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parent_dir_resolution_handles_nested_and_bare_relative_paths() {
        assert_eq!(
            parent_dir_for_sync(Path::new("/a/b/file.toml")),
            Path::new("/a/b")
        );
        assert_eq!(
            parent_dir_for_sync(Path::new("nested/file.toml")),
            Path::new("nested")
        );
        assert_eq!(parent_dir_for_sync(Path::new("file.toml")), Path::new("."));
        assert_eq!(parent_dir_for_sync(Path::new("")), Path::new("."));
    }

    #[test]
    fn atomic_rename_durable_replaces_existing_file() -> Result<()> {
        let dir = TempDirGuard::new("file-replace")?;
        let src = dir.path().join("config.toml.tmp");
        let dst = dir.path().join("config.toml");

        fs::write(&dst, b"old-content")?;
        fs::write(&src, b"new-content")?;
        let file = fs::File::open(&src)?;
        file.sync_all()?;
        drop(file);

        atomic_rename_durable(&src, &dst)?;
        assert!(!src.exists());
        assert_eq!(fs::read(&dst)?, b"new-content");
        Ok(())
    }

    #[test]
    fn atomic_rename_durable_moves_directory_with_contents() -> Result<()> {
        let dir = TempDirGuard::new("dir-move")?;
        let tmp_snap = dir.path().join(".tmp-snap-1");
        let final_snap = dir.path().join("snap-1");
        fs::create_dir_all(&tmp_snap)?;
        fs::write(tmp_snap.join("manifest.json"), b"{\"version\":1}")?;
        sync_dir(&tmp_snap)?;

        atomic_rename_durable(&tmp_snap, &final_snap)?;
        assert!(!tmp_snap.exists());
        assert_eq!(
            fs::read(final_snap.join("manifest.json"))?,
            b"{\"version\":1}"
        );
        Ok(())
    }

    #[test]
    fn atomic_rename_durable_propagates_not_found_error() -> Result<()> {
        let dir = TempDirGuard::new("missing-src")?;
        match atomic_rename_durable(&dir.path().join("missing"), &dir.path().join("dst")) {
            Err(Error::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Error::Io(NotFound), got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn ensure_private_dir_and_durable_handle_creation_idempotency_and_file_conflict() -> Result<()>
    {
        let dir = TempDirGuard::new("ensure-dir")?;
        let nested = dir.path().join("a").join("b");
        ensure_private_dir(&nested)?;
        ensure_private_dir(&nested)?;
        assert!(nested.is_dir());

        let durable = dir.path().join("durable-sub");
        ensure_private_dir_durable(&durable, "not a dir")?;
        ensure_private_dir_durable(&durable, "not a dir")?;
        assert!(durable.is_dir());

        let file_path = dir.path().join("regular-file");
        fs::write(&file_path, b"x")?;
        match ensure_private_dir_durable(&file_path, "path is not a directory") {
            Err(Error::InvalidArgument(msg)) => assert_eq!(msg, "path is not a directory"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
        Ok(())
    }
}
