//! Crash-safe filesystem durability and bounded file-read helpers.

use crate::{Error, Result};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{IoSlice, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static ATOMIC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn next_sibling_temp_path(parent: Option<&Path>, file_name: &OsStr) -> PathBuf {
    let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut name = OsString::from(".tmp-");
    name.push(file_name);
    name.push(format!("-{}-{seq}.tmp", std::process::id()));
    match parent {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    }
}

fn create_unique_temp_file(
    parent: Option<&Path>,
    file_name: &OsStr,
    mode: Option<u32>,
) -> Result<(File, PathBuf)> {
    const MAX_ATTEMPTS: usize = 64;
    for attempt in 0..MAX_ATTEMPTS {
        let tmp_path = next_sibling_temp_path(parent, file_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((file, tmp_path)),
            Err(err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
    unreachable!("MAX_ATTEMPTS loop always returns")
}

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
pub fn atomic_rename(src: &Path, dst: &Path) -> Result<()> {
    fs::rename(src, dst)?;
    #[cfg(unix)]
    {
        sync_dir(parent_dir_for_sync(dst))?;
    }
    Ok(())
}

/// Atomically write a file by streaming into a unique sibling temporary file (`create_new`),
/// enforcing optional Unix `mode` fail-closed via `fchmod`, `fsync`ing the file, and durably
/// renaming it onto `path` (including parent-directory `fsync`). Any failure removes the
/// temporary file before returning.
pub fn atomic_write_with(
    path: &Path,
    mode: Option<u32>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let Some(file_name) = path.file_name().filter(|name| !name.is_empty()) else {
        return Err(Error::InvalidArgument(
            "atomic write path must have a file name".into(),
        ));
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let (mut file, tmp_path) = create_unique_temp_file(parent, file_name, mode)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }

    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    atomic_rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Atomically write `bytes` to `path` with optional Unix `mode` enforcement and full durability
/// (`fsync` temp file + `fs::rename` + parent-directory `fsync`).
pub fn atomic_write(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    atomic_write_with(path, mode, |file| {
        file.write_all(bytes)?;
        Ok(())
    })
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
pub fn private_dir(dir: &Path) -> Result<()> {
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
pub fn ensure_dir(dir: &Path, not_dir_err: &'static str) -> Result<()> {
    match create_private_dir_once(dir) {
        Ok(()) => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(Error::InvalidArgument(not_dir_err.into()));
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

/// Read at most `max_bytes` bytes from `path`, failing closed with [`Error::ResourceExhausted`]
/// if the file exceeds `max_bytes`.
pub fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(Error::ResourceExhausted(
            format!("file '{}' exceeds {max_bytes}-byte limit", path.display()).into(),
        ));
    }
    Ok(bytes)
}

/// Write all bytes across `bufs` to `writer` using vectored I/O, advancing across
/// partial writes and retrying on `ErrorKind::Interrupted`. Fails closed with
/// `Error::Io(WriteZero)` if `write_vectored` returns `Ok(0)` while non-empty slices remain.
pub fn write_all_vectored<W: Write>(writer: &mut W, mut bufs: &mut [IoSlice<'_>]) -> Result<()> {
    IoSlice::advance_slices(&mut bufs, 0);
    while !bufs.is_empty() {
        match writer.write_vectored(bufs) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write_vectored returned 0 bytes written",
                )));
            }
            Ok(written) => IoSlice::advance_slices(&mut bufs, written),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(Error::Io(err)),
        }
    }
    Ok(())
}

/// Read a UTF-8 text file bounded to `max_bytes`, failing closed with [`Error::ResourceExhausted`]
/// when oversized or [`Error::InvalidArgument`] when the bytes are not valid UTF-8.
pub fn read_text(path: &Path, max_bytes: usize) -> Result<String> {
    let bytes = read_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|err| Error::invalid_input("file must be valid UTF-8", err))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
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
    fn atomic_rename_replaces_existing_file() -> Result<()> {
        let dir = TempDirGuard::new("file-replace")?;
        let src = dir.path().join("config.toml.tmp");
        let dst = dir.path().join("config.toml");

        fs::write(&dst, b"old-content")?;
        fs::write(&src, b"new-content")?;
        let file = fs::File::open(&src)?;
        file.sync_all()?;
        drop(file);

        atomic_rename(&src, &dst)?;
        assert!(!src.exists());
        assert_eq!(read_bounded(&dst, 64)?, b"new-content");
        Ok(())
    }

    #[test]
    fn atomic_rename_moves_directory_with_contents() -> Result<()> {
        let dir = TempDirGuard::new("dir-move")?;
        let tmp_snap = dir.path().join(".tmp-snap-1");
        let final_snap = dir.path().join("snap-1");
        fs::create_dir_all(&tmp_snap)?;
        fs::write(tmp_snap.join("manifest.json"), b"{\"version\":1}")?;
        sync_dir(&tmp_snap)?;

        atomic_rename(&tmp_snap, &final_snap)?;
        assert!(!tmp_snap.exists());
        assert_eq!(
            read_bounded(&final_snap.join("manifest.json"), 64)?,
            b"{\"version\":1}"
        );
        Ok(())
    }

    #[test]
    fn atomic_rename_propagates_not_found_error() -> Result<()> {
        let dir = TempDirGuard::new("missing-src")?;
        match atomic_rename(&dir.path().join("missing"), &dir.path().join("dst")) {
            Err(Error::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Error::Io(NotFound), got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn private_dir_and_ensure_dir_handle_creation_idempotency_and_file_conflict() -> Result<()> {
        let dir = TempDirGuard::new("ensure-dir")?;
        let nested = dir.path().join("a").join("b");
        private_dir(&nested)?;
        private_dir(&nested)?;
        assert!(nested.is_dir());

        let durable = dir.path().join("durable-sub");
        ensure_dir(&durable, "not a dir")?;
        ensure_dir(&durable, "not a dir")?;
        assert!(durable.is_dir());

        let file_path = dir.path().join("regular-file");
        fs::write(&file_path, b"x")?;
        match ensure_dir(&file_path, "path is not a directory") {
            Err(Error::InvalidArgument(msg)) => assert_eq!(msg, "path is not a directory"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn atomic_write_creates_and_overwrites_without_leftovers() -> Result<()> {
        let dir = TempDirGuard::new("atomic-overwrite")?;
        let target = dir.path().join("config.json");

        atomic_write(&target, b"first-version", None)?;
        assert_eq!(read_bounded(&target, 64)?, b"first-version");

        atomic_write(&target, b"second-version", Some(0o644))?;
        assert_eq!(read_bounded(&target, 64)?, b"second-version");

        let entries: Vec<_> = fs::read_dir(dir.path())?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "config.json");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_enforces_unix_mode_0600() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDirGuard::new("mode-0600")?;
        let secret = dir.path().join("tls.key");

        atomic_write(&secret, b"secret-v1", Some(0o600))?;
        assert_eq!(fs::metadata(&secret)?.permissions().mode() & 0o777, 0o600);

        atomic_write(&secret, b"secret-v2", Some(0o600))?;
        assert_eq!(fs::metadata(&secret)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(read_bounded(&secret, 64)?, b"secret-v2");
        Ok(())
    }

    #[test]
    fn atomic_write_cleans_up_temp_file_on_error() -> Result<()> {
        let dir = TempDirGuard::new("error-cleanup")?;
        let missing_target = dir.path().join("absent.bin");

        let err = atomic_write_with(&missing_target, Some(0o600), |file| {
            file.write_all(b"partial")?;
            Err(Error::InvalidArgument("injected write failure".into()))
        })
        .unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(ref m) if m == "injected write failure"
        ));
        assert!(!missing_target.exists());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);

        let existing_target = dir.path().join("existing.bin");
        atomic_write(&existing_target, b"intact", Some(0o600))?;
        let err = atomic_write_with(&existing_target, Some(0o600), |file| {
            file.write_all(b"corrupt")?;
            Err(Error::InvalidArgument("injected overwrite failure".into()))
        })
        .unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(ref m) if m == "injected overwrite failure"
        ));
        assert_eq!(read_bounded(&existing_target, 64)?, b"intact");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn atomic_write_rejects_paths_without_filename() {
        for bad in [Path::new(""), Path::new("/"), Path::new("..")] {
            assert!(matches!(
                atomic_write(bad, b"x", None),
                Err(Error::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn read_bounded_and_read_text_enforce_limits_utf8_and_not_found() -> Result<()> {
        let dir = TempDirGuard::new("read-bounded")?;

        let exact = dir.path().join("exact.txt");
        fs::write(&exact, b"gamja")?;
        assert_eq!(read_bounded(&exact, 5)?, b"gamja");
        assert_eq!(read_text(&exact, 5)?, "gamja");

        let empty = dir.path().join("empty.txt");
        fs::write(&empty, b"")?;
        assert_eq!(read_bounded(&empty, 0)?, b"");
        assert_eq!(read_text(&empty, 0)?, "");

        let over = dir.path().join("over.txt");
        fs::write(&over, b"gamja!")?;
        assert!(matches!(
            read_bounded(&over, 5),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            read_text(&over, 5),
            Err(Error::ResourceExhausted(_))
        ));

        let bad_utf8 = dir.path().join("bad-utf8.bin");
        fs::write(&bad_utf8, [0xff, 0xfe, 0x00])?;
        assert_eq!(read_bounded(&bad_utf8, 3)?, vec![0xff, 0xfe, 0x00]);
        assert!(matches!(
            read_text(&bad_utf8, 3),
            Err(Error::InvalidArgument(_))
        ));

        let missing = dir.path().join("missing.txt");
        match read_bounded(&missing, 16) {
            Err(Error::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Error::Io(NotFound), got {other:?}"),
        }
        match read_text(&missing, 16) {
            Err(Error::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Error::Io(NotFound), got {other:?}"),
        }
        Ok(())
    }

    struct PartialVectoredWriter {
        max_per_call: usize,
        interrupt_every: usize,
        calls: usize,
        out: Vec<u8>,
        fail_zero_after: Option<usize>,
    }

    impl Write for PartialVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let bufs = [IoSlice::new(buf)];
            self.write_vectored(&bufs)
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            self.calls = self.calls.saturating_add(1);
            if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
                return Err(std::io::Error::new(
                    ErrorKind::Interrupted,
                    "simulated eintr",
                ));
            }
            if let Some(limit) = self.fail_zero_after
                && self.out.len() >= limit
            {
                return Ok(0);
            }
            let mut rem = self.max_per_call;
            let mut total = 0usize;
            for slice in bufs {
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                self.out.extend_from_slice(&slice[..take]);
                total += take;
                rem -= take;
            }
            Ok(total)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_all_vectored_handles_partial_writes_eintr_and_write_zero() -> Result<()> {
        let mut writer = PartialVectoredWriter {
            max_per_call: 3,
            interrupt_every: 2,
            calls: 0,
            out: Vec::new(),
            fail_zero_after: None,
        };
        let mut slices = [
            IoSlice::new(b""),
            IoSlice::new(b"HEADER-123"),
            IoSlice::new(b""),
            IoSlice::new(b"BODY-PAYLOAD-XYZ"),
        ];
        write_all_vectored(&mut writer, &mut slices)?;
        assert_eq!(writer.out, b"HEADER-123BODY-PAYLOAD-XYZ");

        let mut zero_writer = PartialVectoredWriter {
            max_per_call: 4,
            interrupt_every: 0,
            calls: 0,
            out: Vec::new(),
            fail_zero_after: Some(4),
        };
        let mut slices = [IoSlice::new(b"ABCDEF"), IoSlice::new(b"GHIJ")];
        let err = write_all_vectored(&mut zero_writer, &mut slices).unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        Ok(())
    }
}
