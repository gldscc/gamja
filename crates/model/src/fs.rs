//! Crash-safe filesystem durability and bounded file-read helpers.

use crate::{Error, Result};
use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{IoSlice, Read, Write},
    path::{Component, Path, PathBuf},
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

fn normalize_dir_path(dir: &Path) -> Cow<'_, Path> {
    let bytes = dir.as_os_str().as_encoded_bytes();
    let needs_norm = (bytes.len() > 1 && matches!(bytes.last(), Some(b'/' | b'\\')))
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"\\.")
        || bytes.windows(3).any(|w| w == b"/./" || w == b"\\.\\");
    if needs_norm {
        Cow::Owned(dir.components().collect())
    } else {
        Cow::Borrowed(dir)
    }
}

fn ensure_existing_dir(path: &Path, not_dir_err: &'static str) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(Error::InvalidArgument(not_dir_err.into()));
    }
    Ok(())
}

fn is_allowed_os_root_symlink_ancestor(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let expected = match path.to_str() {
            Some("/tmp") => "private/tmp",
            Some("/var") => "private/var",
            Some("/etc") => "private/etc",
            _ => return false,
        };
        fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
            && fs::metadata(path).is_ok_and(|meta| meta.is_dir())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn is_permission_denied(err: &Error) -> bool {
    matches!(err, Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied)
}

fn is_non_writable_ancestor(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use rustix::fs::{Access, AtFlags, CWD, accessat};
        // Query effective credentials (AT_EACCESS) — the same credentials `mkdir(2)` uses.
        // Only treat an existing upper ancestor as non-writable when the kernel explicitly
        // denies W_OK (EACCES / EROFS); all other outcomes fail closed.
        matches!(
            accessat(CWD, path, Access::WRITE_OK, AtFlags::EACCESS),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::ROFS)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn create_private_dir_tree<F>(
    dir: &Path,
    not_dir_err: &'static str,
    mut sync_dir_fn: F,
) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    if dir.as_os_str().is_empty() {
        return Err(
            std::io::Error::new(std::io::ErrorKind::NotFound, "directory path is empty").into(),
        );
    }

    let normalized = normalize_dir_path(dir);
    let target = normalized.as_ref();

    let mut current = PathBuf::new();
    let mut saw_normal = false;
    let mut components = target.components().peekable();

    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        match component {
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => continue,
            Component::Normal(_) => {
                saw_normal = true;
                let is_leaf = components.peek().is_none();
                let created = match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if !meta.is_dir()
                            && (is_leaf
                                || !meta.file_type().is_symlink()
                                || !is_allowed_os_root_symlink_ancestor(&current))
                        {
                            return Err(Error::InvalidArgument(not_dir_err.into()));
                        }
                        false
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        match create_private_dir_once(&current) {
                            Ok(()) => true,
                            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                                ensure_existing_dir(&current, not_dir_err)?;
                                false
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                                return Err(Error::InvalidArgument(not_dir_err.into()));
                            }
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                        return Err(Error::InvalidArgument(not_dir_err.into()));
                    }
                    Err(err) => return Err(err.into()),
                };

                let parent = parent_dir_for_sync(&current);
                if let Err(err) = sync_dir_fn(parent) {
                    // Always fail closed when we created this child, when syncing the leaf's
                    // parent, on any non-PermissionDenied error, or when the ancestor is writable
                    // (meaning a prior attempt could have created a child entry that still needs
                    // syncing). Only skip PermissionDenied on genuinely non-writable traverse-only
                    // upper ancestors (e.g. root-owned 0711 or 0111 directories above data root).
                    if created
                        || is_leaf
                        || !is_permission_denied(&err)
                        || !is_non_writable_ancestor(parent)
                    {
                        return Err(err);
                    }
                }
            }
        }
    }

    if !saw_normal {
        ensure_existing_dir(target, not_dir_err)?;
    }
    sync_dir_fn(target)?;
    Ok(())
}

/// Ensure directory `dir` exists, validating every ancestor component as a real directory,
/// creating any missing components one at a time with mode `0o700` on Unix, and rejecting
/// non-directory or symlink components.
pub fn private_dir(dir: &Path) -> Result<()> {
    create_private_dir_tree(dir, "path is not a directory", |_| Ok(()))
}

/// Ensure directory `dir` exists durably with mode `0o700` on Unix for every newly created
/// component, validating every ancestor component as a real directory, rejecting non-directory
/// or symlink paths with `Error::InvalidArgument(not_dir_err)`, and `fsync`ing every directory
/// component's parent chain plus `dir` so both initial creation and retries after a prior
/// `fsync` failure establish full durability before returning `Ok(())`.
pub fn ensure_dir(dir: &Path, not_dir_err: &'static str) -> Result<()> {
    create_private_dir_tree(dir, not_dir_err, sync_dir)
}

/// Read at most `max_bytes` bytes from `path`, failing closed with [`Error::ResourceExhausted`]
/// if the file exceeds `max_bytes`.
pub fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    read_open_file_bounded(File::open(path)?, path, max_bytes)
}

fn read_open_file_bounded(file: File, path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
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

/// Read a private UTF-8 configuration file. Open non-blocking so non-regular
/// special files (such as named pipes) cannot stall the caller, then validate
/// file type and exact `0600` permissions on the same open file descriptor
/// before reading bytes.
pub fn read_private_text(path: &Path, max_bytes: usize) -> Result<String> {
    let invalid_file = || {
        Error::InvalidArgument(
            format!(
                "private configuration file '{}' must be a regular file with mode 0600",
                path.display()
            )
            .into(),
        )
    };
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        use std::os::unix::fs::PermissionsExt;

        let fd = match openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NXIO | rustix::io::Errno::OPNOTSUPP) => {
                return Err(invalid_file());
            }
            Err(err) => return Err(std::io::Error::from(err).into()),
        };
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(invalid_file());
        }
        let bytes = read_open_file_bounded(file, path, max_bytes)?;
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidArgument("private configuration must be valid UTF-8".into()))
    }
    #[cfg(not(unix))]
    {
        let _ = max_bytes;
        let _file = File::open(path)?;
        Err(invalid_file())
    }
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
        match private_dir(&file_path) {
            Err(Error::InvalidArgument(_)) => {}
            other => panic!("expected InvalidArgument for private_dir on file, got {other:?}"),
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn nested_private_dir_and_ensure_dir_enforce_mode_0700_on_every_component() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDirGuard::new("nested-mode-0700")?;

        let priv_leaf = dir.path().join("priv").join("l1").join("l2").join("l3");
        private_dir(&priv_leaf)?;
        for path in [
            dir.path().join("priv"),
            dir.path().join("priv/l1"),
            dir.path().join("priv/l1/l2"),
            priv_leaf.clone(),
        ] {
            assert!(path.is_dir(), "expected dir: {}", path.display());
            assert_eq!(
                fs::symlink_metadata(&path)?.permissions().mode() & 0o777,
                0o700,
                "expected 0o700 for {}",
                path.display()
            );
        }

        let ens_leaf = dir.path().join("ens").join("l1").join("l2").join("l3");
        ensure_dir(&ens_leaf, "not a dir")?;
        for path in [
            dir.path().join("ens"),
            dir.path().join("ens/l1"),
            dir.path().join("ens/l1/l2"),
            ens_leaf.clone(),
        ] {
            assert!(path.is_dir(), "expected dir: {}", path.display());
            assert_eq!(
                fs::symlink_metadata(&path)?.permissions().mode() & 0o777,
                0o700,
                "expected 0o700 for {}",
                path.display()
            );
        }

        // Paths with `.`, `..`, and trailing `/` normalize cleanly and preserve 0o700.
        let dot_path = PathBuf::from(format!("{}/./norm/a/../b/.", dir.path().display()));
        ensure_dir(&dot_path, "not a dir")?;
        for path in [
            dir.path().join("norm"),
            dir.path().join("norm/a"),
            dir.path().join("norm/b"),
        ] {
            assert!(path.is_dir(), "expected dir: {}", path.display());
            assert_eq!(
                fs::symlink_metadata(&path)?.permissions().mode() & 0o777,
                0o700,
                "expected 0o700 for {}",
                path.display()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_and_ensure_dir_enforce_mode_0700_under_permissive_umask() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        const ENV_KEY: &str = "GAMJA_TEST_UMASK_SUBPROCESS_DIR";
        if let Ok(base) = std::env::var(ENV_KEY) {
            let base = PathBuf::from(base);
            // Control check: prove umask 000 is active in this isolated child process.
            let control = base.join("control-umask-000");
            fs::create_dir(&control)?;
            assert_eq!(
                fs::symlink_metadata(&control)?.permissions().mode() & 0o777,
                0o777,
                "expected umask 000 to yield 0o777 for default create_dir"
            );

            private_dir(&base.join("priv/a/b/c"))?;
            ensure_dir(&base.join("ens/x/y/z"), "not a dir")?;
            return Ok(());
        }

        let dir = TempDirGuard::new("umask-000")?;
        let exe = std::env::current_exe()?;
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(
                "umask 000 && exec \"$1\" --exact fs::tests::private_dir_and_ensure_dir_enforce_mode_0700_under_permissive_umask --nocapture",
            )
            .arg("_")
            .arg(&exe)
            .env(ENV_KEY, dir.path())
            .output()?;
        assert!(
            output.status.success(),
            "umask 000 child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        for rel in [
            "priv",
            "priv/a",
            "priv/a/b",
            "priv/a/b/c",
            "ens",
            "ens/x",
            "ens/x/y",
            "ens/x/y/z",
        ] {
            let path = dir.path().join(rel);
            assert!(path.is_dir(), "expected dir: {}", path.display());
            assert_eq!(
                fs::symlink_metadata(&path)?.permissions().mode() & 0o777,
                0o700,
                "expected 0o700 under umask 000 for {}",
                path.display()
            );
        }
        Ok(())
    }

    #[test]
    fn private_dir_and_ensure_dir_reject_files_symlinks_and_empty_paths() -> Result<()> {
        let dir = TempDirGuard::new("reject-non-dir")?;

        // Idempotent success on existing paths including `.`.
        private_dir(dir.path())?;
        ensure_dir(dir.path(), "not a dir")?;
        private_dir(Path::new("."))?;
        ensure_dir(Path::new("."), "not a dir")?;

        // Empty path fails closed.
        assert!(matches!(private_dir(Path::new("")), Err(Error::Io(_))));
        assert!(matches!(
            ensure_dir(Path::new(""), "not a dir"),
            Err(Error::Io(_))
        ));

        // Non-directory ancestor fails closed.
        let file = dir.path().join("blocker");
        fs::write(&file, b"data")?;
        let under_file = file.join("child").join("grandchild");
        assert!(matches!(
            private_dir(&under_file),
            Err(Error::InvalidArgument(_))
        ));
        match ensure_dir(&under_file, "ancestor is not a directory") {
            Err(Error::InvalidArgument(msg)) => assert_eq!(msg, "ancestor is not a directory"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real_dir = dir.path().join("real-dir");
            fs::create_dir(&real_dir)?;
            let dir_link = dir.path().join("dir-link");
            symlink(&real_dir, &dir_link)?;

            // Reject symlink to directory (both bare and with trailing slash).
            assert!(matches!(
                private_dir(&dir_link),
                Err(Error::InvalidArgument(_))
            ));
            match ensure_dir(&dir_link, "symlink rejected") {
                Err(Error::InvalidArgument(msg)) => assert_eq!(msg, "symlink rejected"),
                other => panic!("expected InvalidArgument for symlink, got {other:?}"),
            }
            let dir_link_trailing = PathBuf::from(format!("{}/", dir_link.display()));
            assert!(matches!(
                ensure_dir(&dir_link_trailing, "trailing symlink rejected"),
                Err(Error::InvalidArgument(msg)) if msg == "trailing symlink rejected"
            ));

            // Reject non-dangling symlink as an ancestor before creating or accepting children.
            assert!(matches!(
                private_dir(&dir_link.join("child")),
                Err(Error::InvalidArgument(_))
            ));
            assert!(!real_dir.join("child").exists());
            assert!(matches!(
                ensure_dir(&dir_link.join("child/grandchild"), "symlink ancestor rejected"),
                Err(Error::InvalidArgument(msg)) if msg == "symlink ancestor rejected"
            ));
            assert!(!real_dir.join("child").exists());

            let existing_child = real_dir.join("existing-child");
            fs::create_dir(&existing_child)?;
            assert!(matches!(
                private_dir(&dir_link.join("existing-child")),
                Err(Error::InvalidArgument(_))
            ));
            assert!(matches!(
                ensure_dir(
                    &dir_link.join("existing-child"),
                    "existing under symlink ancestor rejected"
                ),
                Err(Error::InvalidArgument(msg)) if msg == "existing under symlink ancestor rejected"
            ));

            // Reject dangling symlink as leaf and as ancestor.
            let dangling = dir.path().join("dangling-link");
            symlink(dir.path().join("does-not-exist"), &dangling)?;
            assert!(matches!(
                private_dir(&dangling),
                Err(Error::InvalidArgument(_))
            ));
            assert!(matches!(
                ensure_dir(&dangling.join("child"), "dangling ancestor rejected"),
                Err(Error::InvalidArgument(msg)) if msg == "dangling ancestor rejected"
            ));
        }

        Ok(())
    }

    #[test]
    fn ensure_dir_syncs_every_created_component_parent_in_order() -> Result<()> {
        let dir = TempDirGuard::new("sync-order")?;
        let subtree_syncs = |synced: &[PathBuf]| -> Vec<PathBuf> {
            synced
                .iter()
                .filter(|p| p.starts_with(dir.path()))
                .cloned()
                .collect()
        };

        // Single missing level: syncs parent then leaf.
        let one = dir.path().join("one");
        let mut synced = Vec::new();
        create_private_dir_tree(&one, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(subtree_syncs(&synced), vec![dir.path().to_path_buf(), one]);

        // Multi-level missing path: syncs each newly created component's parent in order, then leaf.
        let nested = dir.path().join("a").join("b").join("c");
        synced.clear();
        create_private_dir_tree(&nested, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(
            subtree_syncs(&synced),
            vec![
                dir.path().to_path_buf(),
                dir.path().join("a"),
                dir.path().join("a/b"),
                nested.clone(),
            ]
        );

        // Calling again on existing directory still establishes full parent-chain + leaf durability.
        synced.clear();
        create_private_dir_tree(&nested, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(
            subtree_syncs(&synced),
            vec![
                dir.path().to_path_buf(),
                dir.path().join("a"),
                dir.path().join("a/b"),
                nested,
            ]
        );

        // Partially existing path syncs existing ancestor chain + newly created parents + new leaf.
        let branch = dir.path().join("a").join("b").join("d").join("e");
        synced.clear();
        create_private_dir_tree(&branch, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(
            subtree_syncs(&synced),
            vec![
                dir.path().to_path_buf(),
                dir.path().join("a"),
                dir.path().join("a/b"),
                dir.path().join("a/b/d"),
                branch,
            ]
        );
        Ok(())
    }

    #[test]
    fn create_private_dir_tree_propagates_creation_and_sync_failures() -> Result<()> {
        let dir = TempDirGuard::new("sync-and-create-fail")?;
        let subtree_syncs = |synced: &[PathBuf]| -> Vec<PathBuf> {
            synced
                .iter()
                .filter(|p| p.starts_with(dir.path()))
                .cloned()
                .collect()
        };

        // 1. Nested creation: injected mid-way parent sync failure stops immediately without
        // creating remaining children, and a subsequent retry recovers the failed ancestor sync
        // and completes creation durably.
        let fail_target = dir.path().join("a");
        let nested = dir.path().join("a").join("b").join("c");
        let mut synced = Vec::new();
        let err = create_private_dir_tree(&nested, "not a dir", |p| {
            synced.push(p.to_path_buf());
            if p == fail_target {
                return Err(Error::Io(std::io::Error::other("injected fsync failure")));
            }
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert_eq!(
            subtree_syncs(&synced),
            vec![dir.path().to_path_buf(), fail_target.clone()]
        );
        assert!(dir.path().join("a/b").is_dir());
        assert!(!nested.exists());

        synced.clear();
        create_private_dir_tree(&nested, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert!(nested.is_dir());
        assert_eq!(
            subtree_syncs(&synced),
            vec![
                dir.path().to_path_buf(),
                fail_target,
                dir.path().join("a/b"),
                nested,
            ]
        );

        // 2. Single-level creation: injected parent sync failure after mkdir succeeds is retried
        // on the next call even though the directory already exists.
        let single_parent_fail = dir.path().join("single-parent-fail");
        synced.clear();
        let err = create_private_dir_tree(&single_parent_fail, "not a dir", |p| {
            synced.push(p.to_path_buf());
            if p == dir.path() {
                return Err(Error::Io(std::io::Error::other(
                    "injected parent sync fail",
                )));
            }
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert!(single_parent_fail.is_dir());
        assert_eq!(subtree_syncs(&synced), vec![dir.path().to_path_buf()]);

        synced.clear();
        create_private_dir_tree(&single_parent_fail, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(
            subtree_syncs(&synced),
            vec![dir.path().to_path_buf(), single_parent_fail]
        );

        // 3. Single-level creation: injected leaf sync failure after mkdir + parent sync is
        // retried on the next call even though the directory already exists.
        let single_leaf_fail = dir.path().join("single-leaf-fail");
        synced.clear();
        let err = create_private_dir_tree(&single_leaf_fail, "not a dir", |p| {
            synced.push(p.to_path_buf());
            if p == single_leaf_fail {
                return Err(Error::Io(std::io::Error::other("injected leaf sync fail")));
            }
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert!(single_leaf_fail.is_dir());
        assert_eq!(
            subtree_syncs(&synced),
            vec![dir.path().to_path_buf(), single_leaf_fail.clone()]
        );

        synced.clear();
        create_private_dir_tree(&single_leaf_fail, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert_eq!(
            subtree_syncs(&synced),
            vec![dir.path().to_path_buf(), single_leaf_fail]
        );

        // 4. Ancestor sync PermissionDenied stays actionable across retries until it clears.
        let perm_parent = dir.path().join("perm-parent");
        let perm_mid = perm_parent.join("mid");
        let perm_leaf = perm_mid.join("leaf");
        synced.clear();
        let err = create_private_dir_tree(&perm_leaf, "not a dir", |p| {
            synced.push(p.to_path_buf());
            if p == perm_parent {
                return Err(Error::Io(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "injected ancestor permission denied",
                )));
            }
            Ok(())
        })
        .unwrap_err();
        match err {
            Error::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::PermissionDenied),
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
        assert!(perm_mid.is_dir());
        assert!(!perm_leaf.exists());

        // Retry while PermissionDenied persists must still fail (never silently succeed).
        synced.clear();
        let retry_err = create_private_dir_tree(&perm_leaf, "not a dir", |p| {
            synced.push(p.to_path_buf());
            if p == perm_parent {
                return Err(Error::Io(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "injected ancestor permission denied",
                )));
            }
            Ok(())
        })
        .unwrap_err();
        match retry_err {
            Error::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::PermissionDenied),
            other => panic!("expected PermissionDenied on retry, got {other:?}"),
        }
        assert!(!perm_leaf.exists());

        // Once PermissionDenied clears, retry completes and syncs the full chain durably.
        synced.clear();
        create_private_dir_tree(&perm_leaf, "not a dir", |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })?;
        assert!(perm_leaf.is_dir());
        assert_eq!(
            subtree_syncs(&synced),
            vec![dir.path().to_path_buf(), perm_parent, perm_mid, perm_leaf]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Read-only parent fails creation with PermissionDenied (skip only if running as root
            // where DAC read-only bits do not block mkdir).
            let ro_parent = dir.path().join("readonly");
            fs::create_dir(&ro_parent)?;
            fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500))?;
            let probe = ro_parent.join("child/grandchild");
            let res = ensure_dir(&probe, "not a dir");
            // Restore permissions before assertions so TempDirGuard cleans up cleanly.
            let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700));
            if let Err(err) = res {
                match err {
                    Error::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::PermissionDenied),
                    other => panic!("expected PermissionDenied, got {other:?}"),
                }
            }

            // Traverse-only (0o111) non-writable ancestor above a readable/writable (0o700) data
            // directory must still permit nested creation and sync all managed parents + leaf.
            let traverse = dir.path().join("traverse-only");
            let data = traverse.join("data");
            fs::create_dir(&traverse)?;
            fs::create_dir(&data)?;
            fs::set_permissions(&data, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&traverse, fs::Permissions::from_mode(0o111))?;

            let target = data.join("a").join("b").join("c");
            let mut managed_synced = Vec::new();
            let traverse_res = create_private_dir_tree(&target, "not a dir", |p| {
                let res = sync_dir(p);
                if res.is_ok() && p.starts_with(&data) {
                    managed_synced.push(p.to_path_buf());
                }
                res
            });
            let _ = fs::set_permissions(&traverse, fs::Permissions::from_mode(0o700));
            traverse_res?;
            for created_path in [data.join("a"), data.join("a/b"), target.clone()] {
                assert!(created_path.is_dir());
                assert_eq!(
                    fs::symlink_metadata(&created_path)?.permissions().mode() & 0o777,
                    0o700
                );
            }
            assert_eq!(
                managed_synced,
                vec![data.clone(), data.join("a"), data.join("a/b"), target]
            );

            // Write+search without read (0o300) ancestor allows mkdir but denies sync_dir; both
            // initial call and retry must fail with PermissionDenied until read permission is
            // restored (skipped only if running as root where DAC bits do not deny open).
            let write_only = dir.path().join("write-only");
            fs::create_dir(&write_only)?;
            fs::set_permissions(&write_only, fs::Permissions::from_mode(0o300))?;
            let open_denied = matches!(
                fs::File::open(&write_only),
                Err(err) if err.kind() == ErrorKind::PermissionDenied
            );
            let wo_target = write_only.join("mid").join("leaf");
            let first = ensure_dir(&wo_target, "not a dir");
            let second = ensure_dir(&wo_target, "not a dir");
            let _ = fs::set_permissions(&write_only, fs::Permissions::from_mode(0o700));
            if open_denied {
                match first {
                    Err(Error::Io(io_err)) => {
                        assert_eq!(io_err.kind(), ErrorKind::PermissionDenied)
                    }
                    other => panic!("expected PermissionDenied on first call, got {other:?}"),
                }
                match second {
                    Err(Error::Io(io_err)) => {
                        assert_eq!(io_err.kind(), ErrorKind::PermissionDenied)
                    }
                    other => panic!("expected PermissionDenied on retry, got {other:?}"),
                }
                assert!(write_only.join("mid").is_dir());
                assert!(!wo_target.exists());
                ensure_dir(&wo_target, "not a dir")?;
                assert!(wo_target.is_dir());
            }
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

    #[cfg(unix)]
    #[test]
    fn read_private_text_enforces_exact_mode_and_bounds() -> Result<()> {
        let dir = TempDirGuard::new("private-text")?;
        let path = dir.path().join("config.toml");
        atomic_write(&path, b"example", Some(0o644))?;
        let error = read_private_text(&path, 10).unwrap_err();
        assert!(error.to_string().contains("0600"));
        atomic_write(&path, b"example", Some(0o600))?;
        assert_eq!(read_private_text(&path, 7)?, "example");
        assert!(matches!(
            read_private_text(&path, 6),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_private_text_rejects_non_regular_files_promptly() -> Result<()> {
        use std::{
            os::unix::{fs::PermissionsExt, net::UnixListener},
            sync::mpsc,
            time::Duration,
        };

        let dir = TempDirGuard::new("nr")?;

        // 1. Named pipe (FIFO) with mode 0600 and no writer must fail immediately
        //    instead of blocking open(2).
        let fifo = dir.path().join("f");
        let status = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("0600")
            .arg(&fifo)
            .status()?;
        assert!(status.success(), "mkfifo failed: {status}");
        let (tx, rx) = mpsc::channel();
        let fifo_path = fifo.clone();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(read_private_text(&fifo_path, 64));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("read_private_text blocked on FIFO");
        handle.join().expect("fifo reader thread panicked");
        match result {
            Err(Error::InvalidArgument(msg)) => assert!(msg.contains("regular file"), "{msg}"),
            other => panic!("expected InvalidArgument for FIFO, got {other:?}"),
        }

        // 2. Directory with mode 0600 must be rejected as non-regular.
        let sub = dir.path().join("contexts.dir");
        fs::create_dir(&sub)?;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o600))?;
        let dir_result = read_private_text(&sub, 64);
        let _ = fs::set_permissions(&sub, fs::Permissions::from_mode(0o700));
        match dir_result {
            Err(Error::InvalidArgument(msg)) => assert!(msg.contains("regular file"), "{msg}"),
            other => panic!("expected InvalidArgument for directory, got {other:?}"),
        }

        // 3. Unix domain socket with mode 0600 must be rejected as non-regular.
        let sock = dir.path().join("s");
        let _listener = UnixListener::bind(&sock)?;
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
        match read_private_text(&sock, 64) {
            Err(Error::InvalidArgument(msg)) => assert!(msg.contains("regular file"), "{msg}"),
            other => panic!("expected InvalidArgument for Unix socket, got {other:?}"),
        }

        // 4. Missing path still surfaces Error::Io(NotFound) so callers can distinguish
        //    absent context files from invalid ones.
        let missing = dir.path().join("missing.toml");
        match read_private_text(&missing, 64) {
            Err(Error::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Error::Io(NotFound) for missing file, got {other:?}"),
        }
        Ok(())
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
