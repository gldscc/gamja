//! Exclusive per-run staging directory creation, handle-bound I/O, and verified cleanup.

use super::super::{STATE_FILE_NAME, StackState};
#[cfg(unix)]
use super::{
    super::{ensure_private_dir, generate_owner_id},
    normal_segments,
};
use model::{Error, Result};
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{
        AtFlags, CWD, Dir, FileType, Mode, OFlags, fchmod, fsync, linkat, mkdirat, openat,
        renameat, statat, unlinkat,
    },
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(unix)]
const STAGING_DIR_PREFIX: &str = ".gamja-stage-";
#[cfg(unix)]
const STAGING_MARKER_FILE_NAME: &str = ".gamja-staging-marker";
#[cfg(unix)]
const STAGED_ENTRY_FILE_NAME: &str = "staged";
#[cfg(unix)]
const STAGING_NONCE_HEX_LEN: usize = 32;

/// Journal record for an exclusively created per-run staging directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingJournal {
    /// Relative path beneath `<state-dir>` of the exclusive `0700` staging directory.
    pub dir: String,
    /// 128-bit lowercase hex nonce written to the directory's ownership marker file.
    pub nonce: String,
}

/// Why recovery or purge refused to delete a journaled staging directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StagingOwnershipLossReason {
    #[cfg(unix)]
    InvalidJournal,
    #[cfg(unix)]
    Missing,
    #[cfg(unix)]
    NotDirectoryOrSymlink,
    #[cfg(unix)]
    MarkerMissingOrUnreadable,
    #[cfg(unix)]
    MarkerMismatch,
    #[cfg(unix)]
    UnexpectedEntry,
    #[cfg(not(unix))]
    UnsupportedPlatform,
}

impl fmt::Display for StagingOwnershipLossReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(unix)]
            Self::InvalidJournal => "invalid staging journal record",
            #[cfg(unix)]
            Self::Missing => "staging directory is missing",
            #[cfg(unix)]
            Self::NotDirectoryOrSymlink => "staging path is a symlink or not a directory",
            #[cfg(unix)]
            Self::MarkerMissingOrUnreadable => "staging marker is missing or not a regular file",
            #[cfg(unix)]
            Self::MarkerMismatch => "staging marker nonce does not match",
            #[cfg(unix)]
            Self::UnexpectedEntry => "staging directory contains a non-regular or replaced entry",
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => "handle-bound staging cleanup is unsupported on this OS",
        })
    }
}

/// Typed warning emitted when recovery or purge cannot prove ownership of a journaled staging
/// directory and leaves the filesystem entry untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StagingOwnershipLost {
    pub(crate) dir: String,
    pub(crate) reason: StagingOwnershipLossReason,
}

impl fmt::Display for StagingOwnershipLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "leaving bootstrap staging entry `{}` untouched ({})",
            self.dir, self.reason
        )
    }
}

pub(super) enum StagingCleanup {
    None,
    #[cfg(unix)]
    Cleaned {
        parent_dir: PathBuf,
        removed_any: bool,
    },
    OwnershipLost(StagingOwnershipLost),
}

/// Create an exclusive `0700` per-run staging directory on the destination filesystem beneath
/// `state_dir`, write its ownership marker, persist the journal, and create the staged file
/// through the held directory fd.
pub(crate) fn stage_owned_file(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    let staged = stage_owned_handle(state_dir, stack, target, bytes, mode)?;
    Ok(staged.into_path())
}

#[cfg(test)]
pub(crate) fn stage_owned_file_with_hooks(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    mode: u32,
    before_mkdir: impl FnOnce(&Path) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<PathBuf> {
    let staged =
        stage_owned_handle_with_hooks(state_dir, stack, target, mode, before_mkdir, write)?;
    Ok(staged.into_path())
}

pub(super) fn stage_owned_handle(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<StagedHandle> {
    stage_owned_handle_with_hooks(
        state_dir,
        stack,
        target,
        mode,
        |_| Ok(()),
        |file| Ok(file.write_all(bytes)?),
    )
}

pub(crate) fn discard_staged_file(state_dir: &Path, stack: &mut StackState) -> Result<()> {
    if let Some(warning) = discard_staged_file_reporting(state_dir, stack)? {
        eprintln!("gamja: warning: {warning}");
    }
    Ok(())
}

pub(crate) fn discard_staged_file_reporting(
    state_dir: &Path,
    stack: &mut StackState,
) -> Result<Option<StagingOwnershipLost>> {
    if stack.staging.is_none() {
        return Ok(None);
    }
    let outcome = remove_staged_dir(state_dir, stack)?;
    stack.staging = None;
    if state_dir.join(STATE_FILE_NAME).is_file() {
        stack.save(state_dir)?;
    }
    Ok(match outcome {
        StagingCleanup::None => None,
        #[cfg(unix)]
        StagingCleanup::Cleaned { .. } => None,
        StagingCleanup::OwnershipLost(warning) => Some(warning),
    })
}

#[cfg(unix)]
pub(super) struct StagedHandle {
    parent_fd: OwnedFd,
    dirfd: OwnedFd,
    parent_dir: PathBuf,
    dir_name: String,
    rel_dir: String,
    path: PathBuf,
}

#[cfg(unix)]
impl StagedHandle {
    fn into_path(self) -> PathBuf {
        self.path
    }

    pub(super) fn link_to(&self, target_name: &str) -> std::io::Result<()> {
        linkat(
            &self.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.parent_fd,
            target_name,
            AtFlags::empty(),
        )
        .map_err(std::io::Error::from)?;
        fsync(&self.parent_fd).map_err(std::io::Error::from)
    }

    pub(super) fn rename_to(&self, target_name: &str) -> Result<()> {
        renameat(
            &self.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.parent_fd,
            target_name,
        )
        .map_err(std::io::Error::from)?;
        fsync(&self.parent_fd).map_err(std::io::Error::from)?;
        Ok(())
    }

    pub(super) fn cleanup(self, state_dir: &Path, stack: &mut StackState) -> Result<()> {
        let outcome = cleanup_verified_dir(
            self.parent_fd,
            self.dirfd,
            &self.dir_name,
            &self.rel_dir,
            self.parent_dir,
        )?;
        stack.staging = None;
        if let StagingCleanup::OwnershipLost(warning) = outcome {
            eprintln!("gamja: warning: {warning}");
            if state_dir.join(STATE_FILE_NAME).is_file() {
                stack.save(state_dir)?;
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn stage_owned_handle_with_hooks(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    mode: u32,
    before_mkdir: impl FnOnce(&Path) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<StagedHandle> {
    use std::os::unix::fs::PermissionsExt;

    discard_staged_file(state_dir, stack)?;
    ensure_private_dir(state_dir)?;
    let invalid = || Error::InvalidArgument("invalid bootstrap staging path".into());
    let rel_target = target.strip_prefix(state_dir).map_err(|_| invalid())?;
    let parent_segments = normal_segments(rel_target.parent().unwrap_or_else(|| Path::new("")))
        .ok_or_else(invalid)?;
    let (parent_fd, parent_dir) =
        open_dir_chain(state_dir, &parent_segments)?.map_err(|reason| {
            Error::InvalidArgument(format!("invalid staging parent: {reason}").into())
        })?;

    let nonce = generate_owner_id()?;
    let dir_name = format!("{STAGING_DIR_PREFIX}{nonce}");
    let rel_dir = if parent_segments.is_empty() {
        dir_name.clone()
    } else {
        format!("{}/{dir_name}", parent_segments.join("/"))
    };
    let dir_path = parent_dir.join(&dir_name);
    before_mkdir(&dir_path)?;

    match mkdirat(&parent_fd, &dir_name, Mode::RWXU) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            return Err(Error::Conflict(
                format!(
                    "bootstrap staging directory `{}` already exists",
                    dir_path.display()
                )
                .into(),
            ));
        }
        Err(err) => return Err(std::io::Error::from(err).into()),
    }

    let dirfd = open_dir_child(&parent_fd, &dir_name)?
        .map_err(|reason| Error::Conflict(format!("staging directory race: {reason}").into()))?;
    fchmod(&dirfd, Mode::RWXU).map_err(std::io::Error::from)?;

    let mut marker = open_excl_file(&dirfd, STAGING_MARKER_FILE_NAME)?;
    marker.write_all(nonce.as_bytes())?;
    marker.sync_all()?;
    fsync(&dirfd).map_err(std::io::Error::from)?;
    fsync(&parent_fd).map_err(std::io::Error::from)?;

    stack.staging = Some(StagingJournal {
        dir: rel_dir.clone(),
        nonce,
    });
    stack.save(state_dir)?;

    let mut file = open_excl_file(&dirfd, STAGED_ENTRY_FILE_NAME)?;
    write(&mut file)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    fsync(&dirfd).map_err(std::io::Error::from)?;

    Ok(StagedHandle {
        parent_fd,
        dirfd,
        parent_dir,
        dir_name,
        rel_dir,
        path: dir_path.join(STAGED_ENTRY_FILE_NAME),
    })
}

#[cfg(unix)]
fn classify_open_dir_err(err: Errno) -> Result<StagingOwnershipLossReason> {
    match err {
        Errno::NOENT => Ok(StagingOwnershipLossReason::Missing),
        Errno::NOTDIR | Errno::LOOP | Errno::MLINK => {
            Ok(StagingOwnershipLossReason::NotDirectoryOrSymlink)
        }
        other => Err(std::io::Error::from(other).into()),
    }
}

#[cfg(unix)]
fn open_dir_child(
    parent: &OwnedFd,
    name: &str,
) -> Result<std::result::Result<OwnedFd, StagingOwnershipLossReason>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => Ok(Ok(fd)),
        Err(err) => Ok(Err(classify_open_dir_err(err)?)),
    }
}

#[cfg(unix)]
fn open_dir_chain(
    state_dir: &Path,
    segments: &[&str],
) -> Result<std::result::Result<(OwnedFd, PathBuf), StagingOwnershipLossReason>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut cur_fd = match openat(CWD, state_dir, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(err) => return Ok(Err(classify_open_dir_err(err)?)),
    };
    let mut cur_path = state_dir.to_path_buf();
    for seg in segments {
        match open_dir_child(&cur_fd, seg)? {
            Ok(fd) => {
                cur_fd = fd;
                cur_path.push(seg);
            }
            Err(reason) => return Ok(Err(reason)),
        }
    }
    Ok(Ok((cur_fd, cur_path)))
}

#[cfg(unix)]
fn open_excl_file(dirfd: &OwnedFd, name: &str) -> Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dirfd, name, flags, Mode::RUSR | Mode::WUSR).map_err(std::io::Error::from)?;
    Ok(File::from(fd))
}

#[cfg(unix)]
fn parse_journal_dir(journal: &StagingJournal) -> Option<(Vec<&str>, &str)> {
    let valid_nonce = journal.nonce.len() == STAGING_NONCE_HEX_LEN
        && journal
            .nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid_nonce {
        return None;
    }
    let mut segments = normal_segments(Path::new(&journal.dir))?;
    let dir_name = segments.pop()?;
    (dir_name.strip_prefix(STAGING_DIR_PREFIX) == Some(journal.nonce.as_str()))
        .then_some((segments, dir_name))
}

#[cfg(unix)]
pub(super) fn remove_staged_dir(state_dir: &Path, stack: &StackState) -> Result<StagingCleanup> {
    use std::io::Read;

    let Some(journal) = stack.staging.as_ref() else {
        return Ok(StagingCleanup::None);
    };
    let lost = |reason| {
        Ok(StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: journal.dir.clone(),
            reason,
        }))
    };
    let Some((parent_segments, dir_name)) = parse_journal_dir(journal) else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    let (parent_fd, parent_dir) = match open_dir_chain(state_dir, &parent_segments)? {
        Ok(res) => res,
        Err(reason) => return lost(reason),
    };
    let dirfd = match open_dir_child(&parent_fd, dir_name)? {
        Ok(fd) => fd,
        Err(reason) => return lost(reason),
    };

    let marker_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let marker_fd = match openat(
        &dirfd,
        STAGING_MARKER_FILE_NAME,
        marker_flags,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(
            Errno::NOENT
            | Errno::LOOP
            | Errno::MLINK
            | Errno::NXIO
            | Errno::OPNOTSUPP
            | Errno::ISDIR
            | Errno::NOTDIR,
        ) => return lost(StagingOwnershipLossReason::MarkerMissingOrUnreadable),
        Err(err) => return Err(std::io::Error::from(err).into()),
    };
    let marker_file = File::from(marker_fd);
    let meta = marker_file.metadata()?;
    if !meta.is_file() {
        return lost(StagingOwnershipLossReason::MarkerMissingOrUnreadable);
    }
    if meta.len() != STAGING_NONCE_HEX_LEN as u64 {
        return lost(StagingOwnershipLossReason::MarkerMismatch);
    }
    let mut bytes = Vec::with_capacity(STAGING_NONCE_HEX_LEN + 1);
    marker_file
        .take((STAGING_NONCE_HEX_LEN + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() != journal.nonce.len() || !model::crypto::ct_eq(&bytes, journal.nonce.as_bytes())
    {
        return lost(StagingOwnershipLossReason::MarkerMismatch);
    }

    cleanup_verified_dir(parent_fd, dirfd, dir_name, &journal.dir, parent_dir)
}

#[cfg(unix)]
fn stat_is_regular_at<P: rustix::path::Arg>(dirfd: &OwnedFd, name: P) -> Result<Option<bool>> {
    match statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        )),
        Err(Errno::NOENT) => Ok(None),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(unix)]
fn unlink_entry_at<P: rustix::path::Arg>(dirfd: &OwnedFd, name: P) -> Result<bool> {
    match unlinkat(dirfd, name, AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(unix)]
fn cleanup_verified_dir(
    parent_fd: OwnedFd,
    dirfd: OwnedFd,
    dir_name: &str,
    rel_dir: &str,
    parent_dir: PathBuf,
) -> Result<StagingCleanup> {
    let lost = |reason| {
        Ok(StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: rel_dir.to_owned(),
            reason,
        }))
    };

    let mut entries = Vec::new();
    for entry_res in Dir::read_from(&dirfd).map_err(std::io::Error::from)? {
        let entry = entry_res.map_err(std::io::Error::from)?;
        let name = entry.file_name();
        if name != c"." && name != c".." && name.to_bytes() != STAGING_MARKER_FILE_NAME.as_bytes() {
            entries.push(name.to_owned());
        }
    }

    for name in &entries {
        if stat_is_regular_at(&dirfd, name.as_c_str())? == Some(false) {
            return lost(StagingOwnershipLossReason::UnexpectedEntry);
        }
    }
    let mut removed_any = false;
    for name in &entries {
        removed_any |= unlink_entry_at(&dirfd, name.as_c_str())?;
    }
    match stat_is_regular_at(&dirfd, STAGING_MARKER_FILE_NAME)? {
        Some(true) => removed_any |= unlink_entry_at(&dirfd, STAGING_MARKER_FILE_NAME)?,
        Some(false) => return lost(StagingOwnershipLossReason::MarkerMissingOrUnreadable),
        None => {}
    }

    fsync(&dirfd).map_err(std::io::Error::from)?;
    drop(dirfd);
    match unlinkat(&parent_fd, dir_name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            fsync(&parent_fd).map_err(std::io::Error::from)?;
            Ok(StagingCleanup::Cleaned {
                parent_dir,
                removed_any: true,
            })
        }
        Err(Errno::NOENT) => Ok(StagingCleanup::Cleaned {
            parent_dir,
            removed_any,
        }),
        Err(Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => {
            lost(StagingOwnershipLossReason::NotDirectoryOrSymlink)
        }
        Err(Errno::NOTEMPTY | Errno::EXIST) => lost(StagingOwnershipLossReason::UnexpectedEntry),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(not(unix))]
#[derive(Debug)]
struct StagedWritesUnsupported;

#[cfg(not(unix))]
impl fmt::Display for StagedWritesUnsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("handle-bound staged writes are not supported on this platform")
    }
}

#[cfg(not(unix))]
impl std::error::Error for StagedWritesUnsupported {}

#[cfg(not(unix))]
pub(super) enum StagedHandle {}

#[cfg(not(unix))]
impl StagedHandle {
    fn into_path(self) -> PathBuf {
        match self {}
    }

    pub(super) fn link_to(&self, _: &str) -> std::io::Result<()> {
        match *self {}
    }

    pub(super) fn rename_to(&self, _: &str) -> Result<()> {
        match *self {}
    }

    pub(super) fn cleanup(self, _: &Path, _: &mut StackState) -> Result<()> {
        match self {}
    }
}

#[cfg(not(unix))]
fn stage_owned_handle_with_hooks(
    _: &Path,
    _: &mut StackState,
    _: &Path,
    _: u32,
    _: impl FnOnce(&Path) -> Result<()>,
    _: impl FnOnce(&mut File) -> Result<()>,
) -> Result<StagedHandle> {
    Err(Error::backend(StagedWritesUnsupported))
}

#[cfg(not(unix))]
pub(super) fn remove_staged_dir(_: &Path, stack: &StackState) -> Result<StagingCleanup> {
    Ok(match stack.staging.as_ref() {
        None => StagingCleanup::None,
        Some(journal) => StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: journal.dir.clone(),
            reason: StagingOwnershipLossReason::UnsupportedPlatform,
        }),
    })
}
