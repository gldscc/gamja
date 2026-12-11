//! Exclusive per-run staging directory creation, handle-bound I/O, and verified cleanup.

mod recovery;

pub(super) use recovery::{remove_staged_dir, remove_staged_dir_with_hook};

#[cfg(unix)]
use super::super::STATE_FILE_NAME;
use super::super::StackState;
#[cfg(unix)]
use super::{
    super::{ensure_private_dir, generate_owner_id},
    discard_staged_file, normal_segments,
};
use super::{StagingOwnershipLossReason, StagingOwnershipLost};
use model::{Error, Result};
#[cfg(unix)]
use rustix::fs::FileType;
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{
        AtFlags, CWD, Mode, OFlags, Stat, fchmod, fstat, fsync, linkat, mkdirat, openat, renameat,
        statat, unlinkat,
    },
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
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
    /// The identities obtained from the exclusive file descriptors before writing staged bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entries: Option<StagingEntries>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) rename: Option<StagedRename>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct StagedRename {
    target: String,
    directory: FileIdentity,
    /// The destination and source directories were synced after rename.
    published: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StagedWritePhase {
    BeforeRename,
    RenameSynced,
    BeforeCleanup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StagingEntries {
    marker: FileIdentity,
    staged: FileIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileIdentity {
    dev: i128,
    ino: i128,
}

#[cfg(unix)]
impl From<Stat> for FileIdentity {
    fn from(stat: Stat) -> Self {
        Self {
            dev: stat.st_dev.into(),
            ino: stat.st_ino.into(),
        }
    }
}

pub(super) enum StagingCleanup {
    None,
    #[cfg(unix)]
    Cleaned {
        parent_dir: PathBuf,
    },
    OwnershipLost(StagingOwnershipLost),
}

pub(crate) fn replace_staged_file(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
    hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::InvalidArgument("invalid bootstrap staging target".into()))?;
    let staged = stage_owned_handle(state_dir, stack, target, bytes, mode)?;
    hook(StagedWritePhase::BeforeRename, staged.path(), target)?;
    staged.rename_to(state_dir, stack, name, || {
        hook(StagedWritePhase::RenameSynced, staged.path(), target)
    })?;
    hook(StagedWritePhase::BeforeCleanup, staged.path(), target)?;
    staged.cleanup(state_dir, stack)?;
    stack.save(state_dir)
}

/// Create an exclusive `0700` per-run staging directory on the destination filesystem beneath
/// `state_dir`, write its ownership marker, persist the journal, and create the staged file
/// through the held directory fd.
#[cfg(test)]
pub(crate) fn stage_owned_file(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    let staged = stage_owned_handle(state_dir, stack, target, bytes, mode)?;
    Ok(staged.path().to_path_buf())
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
    Ok(staged.path().to_path_buf())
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

#[cfg(unix)]
pub(super) struct StagedHandle {
    location: StagingLocation,
    path: PathBuf,
}

#[cfg(unix)]
struct StagingLocation {
    parent_fd: OwnedFd,
    dirfd: OwnedFd,
    parent_dir: PathBuf,
    dir_name: String,
}

#[cfg(unix)]
impl StagedHandle {
    fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn link_to(&self, target_name: &str) -> std::io::Result<()> {
        linkat(
            &self.location.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.location.parent_fd,
            target_name,
            AtFlags::empty(),
        )
        .map_err(std::io::Error::from)?;
        fsync(&self.location.parent_fd).map_err(std::io::Error::from)
    }

    fn rename_to(
        &self,
        state_dir: &Path,
        stack: &mut StackState,
        target: &str,
        after_sync: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let journal = |stack: &mut StackState, rename| {
            let staging = stack
                .staging
                .as_mut()
                .ok_or_else(|| Error::backend_message("live staging journal is missing"))?;
            staging.rename = Some(rename);
            stack.save(state_dir)
        };
        let mut rename = StagedRename {
            target: target.to_owned(),
            directory: fstat(&self.location.dirfd)
                .map_err(std::io::Error::from)?
                .into(),
            published: false,
        };
        // Persist the destination before rename so recovery can resolve either side of it.
        journal(stack, rename.clone())?;
        renameat(
            &self.location.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.location.parent_fd,
            target,
        )
        .map_err(std::io::Error::from)?;
        fsync(&self.location.parent_fd).map_err(std::io::Error::from)?;
        fsync(&self.location.dirfd).map_err(std::io::Error::from)?;
        after_sync()?;
        rename.published = true;
        journal(stack, rename)
    }

    pub(super) fn cleanup(self, state_dir: &Path, stack: &mut StackState) -> Result<()> {
        let journal = stack
            .staging
            .as_ref()
            .ok_or_else(|| Error::backend_message("live staging journal is missing"))?;
        let adopted = journal.target_matches(&self.location.parent_fd)?;
        let outcome = self.location.cleanup(journal, adopted, || Ok(()))?;
        if let Some(warning) = super::finish_staging_cleanup(stack, outcome)? {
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
    let marker_identity = fstat(&marker).map_err(std::io::Error::from)?.into();
    marker.write_all(nonce.as_bytes())?;
    marker.sync_all()?;
    let mut file = open_excl_file(&dirfd, STAGED_ENTRY_FILE_NAME)?;
    let staged_identity = fstat(&file).map_err(std::io::Error::from)?.into();
    fsync(&dirfd).map_err(std::io::Error::from)?;
    fsync(&parent_fd).map_err(std::io::Error::from)?;

    stack.staging = Some(StagingJournal {
        dir: rel_dir,
        nonce,
        entries: Some(StagingEntries {
            marker: marker_identity,
            staged: staged_identity,
        }),
        rename: None,
    });
    stack.save(state_dir)?;

    write(&mut file)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    fsync(&dirfd).map_err(std::io::Error::from)?;

    Ok(StagedHandle {
        location: StagingLocation {
            parent_fd,
            dirfd,
            parent_dir,
            dir_name,
        },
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
fn identity_at(dirfd: &OwnedFd, name: impl rustix::path::Arg) -> Result<Option<FileIdentity>> {
    match statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat.into())),
        Err(Errno::NOENT) => Ok(None),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(unix)]
fn unlink_owned_entry(dirfd: &OwnedFd, name: &str, expected: FileIdentity) -> Result<Option<bool>> {
    match identity_at(dirfd, name)? {
        None => return Ok(None),
        Some(actual) if actual != expected => return Ok(Some(false)),
        Some(_) => {}
    }
    // POSIX has no fd-bound unlink. The compare/unlink window inside this 0700 directory
    // requires the same UID, which bootstrap's threat model excludes.
    match unlinkat(dirfd, name, AtFlags::empty()) {
        Ok(()) => Ok(Some(true)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::ISDIR) => Ok(Some(false)),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(unix)]
impl StagingJournal {
    fn target_matches(&self, parent_fd: &OwnedFd) -> Result<bool> {
        let (Some(rename), Some(entries)) = (&self.rename, &self.entries) else {
            return Ok(false);
        };
        if !normal_segments(Path::new(&rename.target))
            .is_some_and(|segments| segments.as_slice() == [rename.target.as_str()])
        {
            return Err(Error::InvalidArgument(
                "invalid staged publication target".into(),
            ));
        }
        match statat(parent_fd, &rename.target, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode).is_file()
                && FileIdentity::from(stat) == entries.staged),
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(std::io::Error::from(err).into()),
        }
    }

    fn ownership_lost(&self, reason: StagingOwnershipLossReason) -> StagingCleanup {
        StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: self.dir.clone(),
            reason,
        })
    }
}

#[cfg(unix)]
impl StagingLocation {
    fn cleanup(
        self,
        journal: &StagingJournal,
        adopted: bool,
        before_remove: impl FnOnce() -> Result<()>,
    ) -> Result<StagingCleanup> {
        let lost = |reason| Ok(journal.ownership_lost(reason));
        let Some(entries) = &journal.entries else {
            return lost(StagingOwnershipLossReason::InvalidJournal);
        };
        let published = journal
            .rename
            .as_ref()
            .is_some_and(|rename| rename.published);
        let safe = if adopted {
            identity_at(&self.dirfd, STAGED_ENTRY_FILE_NAME)?.is_none()
        } else {
            !published
                && unlink_owned_entry(&self.dirfd, STAGED_ENTRY_FILE_NAME, entries.staged)?
                    == Some(true)
        };
        if !safe {
            return lost(StagingOwnershipLossReason::StagedEntryMissingOrReplaced);
        }
        match unlink_owned_entry(&self.dirfd, STAGING_MARKER_FILE_NAME, entries.marker)? {
            Some(true) => {}
            Some(false) => return lost(StagingOwnershipLossReason::MarkerMismatch),
            None if adopted && published => {}
            None => return lost(StagingOwnershipLossReason::MarkerMissingOrUnreadable),
        }

        fsync(&self.dirfd).map_err(std::io::Error::from)?;
        before_remove()?;
        let held = fstat(&self.dirfd).map_err(std::io::Error::from)?.into();
        if identity_at(&self.parent_fd, &self.dir_name)? != Some(held) {
            return lost(StagingOwnershipLossReason::DirectoryReplaced);
        }
        // POSIX has no fd-bound rmdir. The compare/unlink window in the private staging
        // parent requires the same UID, which bootstrap's threat model excludes.
        match unlinkat(&self.parent_fd, &self.dir_name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                fsync(&self.parent_fd).map_err(std::io::Error::from)?;
                Ok(StagingCleanup::Cleaned {
                    parent_dir: self.parent_dir,
                })
            }
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => {
                lost(StagingOwnershipLossReason::DirectoryReplaced)
            }
            Err(Errno::NOTEMPTY | Errno::EXIST) => {
                lost(StagingOwnershipLossReason::UnexpectedEntry)
            }
            Err(err) => Err(std::io::Error::from(err).into()),
        }
    }
}

#[cfg(not(unix))]
#[derive(Debug)]
struct StagedWritesUnsupported;

#[cfg(not(unix))]
impl std::fmt::Display for StagedWritesUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("handle-bound staged writes are not supported on this platform")
    }
}

#[cfg(not(unix))]
impl std::error::Error for StagedWritesUnsupported {}

#[cfg(not(unix))]
pub(super) enum StagedHandle {}

#[cfg(not(unix))]
impl StagedHandle {
    fn path(&self) -> &Path {
        match *self {}
    }

    pub(super) fn link_to(&self, _: &str) -> std::io::Result<()> {
        match *self {}
    }

    fn rename_to(
        &self,
        _: &Path,
        _: &mut StackState,
        _: &str,
        _: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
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
