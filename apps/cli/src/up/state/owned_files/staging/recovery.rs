//! Reopen a journaled staging directory and verify its authority before cleanup.

#[cfg(not(unix))]
use super::StagingOwnershipLost;
#[cfg(unix)]
use super::{
    FileIdentity, STAGING_DIR_PREFIX, STAGING_MARKER_FILE_NAME, STAGING_NONCE_HEX_LEN,
    StagingEntries, StagingJournal, StagingLocation, normal_segments, open_dir_chain,
    open_dir_child,
};
use super::{StackState, StagingCleanup, StagingOwnershipLossReason};
#[cfg(unix)]
use model::Error;
use model::Result;
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, fsync, openat},
    io::Errno,
};
#[cfg(unix)]
use std::fs::File;
use std::path::Path;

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

pub(in super::super) fn remove_staged_dir(
    state_dir: &Path,
    stack: &mut StackState,
) -> Result<StagingCleanup> {
    remove_staged_dir_with_hook(state_dir, stack, || Ok(()))
}

#[cfg(unix)]
pub(in super::super) fn remove_staged_dir_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    before_remove: impl FnOnce() -> Result<()>,
) -> Result<StagingCleanup> {
    let Some(journal) = stack.staging.as_ref() else {
        return Ok(StagingCleanup::None);
    };
    let lost = |reason| Ok(journal.ownership_lost(reason));
    let Some((parent_segments, dir_name)) = parse_journal_dir(journal) else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    let Some(entries) = &journal.entries else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    let (parent_fd, parent_dir) = match open_dir_chain(state_dir, &parent_segments)? {
        Ok(res) => res,
        Err(reason) => return lost(reason),
    };
    let adopted = journal.target_matches(&parent_fd)?;
    let published = journal
        .rename
        .as_ref()
        .is_some_and(|rename| rename.published);
    let dirfd = match open_dir_child(&parent_fd, dir_name)? {
        Ok(fd) => fd,
        Err(StagingOwnershipLossReason::Missing) if adopted && published => {
            // A prior cleanup may have removed the directory without syncing the parent yet.
            fsync(&parent_fd).map_err(std::io::Error::from)?;
            return Ok(StagingCleanup::Cleaned { parent_dir });
        }
        Err(reason) => return lost(reason),
    };
    if let Some(rename) = &journal.rename
        && FileIdentity::from(fstat(&dirfd).map_err(std::io::Error::from)?) != rename.directory
    {
        return lost(StagingOwnershipLossReason::DirectoryReplaced);
    }
    let location = StagingLocation {
        parent_fd,
        dirfd,
        parent_dir,
        dir_name: dir_name.to_owned(),
    };
    if let Some(reason) = verify_marker(&location.dirfd, journal, entries, adopted && published)? {
        return lost(reason);
    }
    if adopted && !published {
        // Recovery observed the rename before its publisher could persist completion.
        fsync(&location.parent_fd).map_err(std::io::Error::from)?;
        fsync(&location.dirfd).map_err(std::io::Error::from)?;
        if let Some(rename) = stack
            .staging
            .as_mut()
            .and_then(|journal| journal.rename.as_mut())
        {
            rename.published = true;
        }
        stack.save(state_dir)?;
    }
    let journal = stack
        .staging
        .as_ref()
        .ok_or_else(|| Error::backend_message("recovered staging journal is missing"))?;
    location.cleanup(journal, adopted, before_remove)
}

#[cfg(unix)]
fn verify_marker(
    dirfd: &OwnedFd,
    journal: &StagingJournal,
    entries: &StagingEntries,
    may_be_missing: bool,
) -> Result<Option<StagingOwnershipLossReason>> {
    use std::io::Read;

    let marker_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let marker_fd = match openat(dirfd, STAGING_MARKER_FILE_NAME, marker_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if may_be_missing => return Ok(None),
        Err(
            Errno::NOENT
            | Errno::LOOP
            | Errno::MLINK
            | Errno::NXIO
            | Errno::OPNOTSUPP
            | Errno::ISDIR
            | Errno::NOTDIR,
        ) => return Ok(Some(StagingOwnershipLossReason::MarkerMissingOrUnreadable)),
        Err(err) => return Err(std::io::Error::from(err).into()),
    };
    let marker_file = File::from(marker_fd);
    let meta = marker_file.metadata()?;
    if !meta.is_file() {
        return Ok(Some(StagingOwnershipLossReason::MarkerMissingOrUnreadable));
    }
    if meta.len() != STAGING_NONCE_HEX_LEN as u64
        || FileIdentity::from(fstat(&marker_file).map_err(std::io::Error::from)?) != entries.marker
    {
        return Ok(Some(StagingOwnershipLossReason::MarkerMismatch));
    }
    let mut bytes = Vec::with_capacity(STAGING_NONCE_HEX_LEN + 1);
    (&marker_file)
        .take((STAGING_NONCE_HEX_LEN + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() != journal.nonce.len() || !model::crypto::ct_eq(&bytes, journal.nonce.as_bytes())
    {
        return Ok(Some(StagingOwnershipLossReason::MarkerMismatch));
    }

    Ok(None)
}

#[cfg(not(unix))]
pub(in super::super) fn remove_staged_dir_with_hook(
    _: &Path,
    stack: &mut StackState,
    _: impl FnOnce() -> Result<()>,
) -> Result<StagingCleanup> {
    Ok(match stack.staging.as_ref() {
        None => StagingCleanup::None,
        Some(journal) => StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: journal.dir.clone(),
            reason: StagingOwnershipLossReason::UnsupportedPlatform,
        }),
    })
}
