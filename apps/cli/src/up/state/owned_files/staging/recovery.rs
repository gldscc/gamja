//! Reopen a journaled staging directory and verify its authority before cleanup.

#[cfg(not(unix))]
use super::StagingOwnershipLost;
#[cfg(unix)]
use super::{
    CleanupStep, FileIdentity, OwnedFilesPhase, Publication, STAGED_ENTRY_FILE_NAME,
    STAGING_DIR_PREFIX, STAGING_MARKER_FILE_NAME, STAGING_NONCE_HEX_LEN, StagingEntries,
    StagingJournal, StagingLocation, checkpoint, identity_at, normal_segments, open_dir_chain,
    open_dir_child, set_staging_phase, sync_fd,
};
use super::{StackState, StagingCleanup, StagingOwnershipLossReason};
#[cfg(unix)]
use model::Error;
use model::Result;
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, Mode, OFlags, fstat, openat, unlinkat},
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

#[cfg(unix)]
pub(in super::super) fn remove_staged_dir_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    before_remove: impl FnOnce() -> Result<()>,
) -> Result<StagingCleanup> {
    let Some(journal) = stack.staging.clone() else {
        return Ok(StagingCleanup::None);
    };
    let lost = |reason| Ok(journal.ownership_lost(reason));
    let Some((parent_segments, dir_name)) = parse_journal_dir(&journal) else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    let Some(entries) = &journal.entries else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    let (parent_fd, parent_dir) = match open_dir_chain(state_dir, &parent_segments)? {
        Ok(res) => res,
        Err(reason) => return lost(reason),
    };

    let (publication, step) = match &journal.phase {
        OwnedFilesPhase::Staged => (Publication::Unpublished, CleanupStep::StagedFile),
        OwnedFilesPhase::Renaming(intent) => {
            if target_identity(&parent_fd, &intent.target)? == Some(entries.staged) {
                (
                    Publication::Published(intent.target.clone()),
                    CleanupStep::Marker,
                )
            } else {
                (
                    Publication::RolledBackRename(intent.clone()),
                    CleanupStep::StagedFile,
                )
            }
        }
        OwnedFilesPhase::Cleaning { publication, step } => (publication.clone(), *step),
        _ => return lost(StagingOwnershipLossReason::InvalidJournal),
    };
    let expected_target = match &publication {
        Publication::Published(target) => Some((target, Some(entries.staged))),
        Publication::RolledBackRename(intent) => Some((&intent.target, intent.previous)),
        Publication::Unpublished => None,
    };
    if let Some((target, identity)) = expected_target
        && target_identity(&parent_fd, target)? != identity
    {
        return lost(StagingOwnershipLossReason::StagedEntryMissingOrReplaced);
    }

    let dirfd = match open_dir_child(&parent_fd, dir_name)? {
        Ok(fd) => fd,
        Err(StagingOwnershipLossReason::Missing) if step == CleanupStep::Directory => {
            sync_fd(&parent_fd)?;
            checkpoint("staging directory removal synced")?;
            return Ok(StagingCleanup::Cleaned { parent_dir });
        }
        Err(reason) => return lost(reason),
    };
    let location = StagingLocation {
        parent_fd,
        dirfd,
        parent_dir,
        dir_name: dir_name.to_owned(),
    };

    let recovering = matches!(journal.phase, OwnedFilesPhase::Cleaning { .. });
    if let Some(reason) = verify_marker(
        &location.dirfd,
        &journal,
        entries,
        recovering && step != CleanupStep::StagedFile,
    )? {
        return lost(reason);
    }
    if FileIdentity::from(fstat(&location.dirfd).map_err(std::io::Error::from)?)
        != entries.directory
    {
        return lost(StagingOwnershipLossReason::DirectoryReplaced);
    }
    match identity_at(&location.dirfd, STAGED_ENTRY_FILE_NAME)? {
        Some(id) if step == CleanupStep::StagedFile && id == entries.staged => {}
        None if recovering || step != CleanupStep::StagedFile => {}
        _ => return lost(StagingOwnershipLossReason::StagedEntryMissingOrReplaced),
    }

    if !recovering && matches!(publication, Publication::Published(_)) {
        // Preserve the publication and its journal intact if cleanup cannot proceed.
        for entry in Dir::read_from(&location.dirfd).map_err(std::io::Error::from)? {
            let entry = entry.map_err(std::io::Error::from)?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..")
                && entry.file_name().to_bytes() != STAGING_MARKER_FILE_NAME.as_bytes()
            {
                return lost(StagingOwnershipLossReason::UnexpectedEntry);
            }
        }
        // The publisher may have crashed immediately after rename.
        sync_fd(&location.parent_fd)?;
        checkpoint("recovered rename destination synced")?;
        sync_fd(&location.dirfd)?;
        checkpoint("recovered rename source synced")?;
    }

    location.cleanup(state_dir, stack, &journal, publication, step, before_remove)
}

#[cfg(unix)]
fn target_identity(parent: &OwnedFd, target: &str) -> Result<Option<FileIdentity>> {
    if !normal_segments(Path::new(target)).is_some_and(|parts| parts.as_slice() == [target]) {
        return Err(Error::InvalidArgument(
            "invalid staged publication target".into(),
        ));
    }
    identity_at(parent, target)
}

#[cfg(unix)]
impl StagingLocation {
    fn cleanup(
        self,
        state_dir: &Path,
        stack: &mut StackState,
        journal: &StagingJournal,
        publication: Publication,
        first: CleanupStep,
        before_remove: impl FnOnce() -> Result<()>,
    ) -> Result<StagingCleanup> {
        let lost = |reason| Ok(journal.ownership_lost(reason));
        let Some(entries) = &journal.entries else {
            return lost(StagingOwnershipLossReason::InvalidJournal);
        };
        let steps = match first {
            CleanupStep::StagedFile => &[
                CleanupStep::StagedFile,
                CleanupStep::Marker,
                CleanupStep::Directory,
            ][..],
            CleanupStep::Marker => &[CleanupStep::Marker, CleanupStep::Directory],
            CleanupStep::Directory => &[CleanupStep::Directory],
        };
        for &step in steps {
            let phase = OwnedFilesPhase::Cleaning {
                publication: publication.clone(),
                step,
            };
            if stack
                .staging
                .as_ref()
                .is_some_and(|saved| saved.phase != phase)
            {
                set_staging_phase(state_dir, stack, phase)?;
            }
            let (entry, identity, intent, applied, synced) = match step {
                CleanupStep::StagedFile => (
                    STAGED_ENTRY_FILE_NAME,
                    entries.staged,
                    "staged unlink intent",
                    "staged unlinked",
                    "staged unlink synced",
                ),
                CleanupStep::Marker => (
                    STAGING_MARKER_FILE_NAME,
                    entries.marker,
                    "marker unlink intent",
                    "marker unlinked",
                    "marker unlink synced",
                ),
                CleanupStep::Directory => break,
            };
            checkpoint(intent)?;
            // POSIX has no fd-bound unlink. The compare/unlink window inside this private
            // directory requires the same UID, which bootstrap's threat model excludes.
            match identity_at(&self.dirfd, entry)? {
                Some(actual) if actual != identity => {
                    return lost(match step {
                        CleanupStep::StagedFile => {
                            StagingOwnershipLossReason::StagedEntryMissingOrReplaced
                        }
                        _ => StagingOwnershipLossReason::MarkerMismatch,
                    });
                }
                Some(_) => {
                    unlinkat(&self.dirfd, entry, AtFlags::empty()).map_err(std::io::Error::from)?
                }
                None => {}
            }
            checkpoint(applied)?;
            sync_fd(&self.dirfd)?;
            checkpoint(synced)?;
        }

        checkpoint("staging directory removal intent")?;
        before_remove()?;
        if identity_at(&self.parent_fd, &self.dir_name)? != Some(entries.directory) {
            return lost(StagingOwnershipLossReason::DirectoryReplaced);
        }
        match unlinkat(&self.parent_fd, &self.dir_name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                checkpoint("staging directory removed")?;
                sync_fd(&self.parent_fd)?;
                checkpoint("staging directory removal synced")?;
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
