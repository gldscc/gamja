//! Staging, publishing, and purging files owned by local stack bootstrap.

mod staging;

pub use staging::StagingJournal;
pub(crate) use staging::{StagedWritePhase, replace_staged_file};
#[cfg(test)]
pub(crate) use staging::{stage_owned_file, stage_owned_file_with_hooks};

use super::{ENV_FILE_MODE, STATE_FILE_NAME, StackState};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use staging::{StagingCleanup, remove_staged_dir, remove_staged_dir_with_hook, stage_owned_handle};
use std::{
    collections::BTreeSet,
    fmt, fs,
    path::{Component, Path, PathBuf},
};

pub(crate) const OWNER_OVERRIDE_FILE_NAME: &str = "compose.owner.yaml";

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
    StagedEntryMissingOrReplaced,
    #[cfg(unix)]
    DirectoryReplaced,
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
            Self::MarkerMismatch => "staging marker identity or nonce does not match",
            #[cfg(unix)]
            Self::StagedEntryMissingOrReplaced => "staged file is missing or was replaced",
            #[cfg(unix)]
            Self::DirectoryReplaced => "staging directory was replaced",
            #[cfg(unix)]
            Self::UnexpectedEntry => "staging directory contains an unrelated entry",
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => "handle-bound staging cleanup is unsupported on this OS",
        })
    }
}

/// Typed warning emitted when cleanup cannot prove ownership or remove the staging directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StagingOwnershipLost {
    pub(crate) dir: String,
    pub(crate) reason: StagingOwnershipLossReason,
}

impl fmt::Display for StagingOwnershipLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "could not safely finish cleanup of bootstrap staging directory `{}` ({})",
            self.dir, self.reason
        )
    }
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
    discard_staged_file_reporting_with_hook(state_dir, stack, || Ok(()))
}

fn discard_staged_file_reporting_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    before_remove: impl FnOnce() -> Result<()>,
) -> Result<Option<StagingOwnershipLost>> {
    if stack.staging.is_none() {
        return Ok(None);
    }
    let outcome = remove_staged_dir_with_hook(state_dir, stack, before_remove)?;
    let warning = finish_staging_cleanup(stack, outcome)?;
    if state_dir.join(STATE_FILE_NAME).is_file() {
        stack.save(state_dir)?;
    }
    Ok(warning)
}

fn require_safe_publication_cleanup(
    stack: &StackState,
    outcome: StagingCleanup,
) -> Result<StagingCleanup> {
    if stack
        .staging
        .as_ref()
        .is_some_and(|journal| journal.rename.is_some())
        && let StagingCleanup::OwnershipLost(warning) = &outcome
    {
        return Err(Error::Conflict(warning.to_string().into()));
    }
    Ok(outcome)
}

fn finish_staging_cleanup(
    stack: &mut StackState,
    outcome: StagingCleanup,
) -> Result<Option<StagingOwnershipLost>> {
    let outcome = require_safe_publication_cleanup(stack, outcome)?;
    stack.staging = None;
    Ok(match outcome {
        StagingCleanup::None => None,
        #[cfg(unix)]
        StagingCleanup::Cleaned { .. } => None,
        StagingCleanup::OwnershipLost(warning) => Some(warning),
    })
}

#[cfg(all(test, unix))]
impl StackState {
    pub(crate) fn discard_staging_before_remove(
        &mut self,
        state_dir: &Path,
        before_remove: impl FnOnce() -> Result<()>,
    ) -> Result<Option<StagingOwnershipLost>> {
        discard_staged_file_reporting_with_hook(state_dir, self, before_remove)
    }
}

fn normal_segments(path: &Path) -> Option<Vec<&str>> {
    path.components()
        .map(|comp| match comp {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect()
}

fn override_conflict(path: &Path) -> Error {
    Error::Conflict(
        format!(
            "refusing to replace unowned or non-regular Compose override `{}`",
            path.display()
        )
        .into(),
    )
}

fn file_matches_sha256_no_follow(path: &Path, expected_hex: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = model::fs::read_bounded(path, MAX_CONFIG_BYTES)?;
            let actual = model::hex::encode(&model::crypto::sha256(&bytes));
            Ok(model::crypto::ct_eq(
                actual.as_bytes(),
                expected_hex.as_bytes(),
            ))
        }
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Publish `<state-dir>/compose.owner.yaml`.
///
/// The first publication records the SHA-256 digest of the rendered override in
/// `pending_owner_override_sha256` and uses an atomic create-only `linkat` from the exclusive
/// staging directory so an interruption before publication can never let bootstrap overwrite or
/// purge a user file placed at the reserved path.
pub(crate) fn publish_owner_override(
    state_dir: &Path,
    stack: &mut StackState,
    yaml: &str,
) -> Result<PathBuf> {
    publish_owner_override_with_hook(state_dir, stack, yaml, &mut || Ok(()))
}

pub(crate) fn publish_owner_override_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    yaml: &str,
    before_first_publish: &mut dyn FnMut() -> Result<()>,
) -> Result<PathBuf> {
    let path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    if stack.owned_files.contains(OWNER_OVERRIDE_FILE_NAME) {
        validate_owner_override_path(&path, &stack.owned_files, None)?;
        replace_owned_override(state_dir, stack, &path, yaml)?;
        return Ok(path);
    }

    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => {
            let matches_pending = stack
                .pending_owner_override_sha256
                .as_deref()
                .map(|expected| file_matches_sha256_no_follow(&path, expected))
                .transpose()?
                .unwrap_or(false);
            if !matches_pending {
                return Err(override_conflict(&path));
            }
            stack
                .owned_files
                .insert(OWNER_OVERRIDE_FILE_NAME.to_owned());
            stack.pending_owner_override_sha256 = None;
            replace_owned_override(state_dir, stack, &path, yaml)?;
            return Ok(path);
        }
        Ok(_) => return Err(override_conflict(&path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let digest = model::hex::encode(&model::crypto::sha256(yaml.as_bytes()));
    stack.pending_owner_override_sha256 = Some(digest);
    stack.save(state_dir)?;
    before_first_publish()?;

    let staged = stage_owned_handle(state_dir, stack, &path, yaml.as_bytes(), ENV_FILE_MODE)?;
    let publication = staged.link_to(OWNER_OVERRIDE_FILE_NAME);
    staged.cleanup(state_dir, stack)?;
    match publication {
        Ok(()) => {
            stack
                .owned_files
                .insert(OWNER_OVERRIDE_FILE_NAME.to_owned());
            stack.pending_owner_override_sha256 = None;
            stack.save(state_dir)?;
            Ok(path)
        }
        Err(err) => {
            stack.save(state_dir)?;
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(override_conflict(&path));
            }
            Err(err.into())
        }
    }
}

fn replace_owned_override(
    state_dir: &Path,
    stack: &mut StackState,
    path: &Path,
    yaml: &str,
) -> Result<()> {
    replace_staged_file(
        state_dir,
        stack,
        path,
        yaml.as_bytes(),
        ENV_FILE_MODE,
        &mut |_, _, _| Ok(()),
    )
}

#[cfg(test)]
pub(crate) fn write_owner_override(path: &Path, yaml: &str) -> Result<()> {
    model::fs::atomic_write(path, yaml.as_bytes(), Some(ENV_FILE_MODE))
}

pub(crate) fn validate_owner_override_path(
    path: &Path,
    owned: &BTreeSet<String>,
    pending_sha256: Option<&str>,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            if owned.contains(OWNER_OVERRIDE_FILE_NAME)
                || pending_sha256
                    .map(|expected| file_matches_sha256_no_follow(path, expected))
                    .transpose()?
                    .unwrap_or(false)
            {
                return Ok(());
            }
            Err(override_conflict(path))
        }
        Ok(_) => Err(override_conflict(path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn owned_override_path(state_dir: &Path, saved: &StackState) -> Result<Option<PathBuf>> {
    let path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    if saved.owned_files.contains(OWNER_OVERRIDE_FILE_NAME) {
        validate_owner_override_path(&path, &saved.owned_files, None)?;
        return Ok(path.try_exists()?.then_some(path));
    }
    if let Some(expected) = saved.pending_owner_override_sha256.as_deref()
        && file_matches_sha256_no_follow(&path, expected)?
    {
        return Ok(Some(path));
    }
    Ok(None)
}

/// Remove ONLY files explicitly recorded as bootstrap-owned in `saved.owned_files`, verified
/// per-run staging directories, and `state.json`, without following symlinks or directory
/// indirection outside `<state-dir>`.
pub fn purge_state_dir(state_dir: &Path, saved: &StackState) -> Result<bool> {
    let (removed_any, warning) = purge_state_dir_reporting_staging(state_dir, saved)?;
    if let Some(warning) = warning {
        eprintln!("gamja: warning: {warning}");
    }
    Ok(removed_any)
}

pub(crate) fn purge_state_dir_reporting_staging(
    state_dir: &Path,
    saved: &StackState,
) -> Result<(bool, Option<StagingOwnershipLost>)> {
    let mut removed_any = false;
    let mut parent_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    // Reconcile staging before removing any TLS targets used to prove publication.
    let mut recovery = saved.clone();
    let outcome = remove_staged_dir(state_dir, &mut recovery)?;
    let warning = match require_safe_publication_cleanup(&recovery, outcome)? {
        StagingCleanup::None => None,
        #[cfg(unix)]
        StagingCleanup::Cleaned { parent_dir } => {
            removed_any = true;
            record_ancestor_dirs(state_dir, &parent_dir, &mut parent_dirs);
            None
        }
        StagingCleanup::OwnershipLost(warning) => Some(warning),
    };

    for rel in saved.owned_files.union(&saved.pending_direct_tls_files) {
        if let Some((parent, removed)) = remove_owned_file_no_follow(state_dir, Path::new(rel))? {
            removed_any |= removed;
            record_ancestor_dirs(state_dir, &parent, &mut parent_dirs);
        }
    }

    if !saved.owned_files.contains(OWNER_OVERRIDE_FILE_NAME)
        && let Some(expected) = saved.pending_owner_override_sha256.as_deref()
        && file_matches_sha256_no_follow(&state_dir.join(OWNER_OVERRIDE_FILE_NAME), expected)?
        && remove_owned_file_no_follow(state_dir, Path::new(OWNER_OVERRIDE_FILE_NAME))?
            .is_some_and(|(_, removed)| removed)
    {
        removed_any = true;
    }

    if remove_owned_file_no_follow(state_dir, Path::new(STATE_FILE_NAME))?
        .is_some_and(|(_, removed)| removed)
    {
        removed_any = true;
    }

    let mut dirs_by_depth: Vec<PathBuf> = parent_dirs.into_iter().collect();
    dirs_by_depth.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in dirs_by_depth {
        remove_real_dir_if_empty(&dir)?;
    }
    Ok((removed_any, warning))
}

fn record_ancestor_dirs(state_dir: &Path, parent: &Path, parent_dirs: &mut BTreeSet<PathBuf>) {
    let mut cur = parent;
    while cur != state_dir && cur.starts_with(state_dir) {
        parent_dirs.insert(cur.to_path_buf());
        let Some(next) = cur.parent() else { break };
        cur = next;
    }
}

fn remove_owned_file_no_follow(state_dir: &Path, rel: &Path) -> Result<Option<(PathBuf, bool)>> {
    let Some(segments) = normal_segments(rel) else {
        return Ok(None);
    };
    let Some((file_name, parents)) = segments.split_last() else {
        return Ok(None);
    };
    let mut cur = state_dir.to_path_buf();
    for seg in parents {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }
    let parent = cur.clone();
    cur.push(file_name);
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.is_file() => {
            fs::remove_file(&cur)?;
            Ok(Some((parent, true)))
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Some((parent, false))),
        Err(err) => Err(err.into()),
    }
}

fn remove_real_dir_if_empty(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::DirectoryNotEmpty
                    | std::io::ErrorKind::ResourceBusy
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}
