//! Staging, publishing, and purging files owned by local stack bootstrap.

use super::{ENV_FILE_MODE, STATE_FILE_NAME, StackState, generate_owner_id};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, Metadata, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
};

pub(crate) const OWNER_OVERRIDE_FILE_NAME: &str = "compose.owner.yaml";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StagedFileIdentity {
    device: u64,
    file_id: u64,
}

impl StagedFileIdentity {
    #[cfg(unix)]
    fn from_metadata(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev(),
            file_id: metadata.ino(),
        }
    }

    #[cfg(unix)]
    fn from_file(file: &File) -> Result<Self> {
        Ok(Self::from_metadata(&file.metadata()?))
    }

    #[cfg(windows)]
    fn from_file(file: &File) -> Result<Self> {
        let info = winapi_util::file::information(file)?;
        Ok(Self {
            device: info.volume_serial_number(),
            file_id: info.file_index(),
        })
    }

    #[cfg(unix)]
    fn matches(self, _path: &Path, metadata: &Metadata) -> Result<bool> {
        Ok(self == Self::from_metadata(metadata))
    }

    #[cfg(windows)]
    fn matches(self, path: &Path, _metadata: &Metadata) -> Result<bool> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        match OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => Ok(file.metadata()?.is_file() && self == Self::from_file(&file)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
}

/// Reserve a random sibling on the destination filesystem, then persist its identity from
/// the exclusively created handle before writing bytes so retry and purge can recover it.
pub(crate) fn stage_owned_file(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    stage_owned_file_with_hooks(
        state_dir,
        stack,
        target,
        mode,
        |_| Ok(()),
        |file| Ok(file.write_all(bytes)?),
    )
}

pub(crate) fn stage_owned_file_with_hooks(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    mode: u32,
    after_reservation: impl FnOnce(&Path) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<PathBuf> {
    discard_staged_file(state_dir, stack)?;
    let staged = target.with_file_name(format!(".gamja-stage-{}", generate_owner_id()?));
    let rel = staged
        .strip_prefix(state_dir)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| Error::InvalidArgument("invalid bootstrap staging path".into()))?;
    stack.staged_file = Some(rel.to_owned());
    stack.save(state_dir)?;
    after_reservation(&staged)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(ENV_FILE_MODE);
    }
    let mut file = match opts.open(&staged) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            stack.clear_staged_file();
            stack.save(state_dir)?;
            return Err(Error::Conflict(
                format!(
                    "bootstrap staging path `{}` already exists",
                    staged.display()
                )
                .into(),
            ));
        }
        Err(err) => return Err(err.into()),
    };
    stack.staged_file_identity = Some(StagedFileIdentity::from_file(&file)?);
    stack.save(state_dir)?;

    write(&mut file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    file.sync_all()?;
    Ok(staged)
}

impl StackState {
    fn clear_staged_file(&mut self) {
        self.staged_file = None;
        self.staged_file_identity = None;
    }
}

pub(crate) fn discard_staged_file(state_dir: &Path, stack: &mut StackState) -> Result<()> {
    remove_staged_file(state_dir, stack)?;
    stack.clear_staged_file();
    Ok(())
}

fn remove_staged_file(state_dir: &Path, stack: &StackState) -> Result<bool> {
    let Some(rel) = stack.staged_file.as_deref() else {
        return Ok(false);
    };
    let result = remove_file_no_follow(state_dir, Path::new(rel), |path, metadata| {
        if metadata.is_file()
            && let Some(identity) = stack.staged_file_identity
            && identity.matches(path, metadata)?
        {
            return Ok(true);
        }
        eprintln!(
            "gamja: leaving bootstrap staging entry `{}` because ownership could not be proven",
            path.display()
        );
        Ok(false)
    })?;
    let Some((parent, removed)) = result else {
        return Ok(false);
    };
    if removed {
        model::fs::sync_dir(&parent)?;
    }
    Ok(removed)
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
/// `pending_owner_override_sha256` and uses an atomic create-only `hard_link` from the bootstrap
/// file so an interruption before publication can never let bootstrap overwrite or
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

    // If a file already exists at the reserved path before `owned_files` recorded it, accept it
    // ONLY when it matches the previously persisted pending publication digest.
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => {
            let matches_pending = stack
                .pending_owner_override_sha256
                .as_deref()
                .map(|expected| file_matches_sha256_no_follow(&path, expected))
                .transpose()?
                .unwrap_or(false);
            if !matches_pending {
                return Err(Error::Conflict(
                    format!(
                        "refusing to replace unowned or non-regular Compose override `{}`",
                        path.display()
                    )
                    .into(),
                ));
            }
            stack
                .owned_files
                .insert(OWNER_OVERRIDE_FILE_NAME.to_owned());
            stack.pending_owner_override_sha256 = None;
            replace_owned_override(state_dir, stack, &path, yaml)?;
            return Ok(path);
        }
        Ok(_) => {
            return Err(Error::Conflict(
                format!(
                    "refusing to replace unowned or non-regular Compose override `{}`",
                    path.display()
                )
                .into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let digest = model::hex::encode(&model::crypto::sha256(yaml.as_bytes()));
    stack.pending_owner_override_sha256 = Some(digest);
    stack.save(state_dir)?;
    before_first_publish()?;

    let staged = stage_owned_file(state_dir, stack, &path, yaml.as_bytes(), ENV_FILE_MODE)?;
    let publication = fs::hard_link(&staged, &path);
    discard_staged_file(state_dir, stack)?;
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
                return Err(Error::Conflict(
                    format!(
                        "refusing to replace unowned or non-regular Compose override `{}`",
                        path.display()
                    )
                    .into(),
                ));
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
    let staged = stage_owned_file(state_dir, stack, path, yaml.as_bytes(), ENV_FILE_MODE)?;
    model::fs::atomic_rename(&staged, path)?;
    discard_staged_file(state_dir, stack)?;
    stack.save(state_dir)
}

/// Write the generated Compose owner-label override YAML atomically into `<state-dir>`.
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
            if owned.contains(OWNER_OVERRIDE_FILE_NAME) {
                return Ok(());
            }
            if let Some(expected) = pending_sha256
                && file_matches_sha256_no_follow(path, expected)?
            {
                return Ok(());
            }
            Err(Error::Conflict(
                format!(
                    "refusing to replace unowned or non-regular Compose override `{}`",
                    path.display()
                )
                .into(),
            ))
        }
        Ok(_) => Err(Error::Conflict(
            format!(
                "refusing to replace unowned or non-regular Compose override `{}`",
                path.display()
            )
            .into(),
        )),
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

/// Remove ONLY files explicitly recorded as bootstrap-owned in `saved.owned_files` plus
/// `state.json`, without following symlinks or directory indirection outside `<state-dir>`.
///
/// User-managed files (including user-supplied `secrets/admin-password`, `secrets/direct-tls/*`,
/// or `.env` created outside bootstrap) are preserved untouched; empty non-symlink directories
/// beneath `<state-dir>/secrets` are tidily removed afterward.
pub fn purge_state_dir(state_dir: &Path, saved: &StackState) -> Result<bool> {
    let mut removed_any = false;
    let mut parent_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for rel in saved.owned_files.union(&saved.pending_direct_tls_files) {
        if let Some((parent, removed)) = remove_owned_file_no_follow(state_dir, Path::new(rel))? {
            removed_any |= removed;
            let mut cur = parent.as_path();
            while cur != state_dir && cur.starts_with(state_dir) {
                parent_dirs.insert(cur.to_path_buf());
                let Some(next) = cur.parent() else { break };
                cur = next;
            }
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

    removed_any |= remove_staged_file(state_dir, saved)?;

    if remove_owned_file_no_follow(state_dir, Path::new(STATE_FILE_NAME))?
        .is_some_and(|(_, removed)| removed)
    {
        removed_any = true;
    }

    // Remove empty real directories deepest-first without following symlinks.
    let mut dirs_by_depth: Vec<PathBuf> = parent_dirs.into_iter().collect();
    dirs_by_depth.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in dirs_by_depth {
        remove_real_dir_if_empty(&dir)?;
    }
    Ok(removed_any)
}

/// Remove a single relative file beneath `state_dir`, refusing to traverse any symlinked
/// intermediate directory or delete a symlinked target. Returns the parent and removal result
/// when the target was an ordinary file or was already absent.
fn remove_owned_file_no_follow(state_dir: &Path, rel: &Path) -> Result<Option<(PathBuf, bool)>> {
    remove_file_no_follow(state_dir, rel, |_, metadata| Ok(metadata.is_file()))
}

fn remove_file_no_follow(
    state_dir: &Path,
    rel: &Path,
    can_remove: impl FnOnce(&Path, &Metadata) -> Result<bool>,
) -> Result<Option<(PathBuf, bool)>> {
    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            _ => return Ok(None),
        }
    }
    if components.is_empty() {
        return Ok(None);
    }

    let mut cur = state_dir.to_path_buf();
    for seg in &components[..components.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(None), // symlink or non-dir: never follow
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }

    let parent = cur.clone();
    cur.push(components[components.len() - 1]);
    match fs::symlink_metadata(&cur) {
        Ok(meta) if can_remove(&cur, &meta)? => {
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
    // A secrets directory may be a mount point that remains after its owned files are purged.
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
