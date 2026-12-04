//! Filesystem, directory-fd, proof-slot offset, and owner identity helpers for journal shards.

use super::{SLOTS, Shard, format::Page};
use crate::{
    Error, PAGE_BYTES, Result, Store,
    device::{AlignedPage, IoFile, direct_io},
};
use std::{
    fs::{self, File},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(in crate::journal) fn page_at(file: &IoFile, offset: u64) -> Result<Page> {
    let mut page = AlignedPage::zeroed();
    file.read_exact_at(page.as_mut_slice(), offset)?;
    Ok(page.into_inner())
}

pub(in crate::journal) fn offsets(sequence: u64) -> [u64; 2] {
    let start = 1 + 2 * proof_slot(sequence);
    [start * PAGE_BYTES as u64, (start + 1) * PAGE_BYTES as u64]
}

pub(in crate::journal) fn proof_slot(sequence: u64) -> u64 {
    (sequence - 1) % SLOTS
}

pub(in crate::journal) fn open_file(
    path: &Path,
    create: bool,
    directory: &IoFile,
) -> Result<IoFile> {
    direct_io::open_journal_file(path, create, directory)
}

pub(in crate::journal) fn lock(file: &mut IoFile) -> Result<()> {
    file.try_lock()
        .map_err(|e| Error::Conflict(format!("shard journal already owned: {e}").into()))?;
    file.mark_locked();
    Ok(())
}

pub(in crate::journal) fn sync_parent(path: &Path) -> Result<()> {
    IoFile::new(File::open(parent_path(path))?).sync_all()?;
    Ok(())
}

fn parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(in crate::journal) fn create_directory(
    directory: &Path,
    store: &Store,
) -> Result<(IoFile, Option<IoFile>)> {
    use rustix::fs::{Mode, OFlags, mkdirat, openat};

    let (file, parent) = if store.inner.journal.approved_backings.get().is_some() {
        let mut parent = IoFile::new(File::open(parent_path(directory))?);
        store.attach_journal_io_file(&mut parent)?;
        let name = directory
            .file_name()
            .ok_or(Error::InvalidArgument("invalid journal directory".into()))?;
        mkdirat(&*parent, name, Mode::from_bits_truncate(0o777)).map_err(std::io::Error::from)?;
        let file = openat(
            &*parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        (File::from(file), Some(parent))
    } else {
        fs::create_dir(directory)?;
        (File::open(directory)?, None)
    };
    let mut file = IoFile::new(file);
    store.attach_journal_io_file(&mut file)?;
    Ok((file, parent))
}

pub(in crate::journal) fn sync_created_parent(path: &Path, parent: Option<IoFile>) -> Result<()> {
    if let Some(parent) = parent {
        parent.sync_all()?;
        return Ok(());
    }
    sync_parent(path)
}

pub(in crate::journal) fn prepare_instance_path(anchor: &Path) -> Result<(u128, PathBuf)> {
    match fs::DirBuilder::new().mode(0o700).create(anchor) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(anchor)?.is_dir() {
                return Err(Error::InvalidArgument(
                    "journal anchor is not a directory".into(),
                ));
            }
        }
        Err(error) => return Err(error.into()),
    }
    sync_parent(anchor)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
    let instance = u128::from_be_bytes(nonce);
    if instance == 0 {
        return Err(Error::ResourceExhausted(
            "empty journal instance identity".into(),
        ));
    }
    Ok((instance, Shard::instance_directory(anchor, instance)))
}

pub(in crate::journal) fn next_owner() -> Result<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| Error::ResourceExhausted("shard owner identities exhausted".into()))
}
