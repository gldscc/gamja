//! Tier 2 content-addressed durable shard storage implementing [`ShardStore`].
//!
//! Layout: `<root>/<seg_hex[0..2]>/<seg_hex>-<shard_index:02x>.shard`
//! Format: 4 KiB BLAKE3-sealed `GJSHD001` header followed by exact raw shard bytes.
//! All I/O streams in 64 KiB (`STRIPE_CHUNK_BYTES`) chunks leased from `Store::reserve_memory`.

mod header;
mod io;

pub use header::LocalShardEntry;

use contracts::replication::{ReplicaId, ShardKey};
use header::{HEADER_BYTES, parse_shard_filename, read_header_and_check_len};
use io::{ensure_dir, sweep_orphans};
use model::{CachePadded, Error, Result};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::UNIX_EPOCH,
};
use volume::Store;

const LOCK_STRIPES: usize = 64;

/// Content-addressed local disk shard store for Tier 2 erasure-coded segments.
pub struct LocalShardStore {
    pub(super) replica: ReplicaId,
    root: PathBuf,
    pub(super) store: Arc<Store>,
    locks: [CachePadded<Mutex<()>>; LOCK_STRIPES],
}

impl LocalShardStore {
    /// Open or initialize a local Tier 2 shard store at `root`, sweeping orphan `.tmp-*` files.
    pub fn open(replica: ReplicaId, root: PathBuf, store: Arc<Store>) -> Result<Self> {
        replica.validate()?;
        ensure_dir(&root)?;
        sweep_orphans(&root)?;
        Ok(Self {
            replica,
            root,
            store,
            locks: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn replica(&self) -> ReplicaId {
        self.replica
    }

    /// Return the exact on-disk path for `key` (`<root>/<seg[0..2]>/<seg>-<idx:02x>.shard`).
    pub fn shard_path(&self, key: ShardKey) -> PathBuf {
        let hex = key.segment.to_hex();
        self.root
            .join(&hex[..2])
            .join(format!("{hex}-{:02x}.shard", key.shard_index))
    }

    /// Enumerate all committed `.shard` files currently stored on disk, returning their
    /// [`ShardKey`], payload/file size, modification timestamp, and parsed header identity.
    pub fn list_local_shards(&self) -> Result<Vec<LocalShardEntry>> {
        let mut entries = Vec::new();
        for bucket in fs::read_dir(&self.root)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for item in fs::read_dir(bucket.path())? {
                let item = item?;
                let file_name = item.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if name.starts_with(".tmp-") || !name.ends_with(".shard") {
                    continue;
                }
                let Some(key) = parse_shard_filename(name) else {
                    continue;
                };
                let _stripe_lock = self.lock_stripe(key)?;
                let path = item.path();
                let mut file = match File::open(&path) {
                    Ok(file) => file,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err.into()),
                };
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    continue;
                }
                let file_bytes = metadata.len();
                let mtime_unix_ms = metadata
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64);
                let (payload_bytes, digest, manifest_epoch) =
                    match read_header_and_check_len(&mut file, key) {
                        Ok(hdr) => (hdr.len, Some(hdr.digest), Some(hdr.manifest_epoch)),
                        Err(_) => (file_bytes.saturating_sub(HEADER_BYTES as u64), None, None),
                    };
                entries.push(LocalShardEntry {
                    key,
                    payload_bytes,
                    file_bytes,
                    mtime_unix_ms,
                    digest,
                    manifest_epoch,
                });
            }
        }
        entries.sort_by_key(|entry| entry.key);
        Ok(entries)
    }

    /// Count stored `.shard` files and their aggregate payload bytes without reading payloads.
    pub fn stats(&self) -> Result<(u64, u64)> {
        let mut count = 0u64;
        let mut bytes = 0u64;
        for bucket in fs::read_dir(&self.root)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(bucket.path())? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some(name) = name.to_str()
                    && name.ends_with(".shard")
                    && !name.starts_with(".tmp-")
                {
                    let len = entry.metadata()?.len();
                    if len >= HEADER_BYTES as u64 {
                        count = count.saturating_add(1);
                        bytes = bytes.saturating_add(len - HEADER_BYTES as u64);
                    }
                }
            }
        }
        Ok((count, bytes))
    }

    pub(super) fn lock_stripe(&self, key: ShardKey) -> Result<std::sync::MutexGuard<'_, ()>> {
        let idx = (usize::from(key.segment.0[0])
            ^ usize::from(key.segment.0[15])
            ^ usize::from(key.shard_index))
            % LOCK_STRIPES;
        self.locks[idx]
            .lock()
            .map_err(|_| Error::OutcomeUnknown("local shard store lock poisoned".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_shard_store_locks_are_cache_line_padded() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<CachePadded<Mutex<()>>>() >= model::CACHE_LINE_ALIGN);
    }
}
