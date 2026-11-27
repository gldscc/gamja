//! Tier 2 content-addressed durable shard storage implementing [`ShardStore`].
//!
//! Layout: `<root>/<seg_hex[0..2]>/<seg_hex>-<shard_index:02x>.shard`
//! Format: 4 KiB BLAKE3-sealed `GJSHD001` header followed by exact raw shard bytes.
//! All I/O streams in 64 KiB (`STRIPE_CHUNK_BYTES`) chunks leased from `Store::reserve_memory`.

use contracts::replication::{
    MAX_SEGMENT_BYTES, MAX_SHARDS_PER_STRIPE, ReplicaId, STRIPE_CHUNK_BYTES, SegmentId,
    ShardDigest, ShardKey, ShardMeta, ShardStore,
};
use model::{ChunkId, Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::UNIX_EPOCH,
};
use volume::Store;

const HEADER_BYTES: usize = 4096;
const HEADER_MAGIC: &[u8; 8] = b"GJSHD001";
const LOCK_STRIPES: usize = 64;

/// Metadata snapshot of one committed `.shard` file discovered on disk by
/// [`LocalShardStore::list_local_shards`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalShardEntry {
    pub key: ShardKey,
    /// Payload byte length excluding the 4 KiB `GJSHD001` header.
    pub payload_bytes: u64,
    /// Total on-disk file length in bytes (header + payload).
    pub file_bytes: u64,
    /// File modification timestamp in milliseconds since `UNIX_EPOCH` (`0` if unavailable).
    pub mtime_unix_ms: u64,
    /// BLAKE3 digest stored in the verified header (`None` if header is corrupt/truncated).
    pub digest: Option<ShardDigest>,
    /// Manifest epoch stored in the verified header (`None` if header is corrupt/truncated).
    pub manifest_epoch: Option<u64>,
}

impl LocalShardEntry {
    /// Age of this local shard in milliseconds relative to `now_unix_ms` (saturating at 0).
    pub const fn age_ms(&self, now_unix_ms: u64) -> u64 {
        now_unix_ms.saturating_sub(self.mtime_unix_ms)
    }
}

/// Content-addressed local disk shard store for Tier 2 erasure-coded segments.
pub struct LocalShardStore {
    replica: ReplicaId,
    root: PathBuf,
    store: Arc<Store>,
    locks: [Mutex<()>; LOCK_STRIPES],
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
            locks: std::array::from_fn(|_| Mutex::new(())),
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
                    match self.read_header_and_check_len(&mut file, key) {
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

    fn lock_stripe(&self, key: ShardKey) -> Result<std::sync::MutexGuard<'_, ()>> {
        let idx = (usize::from(key.segment.0[0])
            ^ usize::from(key.segment.0[15])
            ^ usize::from(key.shard_index))
            % LOCK_STRIPES;
        self.locks[idx]
            .lock()
            .map_err(|_| Error::OutcomeUnknown("local shard store lock poisoned".into()))
    }

    fn read_header_and_check_len(&self, file: &mut File, expected: ShardKey) -> Result<ShardMeta> {
        let file_len = file.metadata()?.len();
        if file_len < HEADER_BYTES as u64 {
            return Err(Error::Corruption(
                "shard file truncated before header".into(),
            ));
        }
        let mut header = [0u8; HEADER_BYTES];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut header)?;
        let meta = decode_header(&header)?;
        if meta.key != expected {
            return Err(Error::Corruption(
                "shard file header key disagrees with requested ShardKey".into(),
            ));
        }
        let expected_len = HEADER_BYTES as u64 + meta.len;
        if file_len != expected_len {
            return Err(Error::Corruption(format!(
                "shard file length {file_len} disagrees with header length {expected_len}"
            )));
        }
        Ok(meta)
    }

    fn scrub_file(&self, file: &mut File, meta: &ShardMeta) -> Result<()> {
        let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
        let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
        let mut hasher = blake3::Hasher::new();
        let mut remaining = meta.len;
        file.seek(SeekFrom::Start(HEADER_BYTES as u64))?;
        while remaining > 0 {
            let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
            let n = read_full_or_eof(file, &mut buf[..to_read])?;
            if n != to_read {
                return Err(Error::Corruption("shard file payload truncated".into()));
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
        if actual != meta.digest {
            return Err(Error::Corruption(format!(
                "shard {}:{} failed BLAKE3 scrub",
                meta.key.segment, meta.key.shard_index
            )));
        }
        Ok(())
    }

    fn verify_input_stream(&self, meta: &ShardMeta, input: &mut dyn Read) -> Result<()> {
        let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
        let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
        let mut hasher = blake3::Hasher::new();
        let mut remaining = meta.len;
        while remaining > 0 {
            let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
            let n = input.read(&mut buf[..to_read])?;
            if n == 0 {
                return Err(Error::InvalidArgument(
                    "PutShard input stream ended before declared shard length",
                ));
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let mut extra = [0u8; 1];
        if input.read(&mut extra)? != 0 {
            return Err(Error::InvalidArgument(
                "PutShard input stream exceeded declared shard length",
            ));
        }
        let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
        if actual != meta.digest {
            return Err(Error::Corruption(
                "PutShard input failed BLAKE3 integrity verification".into(),
            ));
        }
        Ok(())
    }
}

impl ShardStore for LocalShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        meta.validate()?;
        let _stripe_lock = self.lock_stripe(meta.key)?;
        let final_path = self.shard_path(meta.key);
        let bucket_dir = final_path.parent().ok_or(Error::InvalidArgument(
            "shard path must have a bucket parent directory",
        ))?;

        // Idempotent fast-path if an identical, scrub-verified shard already exists at >= epoch.
        if final_path.exists()
            && let Ok(mut existing_file) = File::open(&final_path)
            && let Ok(existing_meta) = self.read_header_and_check_len(&mut existing_file, meta.key)
            && existing_meta.len == meta.len
            && existing_meta.digest == meta.digest
            && existing_meta.manifest_epoch >= meta.manifest_epoch
            && self.scrub_file(&mut existing_file, &existing_meta).is_ok()
        {
            return self.verify_input_stream(&meta, input);
        }

        ensure_dir(bucket_dir)?;

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let nonce_val = u64::from_be_bytes(nonce);
        let tmp_path = bucket_dir.join(format!(
            ".tmp-{}-{:02x}-{nonce_val:016x}.shard",
            meta.key.segment.to_hex(),
            meta.key.shard_index
        ));

        let write_result: Result<()> = (|| {
            let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            let header = encode_header(&meta);
            file.write_all(&header)?;

            let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
            let mut hasher = blake3::Hasher::new();
            let mut remaining = meta.len;
            while remaining > 0 {
                let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
                let n = input.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(Error::InvalidArgument(
                        "PutShard input stream ended before declared shard length",
                    ));
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            let mut extra = [0u8; 1];
            if input.read(&mut extra)? != 0 {
                return Err(Error::InvalidArgument(
                    "PutShard input stream exceeded declared shard length",
                ));
            }
            let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
            if actual != meta.digest {
                return Err(Error::Corruption(
                    "PutShard payload failed BLAKE3 integrity verification".into(),
                ));
            }
            file.sync_data()?;
            drop(file);
            fs::rename(&tmp_path, &final_path)?;
            sync_dir(bucket_dir)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        key.validate()?;
        let _stripe_lock = self.lock_stripe(key)?;
        let path = self.shard_path(key);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(err) => return Err(err.into()),
        };
        let meta = self.read_header_and_check_len(&mut file, key)?;
        let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
        let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
        let mut hasher = blake3::Hasher::new();
        let mut remaining = meta.len;
        file.seek(SeekFrom::Start(HEADER_BYTES as u64))?;
        while remaining > 0 {
            let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
            let n = read_full_or_eof(&mut file, &mut buf[..to_read])?;
            if n != to_read {
                return Err(Error::Corruption("shard payload truncated on read".into()));
            }
            hasher.update(&buf[..n]);
            output.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
        if actual != meta.digest {
            return Err(Error::Corruption(format!(
                "shard {}:{} failed BLAKE3 verification on get_shard",
                key.segment, key.shard_index
            )));
        }
        Ok(meta)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        key.validate()?;
        let _stripe_lock = self.lock_stripe(key)?;
        let path = self.shard_path(key);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(err) => return Err(err.into()),
        };
        let meta = self.read_header_and_check_len(&mut file, key)?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= meta.len)
            .ok_or(Error::InvalidArgument(
                "get_shard_range exceeds shard bounds",
            ))?;
        if length == 0 {
            return Ok(meta);
        }
        let _mem = self.store.reserve_memory(STRIPE_CHUNK_BYTES)?;
        let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
        file.seek(SeekFrom::Start(HEADER_BYTES as u64 + offset))?;
        let mut remaining = end - offset;
        while remaining > 0 {
            let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
            let n = read_full_or_eof(&mut file, &mut buf[..to_read])?;
            if n != to_read {
                return Err(Error::Corruption(
                    "shard payload truncated during range read".into(),
                ));
            }
            output.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        Ok(meta)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        key.validate()?;
        let _stripe_lock = self.lock_stripe(key)?;
        let path = self.shard_path(key);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(err) => return Err(err.into()),
        };
        let meta = self.read_header_and_check_len(&mut file, key)?;
        if verify_checksum {
            self.scrub_file(&mut file, &meta)?;
        }
        Ok(meta)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        key.validate()?;
        let _stripe_lock = self.lock_stripe(key)?;
        let path = self.shard_path(key);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = sync_dir(parent);
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

fn parse_shard_filename(name: &str) -> Option<ShardKey> {
    let stem = name.strip_suffix(".shard")?;
    let (seg_hex, idx_hex) = stem.split_once('-')?;
    if seg_hex.len() != 32 || idx_hex.len() != 2 {
        return None;
    }
    if !idx_hex
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let segment = SegmentId::from_hex(seg_hex).ok()?;
    let shard_index = u8::from_str_radix(idx_hex, 16).ok()?;
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate().ok()?;
    Some(key)
}

fn encode_header(meta: &ShardMeta) -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    header[..8].copy_from_slice(HEADER_MAGIC);
    header[8..24].copy_from_slice(&meta.key.segment.0);
    header[24] = meta.key.shard_index;
    header[32..40].copy_from_slice(&meta.len.to_be_bytes());
    header[40..48].copy_from_slice(&meta.manifest_epoch.to_be_bytes());
    header[48..80].copy_from_slice(meta.digest.as_bytes());
    let seal = *blake3::hash(&header[..HEADER_BYTES - 32]).as_bytes();
    header[HEADER_BYTES - 32..].copy_from_slice(&seal);
    header
}

fn decode_header(header: &[u8; HEADER_BYTES]) -> Result<ShardMeta> {
    if &header[..8] != HEADER_MAGIC {
        return Err(Error::Corruption("invalid shard file header magic".into()));
    }
    let expected_seal = &header[HEADER_BYTES - 32..];
    if blake3::hash(&header[..HEADER_BYTES - 32]).as_bytes() != expected_seal {
        return Err(Error::Corruption(
            "shard file header failed BLAKE3 seal verification".into(),
        ));
    }
    if header[25..32].iter().any(|&b| b != 0)
        || header[80..HEADER_BYTES - 32].iter().any(|&b| b != 0)
    {
        return Err(Error::Corruption(
            "noncanonical reserved bytes in shard file header".into(),
        ));
    }
    let segment = SegmentId(model::binary::read_bytes::<16>(&header[8..24])?);
    let shard_index = header[24];
    let len = model::binary::read_u64_be(&header[32..40])?;
    let manifest_epoch = model::binary::read_u64_be(&header[40..48])?;
    let digest = ShardDigest(ChunkId(model::binary::read_bytes::<32>(&header[48..80])?));
    if usize::from(shard_index) >= MAX_SHARDS_PER_STRIPE
        || len == 0
        || len > MAX_SEGMENT_BYTES
        || manifest_epoch == 0
    {
        return Err(Error::Corruption(
            "invalid shard header metadata bounds".into(),
        ));
    }
    let meta = ShardMeta {
        key: ShardKey {
            segment,
            shard_index,
        },
        len,
        digest,
        manifest_epoch,
    };
    meta.validate()
        .map_err(|_| Error::Corruption("invalid shard header metadata".into()))?;
    Ok(meta)
}

fn read_full_or_eof(file: &mut File, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        match file.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                let (_, rest) = buf.split_at_mut(n);
                buf = rest;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn ensure_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(Error::InvalidArgument(
                    "shard store path is not a directory",
                ));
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

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn sweep_orphans(root: &Path) -> Result<()> {
    let mut root_dirty = false;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_file() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".tmp-"))
            {
                let _ = fs::remove_file(&path);
                root_dirty = true;
            }
        } else if file_type.is_dir() {
            let mut sub_dirty = false;
            for sub in fs::read_dir(&path)? {
                let sub = sub?;
                if sub.file_type()?.is_file()
                    && sub
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with(".tmp-"))
                {
                    let _ = fs::remove_file(sub.path());
                    sub_dirty = true;
                }
            }
            if sub_dirty {
                let _ = sync_dir(&path);
            }
        }
    }
    if root_dirty {
        let _ = sync_dir(root);
    }
    Ok(())
}
