//! Streaming shard I/O, BLAKE3 scrubbing, directory durability, and orphan cleanup.

use super::{
    LocalShardStore,
    header::{HEADER_BYTES, encode_header, read_header_and_check_len},
};
use contracts::replication::{
    ReplicaId, STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, ShardMeta, ShardStore,
};
use model::{ChunkId, Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

impl LocalShardStore {
    fn open_shard_with_meta(&self, key: ShardKey) -> Result<(File, ShardMeta)> {
        let path = self.shard_path(key);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(err) => return Err(err.into()),
        };
        let meta = read_header_and_check_len(&mut file, key)?;
        Ok((file, meta))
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
            && let Ok(existing_meta) = read_header_and_check_len(&mut existing_file, meta.key)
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
        let (mut file, meta) = self.open_shard_with_meta(key)?;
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
        let (mut file, meta) = self.open_shard_with_meta(key)?;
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
        let (mut file, meta) = self.open_shard_with_meta(key)?;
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

pub(super) fn ensure_dir(dir: &Path) -> Result<()> {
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

pub(super) fn sweep_orphans(root: &Path) -> Result<()> {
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
