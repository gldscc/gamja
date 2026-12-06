//! Local directory-backed [`SlabPort`] fallback for standalone `TableEngine` construction.

use bytes::Bytes;
use contracts::slab::{
    ContentId, ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCodec, SlabCompactReport, SlabId, SlabPort,
};
use model::{
    Error, Result,
    cdc::{FastCdcParams, GearTable},
    exec::global_fanout_pool,
    fs::{atomic_write, private_dir, read_bounded},
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use volume::Store;

/// Content-addressed local-disk [`SlabPort`] implementation used when `TableEngine::new` is
/// constructed outside `apps/agent` without an explicit cluster `SlabFabric`.
pub(crate) struct LocalDirSlabPort {
    root: PathBuf,
    refcounts: Mutex<HashMap<ContentId, u64>>,
}

impl LocalDirSlabPort {
    pub(crate) fn open_for_store(store: &Store) -> Self {
        let root = store
            .stats()
            .ok()
            .and_then(|s| s.devices.into_iter().find(|d| d.id == 0 && d.image))
            .and_then(|d| d.path.canonicalize().ok())
            .map(|p| {
                let mut os = p.into_os_string();
                os.push(".tslab");
                PathBuf::from(os)
            })
            .unwrap_or_else(|| {
                std::env::temp_dir()
                    .join(format!("gamja-tslab-{}", model::hex::encode(&store.id())))
            });
        let _ = private_dir(&root);
        Self {
            root,
            refcounts: Mutex::new(HashMap::new()),
        }
    }

    fn chunk_path(&self, content_id: &ContentId) -> PathBuf {
        self.root
            .join(format!("{}.chk", model::hex::encode(&content_id.0)))
    }

    fn ensure_root(&self) -> Result<()> {
        private_dir(&self.root)
    }
}

impl SlabPort for LocalDirSlabPort {
    fn put_chunk(&self, raw: &[u8]) -> Result<ExtentPtr> {
        if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "slab chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
            ));
        }
        let raw_len = raw.len() as u32;
        if raw.iter().all(|&b| b == 0) {
            return Ok(ExtentPtr::zero(raw_len));
        }
        let content_id = ContentId::from_bytes(raw);
        let ptr = ExtentPtr {
            content_id,
            slab_id: SlabId(1),
            byte_offset: 0,
            stored_len: raw_len,
            raw_len,
            codec: SlabCodec::Raw,
            delta_base: None,
        };
        let path = self.chunk_path(&content_id);
        let mut counts = self.refcounts.lock();
        let entry = counts.entry(content_id).or_insert(0);
        if *entry == 0 && !path.exists() {
            self.ensure_root()?;
            atomic_write(&path, raw, None)?;
        }
        *entry = entry.saturating_add(1);
        Ok(ptr)
    }

    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        let mut ptrs = Vec::new();
        let mut cursor = std::io::Cursor::new(&buf);
        GearTable::default_gear_table().stream_chunks(
            &mut cursor,
            FastCdcParams::DEFAULT,
            |chunk| {
                ptrs.push(self.put_chunk(chunk)?);
                Ok(())
            },
        )?;
        Ok(ptrs)
    }

    fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if frame_bytes == 0 || !raw.len().is_multiple_of(frame_bytes) {
            return Err(Error::InvalidArgument(
                "aligned frame input length must be a multiple of frame_bytes".into(),
            ));
        }
        let mut ptrs = Vec::with_capacity(raw.len() / frame_bytes);
        for chunk in raw.chunks_exact(frame_bytes) {
            ptrs.push(self.put_chunk(chunk)?);
        }
        Ok(ptrs)
    }

    fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(Bytes::from(vec![0u8; ptr.raw_len as usize]));
        }
        let path = self.chunk_path(&ptr.content_id);
        let raw = read_bounded(&path, MAX_SLAB_CHUNK_BYTES as usize).map_err(|e| match e {
            Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Error::NotFound,
            other => other,
        })?;
        if raw.len() != ptr.raw_len as usize || ContentId::from_bytes(&raw) != ptr.content_id {
            return Err(Error::Corruption(
                "local table slab chunk digest or length mismatch".into(),
            ));
        }
        Ok(Bytes::from(raw))
    }

    fn get_extents_parallel(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        if ptrs.len() == 1 {
            return Ok(vec![self.get_extent(&ptrs[0])?]);
        }
        let owned = ptrs.to_vec();
        let root = self.root.clone();
        let results = global_fanout_pool().map(owned, move |ptr| read_local_extent(&root, &ptr))?;
        results.into_iter().collect()
    }

    fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(());
        }
        let mut counts = self.refcounts.lock();
        if let Some(rc) = counts.get_mut(&ptr.content_id) {
            if *rc <= 1 {
                counts.remove(&ptr.content_id);
                let _ = fs::remove_file(self.chunk_path(&ptr.content_id));
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn compact_eligible_slabs(&self) -> Result<SlabCompactReport> {
        Ok(SlabCompactReport::default())
    }
}

fn read_local_extent(root: &Path, ptr: &ExtentPtr) -> Result<Bytes> {
    ptr.validate()?;
    if ptr.codec == SlabCodec::Zero {
        return Ok(Bytes::from(vec![0u8; ptr.raw_len as usize]));
    }
    let path = root.join(format!("{}.chk", model::hex::encode(&ptr.content_id.0)));
    let raw = read_bounded(&path, MAX_SLAB_CHUNK_BYTES as usize).map_err(|e| match e {
        Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Error::NotFound,
        other => other,
    })?;
    if raw.len() != ptr.raw_len as usize || ContentId::from_bytes(&raw) != ptr.content_id {
        return Err(Error::Corruption(
            "local table slab chunk digest or length mismatch".into(),
        ));
    }
    Ok(Bytes::from(raw))
}

impl std::fmt::Debug for LocalDirSlabPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDirSlabPort")
            .field("root", &self.root)
            .finish()
    }
}

#[cfg(test)]
pub(crate) fn shared_arc_for_store(store: &Store) -> std::sync::Arc<dyn SlabPort> {
    std::sync::Arc::new(LocalDirSlabPort::open_for_store(store))
}
