//! Local directory-backed [`SlabPort`] fallback for standalone `TableEngine` construction.

use bytes::Bytes;
use contracts::slab::{
    ContentId, ExtentPtr, MAX_SLAB_CHUNK_BYTES, SlabCodec, SlabCompactReport, SlabId, SlabPort,
};
use model::{
    Error, Result,
    cdc::{FastCdcParams, GearTable, SuperFeatureSketch},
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
    root: Option<PathBuf>,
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
            });
        #[cfg(test)]
        let root = root.or_else(|| {
            Some(
                std::env::temp_dir()
                    .join(format!("gamja-tslab-{}", model::hex::encode(&store.id()))),
            )
        });
        if let Some(dir) = &root {
            let _ = private_dir(dir);
        }
        Self {
            root,
            refcounts: Mutex::new(HashMap::new()),
        }
    }

    fn root_dir(&self) -> Result<&Path> {
        self.root.as_deref().ok_or_else(|| {
            Error::InvalidArgument(
                "local table slab requires a file-backed Store image or explicit SlabFabric".into(),
            )
        })
    }

    fn chunk_path(&self, content_id: &ContentId) -> Result<PathBuf> {
        Ok(self
            .root_dir()?
            .join(format!("{}.chk", model::hex::encode(&content_id.0))))
    }

    fn ensure_root(&self) -> Result<&Path> {
        let root = self.root_dir()?;
        private_dir(root)?;
        Ok(root)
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
        let path = self.chunk_path(&content_id)?;
        let mut counts = self.refcounts.lock();
        let entry = counts.entry(content_id).or_insert(0);
        if *entry == 0 && !path.exists() {
            self.ensure_root()?;
            atomic_write(&path, raw, None)?;
        }
        *entry = entry.saturating_add(1);
        Ok(ptr)
    }

    fn put_chunks(&self, chunks: &[(&[u8], SuperFeatureSketch)]) -> Result<Vec<ExtentPtr>> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        let root = self.ensure_root()?;
        let mut ptrs = Vec::with_capacity(chunks.len());
        let mut counts = self.refcounts.lock();
        for &(raw, _) in chunks {
            if raw.is_empty() || raw.len() > MAX_SLAB_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "slab chunk length must be 1..=MAX_SLAB_CHUNK_BYTES".into(),
                ));
            }
            let raw_len = raw.len() as u32;
            if raw.iter().all(|&b| b == 0) {
                ptrs.push(ExtentPtr::zero(raw_len));
                continue;
            }
            let content_id = ContentId::from_bytes(raw);
            let path = root.join(format!("{}.chk", model::hex::encode(&content_id.0)));
            let entry = counts.entry(content_id).or_insert(0);
            if *entry == 0 && !path.exists() {
                atomic_write(&path, raw, None)?;
            }
            *entry = entry.saturating_add(1);
            ptrs.push(ExtentPtr {
                content_id,
                slab_id: SlabId(1),
                byte_offset: 0,
                stored_len: raw_len,
                raw_len,
                codec: SlabCodec::Raw,
                delta_base: None,
            });
        }
        Ok(ptrs)
    }

    fn put_stream_fastcdc(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        const WINDOW_CHUNKS: usize = 16;
        let mut window: Vec<Vec<u8>> = Vec::with_capacity(WINDOW_CHUNKS);
        let mut ptrs = Vec::new();
        GearTable::DEFAULT.stream_chunks(input, FastCdcParams::DEFAULT, |chunk| {
            window.push(chunk.to_vec());
            if window.len() >= WINDOW_CHUNKS {
                let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                    .iter()
                    .map(|c| (c.as_slice(), SuperFeatureSketch::ZERO))
                    .collect();
                ptrs.extend(self.put_chunks(&refs)?);
                window.clear();
            }
            Ok(())
        })?;
        if !window.is_empty() {
            let refs: Vec<(&[u8], SuperFeatureSketch)> = window
                .iter()
                .map(|c| (c.as_slice(), SuperFeatureSketch::ZERO))
                .collect();
            ptrs.extend(self.put_chunks(&refs)?);
        }
        Ok(ptrs)
    }

    fn put_aligned_frame(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if frame_bytes == 0 || !raw.len().is_multiple_of(frame_bytes) {
            return Err(Error::InvalidArgument(
                "aligned frame input length must be a multiple of frame_bytes".into(),
            ));
        }
        let batch: Vec<(&[u8], SuperFeatureSketch)> = raw
            .chunks_exact(frame_bytes)
            .map(|chunk| (chunk, SuperFeatureSketch::ZERO))
            .collect();
        self.put_chunks(&batch)
    }

    fn pin_extent(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(*ptr);
        }
        let path = self.chunk_path(&ptr.content_id)?;
        let mut counts = self.refcounts.lock();
        let in_mem = counts.get(&ptr.content_id).copied().unwrap_or(0);
        if in_mem == 0 && !path.exists() {
            return Err(Error::NotFound);
        }
        *counts.entry(ptr.content_id).or_insert(0) = in_mem.saturating_add(1);
        Ok(*ptr)
    }

    fn get_extent(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(Bytes::from(vec![0u8; ptr.raw_len as usize]));
        }
        let path = self.chunk_path(&ptr.content_id)?;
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
        let root = self.root_dir()?.to_path_buf();
        if ptrs.len() == 1 {
            return Ok(vec![read_local_extent(&root, &ptrs[0])?]);
        }
        let owned = ptrs.to_vec();
        let results = global_fanout_pool().map(owned, move |ptr| read_local_extent(&root, &ptr))?;
        results.into_iter().collect()
    }

    fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(());
        }
        let path = self.chunk_path(&ptr.content_id)?;
        let mut counts = self.refcounts.lock();
        if let Some(rc) = counts.get_mut(&ptr.content_id) {
            if *rc <= 1 {
                counts.remove(&ptr.content_id);
                let _ = fs::remove_file(path);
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
