//! Bounded `volume::Store` range-scan utilities and chunked `SegmentSource` adapters.

use crate::{
    engine::{
        TableEngine, WriteContext,
        codec::{
            SegmentKeyDir, VEC_KEYDIR_CHUNK_BYTES, VEC_SEG_CHUNK_BYTES, VecIndexManifest, corrupt,
        },
    },
    keys,
};
use bytes::Bytes;
use contracts::table::TableId;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{cell::RefCell, sync::Arc};
use vector::SegmentSource;
use volume::{Snapshot, Store, Transaction, tree::MAX_SCAN};

/// Scans keys in `[start_inclusive, end_exclusive)` (forward or reverse) across `volume::Snapshot`
/// pages bounded by `volume::tree::MAX_SCAN` (`128`), invoking `visit(key, value) -> Ok(true_to_continue)`.
pub fn scan_snapshot_range(
    snap: &Snapshot,
    start_inclusive: &[u8],
    end_exclusive: Option<&[u8]>,
    after_exclusive: Option<&[u8]>,
    forward: bool,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let mut cursor_buf = Vec::new();
    let mut has_cursor = true;
    if forward {
        match after_exclusive {
            Some(a) if a >= start_inclusive => cursor_buf.extend_from_slice(a),
            _ => {
                if let Some(val) = snap.get(start_inclusive)?
                    && !visit(start_inclusive, &val)?
                {
                    return Ok(());
                }
                cursor_buf.extend_from_slice(start_inclusive);
            }
        }
    } else {
        match after_exclusive {
            Some(b) => cursor_buf.extend_from_slice(b),
            None => match end_exclusive {
                Some(end) => cursor_buf.extend_from_slice(end),
                None => has_cursor = false,
            },
        }
    }

    loop {
        let cursor = has_cursor.then_some(cursor_buf.as_slice());
        let page = if forward {
            snap.scan(cursor, MAX_SCAN)?
        } else {
            snap.scan_reverse(cursor, MAX_SCAN)?
        };
        if page.entries.is_empty() {
            break;
        }
        let mut stop = false;
        for (k, v) in &page.entries {
            if forward {
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    stop = true;
                    break;
                }
            } else {
                if k.as_slice() < start_inclusive {
                    stop = true;
                    break;
                }
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    continue;
                }
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
                has_cursor = true;
            }
            None => break,
        }
    }
    Ok(())
}

/// Scans all `(key, value)` pairs strictly matching `prefix` in a `volume::Snapshot`.
pub fn scan_snapshot_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    after_exclusive: Option<&[u8]>,
    forward: bool,
    visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let end = keys::prefix_end(prefix);
    scan_snapshot_range(
        snap,
        prefix,
        end.as_deref(),
        after_exclusive,
        forward,
        visit,
    )
}

/// Scans all `(key, value)` pairs strictly matching `prefix` inside an active `volume::Transaction`.
pub fn scan_tx_prefix(
    tx: &mut Transaction<'_>,
    prefix: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let end = keys::prefix_end(prefix);
    if let Some(val) = tx.get(prefix)?
        && !visit(prefix, &val)?
    {
        return Ok(());
    }
    let mut cursor_buf = prefix.to_vec();
    loop {
        let page = tx.scan(Some(cursor_buf.as_slice()), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let mut stop = false;
        for (k, v) in &page.entries {
            if let Some(end_bound) = end.as_deref()
                && k.as_slice() >= end_bound
            {
                stop = true;
                break;
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
            }
            None => break,
        }
    }
    Ok(())
}

const CHUNK_CACHE_SLOTS: usize = 4;

thread_local! {
    static ACTIVE_SNAPSHOT: RefCell<Option<(usize, Snapshot)>> = const { RefCell::new(None) };
}

/// Temporarily binds `snap` for [`StoreSegmentSource`] chunk misses on the current thread without
/// pinning a second `volume::Snapshot` or consuming an extra `max_read_views` slot.
pub(crate) fn with_active_snapshot<R>(
    store: &Arc<Store>,
    snap: &mut Option<Snapshot>,
    f: impl FnOnce() -> Result<R>,
) -> Result<R> {
    struct Guard<'a> {
        target: &'a mut Option<Snapshot>,
        prev: Option<(usize, Snapshot)>,
    }
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            let taken = ACTIVE_SNAPSHOT
                .with(|cell| std::mem::replace(&mut *cell.borrow_mut(), self.prev.take()));
            if let Some((_, s)) = taken {
                *self.target = Some(s);
            }
        }
    }

    let store_id = Arc::as_ptr(store) as usize;
    let s = snap
        .take()
        .ok_or_else(|| Error::InvalidArgument("missing active snapshot"))?;
    let prev = ACTIVE_SNAPSHOT.with(|cell| cell.borrow_mut().replace((store_id, s)));
    let _guard = Guard { target: snap, prev };
    f()
}

enum ChunkBackend {
    Snapshot(Snapshot),
    Store(Arc<Store>),
}

struct ChunkSlot {
    chunk_idx: u32,
    data: Bytes,
    last_used: u64,
}

#[derive(Default)]
struct RecentChunkCache {
    clock: u64,
    slots: [Option<ChunkSlot>; CHUNK_CACHE_SLOTS],
}

impl RecentChunkCache {
    fn get(&mut self, chunk_idx: u32) -> Option<Bytes> {
        for slot in &mut self.slots {
            if let Some(entry) = slot
                && entry.chunk_idx == chunk_idx
            {
                self.clock = self.clock.wrapping_add(1);
                entry.last_used = self.clock;
                return Some(entry.data.clone());
            }
        }
        None
    }

    fn insert(&mut self, chunk_idx: u32, data: Bytes) {
        for slot in &mut self.slots {
            if let Some(entry) = slot
                && entry.chunk_idx == chunk_idx
            {
                self.clock = self.clock.wrapping_add(1);
                entry.last_used = self.clock;
                entry.data = data;
                return;
            }
        }
        let target_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.as_ref().map_or(0, |c| c.last_used))
                    .map_or(0, |(i, _)| i)
            });
        self.clock = self.clock.wrapping_add(1);
        self.slots[target_idx] = Some(ChunkSlot {
            chunk_idx,
            data,
            last_used: self.clock,
        });
    }
}

/// Streaming `SegmentSource` reading 32 KiB chunks lazily from `volume::Store` with a 4-slot
/// recent-chunk cache so adjacent rerank fetches never re-read the same B+Tree chunk.
pub struct StoreSegmentSource {
    backend: ChunkBackend,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    total_bytes: u64,
    chunk_size: u64,
    chunk_cache: Mutex<RecentChunkCache>,
}

impl StoreSegmentSource {
    pub fn new(
        snap: Snapshot,
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        total_bytes: u64,
        chunk_size: u32,
    ) -> Result<Self> {
        Self::with_backend(
            ChunkBackend::Snapshot(snap),
            table_id,
            vidx_id,
            seg_id,
            total_bytes,
            chunk_size,
        )
    }

    pub fn from_store(
        store: Arc<Store>,
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        total_bytes: u64,
        chunk_size: u32,
    ) -> Result<Self> {
        Self::with_backend(
            ChunkBackend::Store(store),
            table_id,
            vidx_id,
            seg_id,
            total_bytes,
            chunk_size,
        )
    }

    fn with_backend(
        backend: ChunkBackend,
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        total_bytes: u64,
        chunk_size: u32,
    ) -> Result<Self> {
        if chunk_size == 0 {
            return Err(corrupt("segment chunk_size cannot be zero"));
        }
        Ok(Self {
            backend,
            table_id,
            vidx_id,
            seg_id,
            total_bytes,
            chunk_size: chunk_size as u64,
            chunk_cache: Mutex::new(RecentChunkCache::default()),
        })
    }

    fn fetch_chunk(&self, chunk_idx: u32, fallback_snap: &mut Option<Snapshot>) -> Result<Bytes> {
        if let Some(hit) = self.chunk_cache.lock().get(chunk_idx) {
            return Ok(hit);
        }
        let key = keys::vec_seg_chunk_key(self.table_id, self.vidx_id, self.seg_id, chunk_idx)?;
        let data = match &self.backend {
            ChunkBackend::Snapshot(snap) => {
                let val = snap
                    .get(&key)?
                    .ok_or_else(|| corrupt("missing vector segment chunk in volume store"))?;
                Bytes::copy_from_slice(&val)
            }
            ChunkBackend::Store(store) => {
                let store_id = Arc::as_ptr(store) as usize;
                let from_active = ACTIVE_SNAPSHOT.with(|cell| {
                    let guard = cell.borrow();
                    if let Some((active_id, active_snap)) = guard.as_ref()
                        && *active_id == store_id
                    {
                        Some(active_snap.get(&key))
                    } else {
                        None
                    }
                });
                let val = match from_active {
                    Some(res) => res?,
                    None => {
                        let snap = match fallback_snap {
                            Some(s) => s,
                            None => fallback_snap.insert(store.snapshot()?),
                        };
                        snap.get(&key)?
                    }
                }
                .ok_or_else(|| corrupt("missing vector segment chunk in volume store"))?;
                Bytes::copy_from_slice(&val)
            }
        };
        self.chunk_cache.lock().insert(chunk_idx, data.clone());
        Ok(data)
    }
}

impl SegmentSource for StoreSegmentSource {
    fn len(&self) -> u64 {
        self.total_bytes
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| corrupt("segment read offset overflow"))?;
        if end > self.total_bytes {
            return Err(corrupt("segment read extends past manifest total_bytes"));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut written = 0usize;
        let mut cur_off = offset;
        let mut fallback_snap = None;
        while written < buf.len() {
            let chunk_idx = u32::try_from(cur_off / self.chunk_size)
                .map_err(|_| corrupt("segment chunk index exceeds u32"))?;
            let in_chunk = (cur_off % self.chunk_size) as usize;
            let chunk = self.fetch_chunk(chunk_idx, &mut fallback_snap)?;
            let avail = chunk.len().saturating_sub(in_chunk);
            if avail == 0 {
                return Err(corrupt("truncated vector segment chunk in volume store"));
            }
            let take = avail.min(buf.len() - written);
            buf[written..written + take].copy_from_slice(&chunk[in_chunk..in_chunk + take]);
            written += take;
            cur_off += take as u64;
        }
        Ok(())
    }
}

/// Loads `SegmentKeyDir` from its chunked metadata keys inside `snap`.
pub fn load_segment_key_dir(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    chunk_count: u32,
) -> Result<SegmentKeyDir> {
    if chunk_count == 0 {
        return Ok(SegmentKeyDir::default());
    }
    let mut raw = Vec::with_capacity(chunk_count as usize * VEC_KEYDIR_CHUNK_BYTES);
    for idx in 0..chunk_count {
        let key = VecIndexManifest::keydir_chunk_key(table_id, vidx_id, seg_id, idx)?;
        let val = snap
            .get(&key)?
            .ok_or_else(|| corrupt("missing SegmentKeyDir chunk"))?;
        raw.extend_from_slice(&val);
    }
    SegmentKeyDir::decode(&raw)
}

/// Splits `bytes` into `chunk_size` slices and writes them via `TableEngine::execute_write_tx`.
pub fn write_chunked_keys<F>(
    engine: &TableEngine,
    ctx: &WriteContext,
    bytes: &[u8],
    chunk_size: usize,
    mut make_key: F,
) -> Result<u32>
where
    F: FnMut(u32) -> Result<Vec<u8>>,
{
    if bytes.is_empty() {
        return Ok(0);
    }
    let max_ops = (engine.store.limits().write_limit().operations / 2).max(16);
    let max_bytes = (engine.store.limits().max_transfer_bytes / 2)
        .min(engine.store.limits().write_limit().bytes / 2)
        .max(chunk_size + 256);
    let chunks: Vec<&[u8]> = bytes.chunks(chunk_size).collect();
    let total_chunks = u32::try_from(chunks.len())
        .map_err(|_| Error::InvalidArgument("chunk count exceeds u32"))?;
    let mut idx = 0usize;
    while idx < chunks.len() {
        let mut batch_bytes = 0usize;
        let batch_start = idx;
        while idx < chunks.len() && (idx - batch_start) < max_ops {
            let next_bytes = batch_bytes + chunks[idx].len() + 64;
            if idx > batch_start && next_bytes > max_bytes {
                break;
            }
            batch_bytes = next_bytes;
            idx += 1;
        }
        engine.execute_write_tx(ctx.table_id, ctx, |tx| {
            for (offset, chunk) in chunks[batch_start..idx].iter().enumerate() {
                let k = make_key((batch_start + offset) as u32)?;
                tx.put(&k, chunk)?;
            }
            Ok(())
        })?;
    }
    Ok(total_chunks)
}

/// Writes `GJVEC001` segment bytes into `vec_seg_chunk_key` entries in bounded transactions.
pub fn write_segment_chunks(
    engine: &TableEngine,
    ctx: &WriteContext,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    seg_bytes: &[u8],
) -> Result<()> {
    write_chunked_keys(engine, ctx, seg_bytes, VEC_SEG_CHUNK_BYTES, |chunk_idx| {
        keys::vec_seg_chunk_key(table_id, vidx_id, seg_id, chunk_idx)
    })?;
    Ok(())
}

/// Writes `SegmentKeyDir` bytes into `vec_keydir` chunk entries in bounded transactions.
pub fn write_keydir_chunks(
    engine: &TableEngine,
    ctx: &WriteContext,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    keydir_bytes: &[u8],
) -> Result<u32> {
    write_chunked_keys(
        engine,
        ctx,
        keydir_bytes,
        VEC_KEYDIR_CHUNK_BYTES,
        |chunk_idx| VecIndexManifest::keydir_chunk_key(table_id, vidx_id, seg_id, chunk_idx),
    )
}
