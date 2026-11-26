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
use contracts::table::TableId;
use model::{Error, Result};
use vector::SegmentSource;
use volume::{Snapshot, Transaction, tree::MAX_SCAN};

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
    let mut cursor: Option<Vec<u8>> = if forward {
        match after_exclusive {
            Some(a) if a >= start_inclusive => Some(a.to_vec()),
            _ => {
                if let Some(val) = snap.get(start_inclusive)?
                    && !visit(start_inclusive, &val)?
                {
                    return Ok(());
                }
                Some(start_inclusive.to_vec())
            }
        }
    } else {
        match after_exclusive {
            Some(b) => Some(b.to_vec()),
            None => end_exclusive.map(<[u8]>::to_vec),
        }
    };

    loop {
        let page = if forward {
            snap.scan(cursor.as_deref(), MAX_SCAN)?
        } else {
            snap.scan_reverse(cursor.as_deref(), MAX_SCAN)?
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
        match &page.next_cursor {
            Some(next) => cursor = Some(next.clone()),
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
    let mut cursor = Some(prefix.to_vec());
    loop {
        let page = tx.scan(cursor.as_deref(), MAX_SCAN)?;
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
        match &page.next_cursor {
            Some(next) => cursor = Some(next.clone()),
            None => break,
        }
    }
    Ok(())
}

/// Streaming `SegmentSource` reading 32 KiB chunks lazily from an immutable `volume::Snapshot`.
pub struct StoreSegmentSource {
    snap: Snapshot,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    total_bytes: u64,
    chunk_size: u64,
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
        if chunk_size == 0 {
            return Err(corrupt("segment chunk_size cannot be zero"));
        }
        Ok(Self {
            snap,
            table_id,
            vidx_id,
            seg_id,
            total_bytes,
            chunk_size: chunk_size as u64,
        })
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
        while written < buf.len() {
            let chunk_idx = u32::try_from(cur_off / self.chunk_size)
                .map_err(|_| corrupt("segment chunk index exceeds u32"))?;
            let in_chunk = (cur_off % self.chunk_size) as usize;
            let key = keys::vec_seg_chunk_key(self.table_id, self.vidx_id, self.seg_id, chunk_idx)?;
            let val = self
                .snap
                .get(&key)?
                .ok_or_else(|| corrupt("missing vector segment chunk in volume store"))?;
            let avail = val.len().saturating_sub(in_chunk);
            if avail == 0 {
                return Err(corrupt("truncated vector segment chunk in volume store"));
            }
            let take = avail.min(buf.len() - written);
            buf[written..written + take].copy_from_slice(&val[in_chunk..in_chunk + take]);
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
