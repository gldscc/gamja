//! Background workers: `TtlReaper`, `VectorCompactor`, and `GsiApplier`.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{
            SegmentKeyDir, SegmentKeyDirEntry, VEC_SEG_CHUNK_BYTES, VecIndexManifest, corrupt,
            decode_cdc_from_snapshot, decode_vec_delta, to_vector_metric, to_vector_quantizer,
        },
        projection::{
            apply_item_transition, load_counters_tx, load_row_tx, load_schema_tx, save_counters_tx,
        },
        store_io::{
            StoreSegmentSource, load_segment_key_dir, scan_snapshot_prefix, scan_snapshot_range,
            write_keydir_chunks, write_segment_chunks,
        },
    },
    keys,
};
use contracts::table::{
    AckCdcReq, CompactVectorsResp, PollCdcReq, PollCdcResp, TableId, TableKey, TableStreamRecord,
};
use model::{Error, Result, io};
use std::{collections::BTreeMap, sync::Arc};
use vector::{RawEncoding, Segment, SegmentBuildConfig, SegmentBuilder};

/// Micro-batch TTL expiration worker scanning `/ttl/` up to `now_secs` without full-table scans.
pub struct TtlReaper<'a> {
    engine: &'a TableEngine,
}

impl<'a> TtlReaper<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Reaps up to `batch_limit` expired items whose TTL timestamp `<= now_secs`, atomically
    /// deleting Primary row, LSIs, TTL entry, and `vec_delta` entries in one transaction.
    pub fn reap_expired_once(
        &self,
        table_id: TableId,
        now_secs: u64,
        batch_limit: usize,
    ) -> Result<usize> {
        if batch_limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if !schema.ttl.as_ref().is_some_and(|t| t.enabled) {
            return Ok(0);
        }

        let snap = self.engine.store.snapshot()?;
        let start = keys::ttl_prefix(table_id)?;
        let end = keys::ttl_upper_bound(table_id, now_secs)?;
        let mut expired: Vec<(Vec<u8>, TableKey)> = Vec::new();
        scan_snapshot_range(&snap, &start, Some(&end), None, true, |k, _v| {
            let (_ts, key) = keys::decode_ttl_key(table_id, k)?;
            expired.push((k.to_vec(), key));
            Ok(expired.len() < batch_limit)
        })?;
        drop(snap);

        if expired.is_empty() {
            return Ok(0);
        }

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::TtlReap,
        };
        self.engine.bridge.before_write(&ctx)?;

        let max_per_tx = (self.engine.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_bytes = (self.engine.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut reaped = 0usize;
        let now_ms = (self.engine.now_ms)();

        let mut pos = 0usize;
        while pos < expired.len() {
            let (next_pos, count) = self.engine.execute_write_tx(table_id, &ctx, |tx| {
                let schema = load_schema_tx(tx, table_id)?;
                let mut chunk_reaped = 0usize;
                let mut cur = pos;
                while cur < expired.len() && (cur - pos) < max_per_tx {
                    let (ttl_k, key) = &expired[cur];
                    if tx.get(ttl_k)?.is_some() {
                        if let Some((old_item, old_bytes)) = load_row_tx(tx, table_id, key)? {
                            apply_item_transition(
                                tx,
                                &schema,
                                self.engine.default_partition_id,
                                key,
                                Some(&old_item),
                                old_bytes,
                                None,
                                now_ms,
                                true,
                            )?;
                            chunk_reaped += 1;
                        } else {
                            tx.delete(ttl_k)?;
                        }
                    }
                    cur += 1;
                    if tx.estimated_tkv1_bytes() >= max_bytes {
                        break;
                    }
                }
                Ok((cur, chunk_reaped))
            })?;
            reaped += count;
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
            pos = next_pos;
        }
        Ok(reaped)
    }
}

/// Background worker compacting hot `vec_delta` entries + existing sealed segment into `GJVEC001`.
pub struct VectorCompactor<'a> {
    engine: &'a TableEngine,
}

impl<'a> VectorCompactor<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Merges hot `vec_delta` (live + tombstones) with any active sealed segment, builds a new
    /// 4 KiB-aligned `GJVEC001` segment under `io::Class::Background`, atomically swaps the
    /// manifest, and clears compacted `vec_delta` + old segment chunks.
    pub fn compact_once(&self, table_id: TableId, index_name: &str) -> Result<CompactVectorsResp> {
        io::with_class(io::Class::Background, || {
            self.compact_once_inner(table_id, index_name)
        })
    }

    fn compact_once_inner(
        &self,
        table_id: TableId,
        index_name: &str,
    ) -> Result<CompactVectorsResp> {
        let schema = self.engine.get_table_schema(table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found"))?
            .clone();
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let dim = vidx.dimension as usize;

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.engine.bridge.before_write(&ctx)?;

        let snap = self.engine.store.snapshot()?;
        let manifest_key = VecIndexManifest::meta_key(table_id, vidx_id)?;
        let old_manifest = match snap.get(&manifest_key)? {
            Some(raw) => VecIndexManifest::decode(&raw)?,
            None => VecIndexManifest::default(),
        };

        let mut merged: BTreeMap<Vec<u8>, (TableKey, Vec<f32>)> = BTreeMap::new();
        if let Some(old_seg_id) = old_manifest.active_seg_id
            && old_manifest.vector_count > 0
        {
            load_sealed_vectors_into(
                &snap,
                table_id,
                vidx_id,
                old_seg_id,
                &old_manifest,
                &mut merged,
            )?;
        }

        let delta_prefix = keys::vec_delta_index_prefix(table_id, vidx_id)?;
        let mut delta_keys_to_clear: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        scan_snapshot_prefix(&snap, &delta_prefix, None, true, |k, v| {
            let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
            let comp_k = key.encode_composite_key()?;
            match decode_vec_delta(v, dim)? {
                Some(vec) => {
                    merged.insert(comp_k, (key, vec));
                }
                None => {
                    merged.remove(&comp_k);
                }
            }
            delta_keys_to_clear.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })?;
        drop(snap);

        if delta_keys_to_clear.is_empty() {
            return Ok(CompactVectorsResp {
                compacted_vectors: old_manifest.vector_count,
                segment_bytes: old_manifest.total_bytes,
            });
        }

        let new_seg_id = old_manifest.next_seg_id;
        let next_seg_id = new_seg_id.saturating_add(1);
        let vector_count = merged.len() as u64;

        let (new_manifest, seg_bytes_len) = if merged.is_empty() {
            (
                VecIndexManifest {
                    active_seg_id: None,
                    next_seg_id,
                    vector_count: 0,
                    total_bytes: 0,
                    chunk_size: VEC_SEG_CHUNK_BYTES as u32,
                    key_dir_chunks: 0,
                },
                0u64,
            )
        } else {
            let mut ids = Vec::with_capacity(merged.len());
            let mut keys_vec = Vec::with_capacity(merged.len());
            let mut flat_vecs = Vec::with_capacity(merged.len() * dim);
            for (ordinal, (_, (key, vec))) in merged.into_iter().enumerate() {
                ids.push(ordinal as u64);
                keys_vec.push(key);
                flat_vecs.extend_from_slice(&vec);
            }

            let cfg = SegmentBuildConfig {
                metric: to_vector_metric(vidx.metric),
                quantizer_kind: to_vector_quantizer(vidx.quantization),
                raw_encoding: RawEncoding::Float32,
                nlist: (vidx.nlist as usize).min(ids.len()).max(1),
                kmeans_iters: 20,
                seed: 0x517c_c1b7_2722_0a95,
            };
            let seg_bytes = SegmentBuilder::build_bytes(&ids, &flat_vecs, dim, cfg)?;
            let seg_len = seg_bytes.len() as u64;

            let keydir = build_segment_key_dir(&seg_bytes, &keys_vec)?;
            let keydir_bytes = keydir.encode()?;

            write_segment_chunks(self.engine, &ctx, table_id, vidx_id, new_seg_id, &seg_bytes)?;
            let key_dir_chunks = write_keydir_chunks(
                self.engine,
                &ctx,
                table_id,
                vidx_id,
                new_seg_id,
                &keydir_bytes,
            )?;

            (
                VecIndexManifest {
                    active_seg_id: Some(new_seg_id),
                    next_seg_id,
                    vector_count,
                    total_bytes: seg_len,
                    chunk_size: VEC_SEG_CHUNK_BYTES as u32,
                    key_dir_chunks,
                },
                seg_len,
            )
        };

        // Atomically swap manifest and clear compacted delta entries (only if unchanged since snapshot).
        let encoded_manifest = new_manifest.encode();
        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        let first_batch = delta_keys_to_clear.len().min(max_ops.saturating_sub(2));

        self.engine.execute_write_tx(table_id, &ctx, |tx| {
            tx.put(&manifest_key, &encoded_manifest)?;
            for (dk, expected_val) in &delta_keys_to_clear[..first_batch] {
                if tx.get(dk)?.as_deref() == Some(expected_val.as_slice()) {
                    tx.delete(dk)?;
                }
            }
            Ok(())
        })?;
        self.engine.invalidate_vector_segment(table_id, vidx_id);

        for rest_chunk in delta_keys_to_clear[first_batch..].chunks(max_ops) {
            self.engine.execute_write_tx(table_id, &ctx, |tx| {
                for (dk, expected_val) in rest_chunk {
                    if tx.get(dk)?.as_deref() == Some(expected_val.as_slice()) {
                        tx.delete(dk)?;
                    }
                }
                Ok(())
            })?;
        }

        if let Some(old_seg_id) = old_manifest.active_seg_id {
            delete_old_segment_chunks(
                self.engine,
                &ctx,
                table_id,
                vidx_id,
                old_seg_id,
                old_manifest.total_bytes,
                old_manifest.chunk_size,
                old_manifest.key_dir_chunks,
            )?;
        }

        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(CompactVectorsResp {
            compacted_vectors: vector_count,
            segment_bytes: seg_bytes_len,
        })
    }
}

fn load_sealed_vectors_into(
    snap: &volume::Snapshot,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    manifest: &VecIndexManifest,
    merged: &mut BTreeMap<Vec<u8>, (TableKey, Vec<f32>)>,
) -> Result<()> {
    let source = StoreSegmentSource::new(
        snap.try_clone()?,
        table_id,
        vidx_id,
        seg_id,
        manifest.total_bytes,
        manifest.chunk_size,
    )?;
    let seg = Segment::open(Arc::new(source))?;
    let keydir = load_segment_key_dir(snap, table_id, vidx_id, seg_id, manifest.key_dir_chunks)?;
    let dim = seg.header().dim as usize;
    let raw_stride = seg.header().raw_bytes_per_vec as usize;

    let mut posting_codes = Vec::new();
    let mut posting_meta = Vec::new();
    let mut raw_buf = Vec::new();
    for (list_idx, entry) in seg.posting_dir().iter().enumerate() {
        if entry.count == 0 {
            continue;
        }
        let count = entry.count as usize;
        posting_codes.resize(count * seg.header().code_bytes_per_vec as usize, 0);
        posting_meta.resize(count * (8 + seg.header().meta_bytes_per_vec as usize), 0);
        seg.read_posting(list_idx, &mut posting_codes, &mut posting_meta)?;

        raw_buf.resize(count * raw_stride, 0);
        seg.read_raw_range(entry.start_ordinal, count, &mut raw_buf)?;

        let meta_stride = 8 + seg.header().meta_bytes_per_vec as usize;
        for i in 0..count {
            let id = u64::from_le_bytes(
                posting_meta[i * meta_stride..i * meta_stride + 8]
                    .try_into()
                    .unwrap(),
            );
            let key = keydir
                .entries
                .get(id as usize)
                .ok_or_else(|| corrupt("SegmentKeyDir missing id during compaction"))?
                .key
                .clone();
            let raw_slice = &raw_buf[i * raw_stride..(i + 1) * raw_stride];
            let vec = decode_raw_f32(seg.header().raw_encoding, raw_slice, dim);
            merged.insert(key.encode_composite_key()?, (key, vec));
        }
    }
    Ok(())
}

fn decode_raw_f32(encoding: RawEncoding, raw: &[u8], dim: usize) -> Vec<f32> {
    let mut out = vec![0.0f32; dim];
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = raw.as_chunks::<4>();
            for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                *dst = f32::from_le_bytes(*src);
            }
        }
        RawEncoding::Float16 => vector::f16::decode_f16_le(raw, &mut out),
    }
    out
}

fn build_segment_key_dir(seg_bytes: &[u8], keys_vec: &[TableKey]) -> Result<SegmentKeyDir> {
    let seg = Segment::open(Arc::new(vector::BytesSegmentSource::from_vec(
        seg_bytes.to_vec(),
    )))?;
    let mut list_for_id = vec![0u32; keys_vec.len()];
    let mut codes = Vec::new();
    let mut meta = Vec::new();
    let code_stride = seg.header().code_bytes_per_vec as usize;
    let meta_stride = 8 + seg.header().meta_bytes_per_vec as usize;
    for (list_idx, entry) in seg.posting_dir().iter().enumerate() {
        if entry.count == 0 {
            continue;
        }
        let count = entry.count as usize;
        codes.resize(count * code_stride, 0);
        meta.resize(count * meta_stride, 0);
        seg.read_posting(list_idx, &mut codes, &mut meta)?;
        for i in 0..count {
            let id = u64::from_le_bytes(
                meta[i * meta_stride..i * meta_stride + 8]
                    .try_into()
                    .unwrap(),
            );
            if let Some(slot) = list_for_id.get_mut(id as usize) {
                *slot = list_idx as u32;
            }
        }
    }
    let entries = keys_vec
        .iter()
        .zip(list_for_id)
        .map(|(key, list_idx)| SegmentKeyDirEntry {
            key: key.clone(),
            list_idx,
        })
        .collect();
    Ok(SegmentKeyDir { entries })
}

#[allow(clippy::too_many_arguments)]
fn delete_old_segment_chunks(
    engine: &TableEngine,
    ctx: &WriteContext,
    table_id: TableId,
    vidx_id: u32,
    seg_id: u64,
    total_bytes: u64,
    chunk_size: u32,
    key_dir_chunks: u32,
) -> Result<()> {
    let mut to_delete = Vec::new();
    if total_bytes > 0 && chunk_size > 0 {
        let num_chunks = total_bytes.div_ceil(chunk_size as u64) as u32;
        for c in 0..num_chunks {
            to_delete.push(keys::vec_seg_chunk_key(table_id, vidx_id, seg_id, c)?);
        }
    }
    for c in 0..key_dir_chunks {
        to_delete.push(VecIndexManifest::keydir_chunk_key(
            table_id, vidx_id, seg_id, c,
        )?);
    }
    let max_ops = (engine.store.limits().write_limit().operations / 2).max(16);
    for chunk in to_delete.chunks(max_ops) {
        engine.execute_write_tx(table_id, ctx, |tx| {
            for k in chunk {
                tx.delete(k)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Ordered CDC outbox consumer and idempotent GSI applier.
pub struct GsiApplier<'a> {
    engine: &'a TableEngine,
}

impl<'a> GsiApplier<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Polls ordered `/cdc/` records strictly after `req.after_sequence` up to `req.limit`.
    pub fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        let _schema = self.engine.get_table_schema(req.table_id)?;
        let snap = self.engine.store.snapshot()?;
        let high_watermark = match snap.get(&keys::meta_key(req.table_id, b"cdc_seq")?)? {
            Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_ref().try_into().unwrap()),
            Some(_) => return Err(corrupt("invalid cdc_seq metadata")),
            None => 0,
        };
        let start = keys::cdc_key(req.table_id, req.after_sequence.saturating_add(1))?;
        let end = keys::prefix_end(&keys::cdc_prefix(req.table_id)?);
        let mut records = Vec::new();
        scan_snapshot_range(&snap, &start, end.as_deref(), None, true, |_k, v| {
            let rec = decode_cdc_from_snapshot(&snap, v)?;
            records.push(rec);
            Ok(records.len() < req.limit)
        })?;
        Ok(PollCdcResp {
            records,
            high_watermark,
        })
    }

    /// Idempotently advances the durable CDC watermark and prunes acknowledged records.
    pub fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        req.validate()?;
        let _schema = self.engine.get_table_schema(req.table_id)?;
        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;

        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(req.table_id, b"cdc_ack")?;
        let cur_ack = match snap.get(&ack_key)? {
            Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_ref().try_into().unwrap()),
            Some(_) => return Err(corrupt("invalid cdc_ack metadata")),
            None => 0,
        };
        if req.up_to_sequence <= cur_ack {
            return Ok(());
        }
        let mut del_keys = Vec::new();
        let prefix = keys::cdc_prefix(req.table_id)?;
        let upper = keys::cdc_key(req.table_id, req.up_to_sequence.saturating_add(1))?;
        scan_snapshot_range(&snap, &prefix, Some(&upper), None, true, |k, _v| {
            del_keys.push(k.to_vec());
            Ok(true)
        })?;
        drop(snap);

        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        let deleted_total = del_keys.len() as u64;
        self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
            let latest_ack = match tx.get(&ack_key)? {
                Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_slice().try_into().unwrap()),
                Some(_) => return Err(corrupt("invalid cdc_ack metadata")),
                None => 0,
            };
            if req.up_to_sequence <= latest_ack {
                return Ok(());
            }
            tx.put(&ack_key, &req.up_to_sequence.to_be_bytes())?;
            let first = del_keys.len().min(max_ops.saturating_sub(2));
            for dk in &del_keys[..first] {
                if let Some(raw) = tx.get(dk)? {
                    crate::engine::codec::cleanup_chunked_blob_tx(tx, Some(&raw), 0)?;
                }
                tx.delete(dk)?;
            }
            let mut counters = load_counters_tx(tx, req.table_id)?;
            counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted_total);
            save_counters_tx(tx, req.table_id, &counters)?;
            Ok(())
        })?;

        let first = del_keys.len().min(max_ops.saturating_sub(2));
        for chunk in del_keys[first..].chunks(max_ops) {
            self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
                for dk in chunk {
                    if let Some(raw) = tx.get(dk)? {
                        crate::engine::codec::cleanup_chunked_blob_tx(tx, Some(&raw), 0)?;
                    }
                    tx.delete(dk)?;
                }
                Ok(())
            })?;
        }
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Consumes up to `limit` unacknowledged CDC records from `table_id`, invokes `apply`, and
    /// advances the durable ack watermark idempotently.
    pub fn apply_cdc_batch<F>(&self, table_id: TableId, limit: usize, mut apply: F) -> Result<usize>
    where
        F: FnMut(&TableStreamRecord) -> Result<()>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(table_id, b"cdc_ack")?;
        let cur_ack = match snap.get(&ack_key)? {
            Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_ref().try_into().unwrap()),
            Some(_) => return Err(corrupt("invalid cdc_ack metadata")),
            None => 0,
        };
        drop(snap);

        let polled = self.poll_cdc(&PollCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            after_sequence: cur_ack,
            limit: limit.min(contracts::table::MAX_CDC_POLL_LIMIT),
        })?;
        if polled.records.is_empty() {
            return Ok(0);
        }
        let mut last_seq = cur_ack;
        for rec in &polled.records {
            apply(rec)?;
            last_seq = rec.sequence;
        }
        self.ack_cdc(&AckCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            up_to_sequence: last_seq,
        })?;
        Ok(polled.records.len())
    }
}
