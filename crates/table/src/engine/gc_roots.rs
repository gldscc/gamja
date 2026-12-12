//! `contracts::slab::ExtentRootVisitor` implementation for `crates/table` (Tables, Vector/Sparse
//! cold tiering manifests, Auto-RAG metadata, and COW branch table overlays/history).

use crate::engine::{
    codec::{
        ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, decode_raw_or_slab, decode_slab_row_ptrs, row_is_expired,
    },
    hybrid::codec::ColdSparseManifest,
    store_io::scan_snapshot_prefix,
    vector_tiering::ColdVectorManifest,
};
use crate::keys::is_row_key;
use branch::keys as bkeys;
use contracts::{
    auto_rag::{AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX},
    slab::{
        ExtentPtr, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, SlabPort, TracedExtentRoot,
    },
    table::TABLE_KEY_PREFIX,
};
use model::{Result, binary::Magic};
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Unified [`ExtentRootVisitor`] tracing 100% of live `SlabPort` [`ExtentPtr`]s owned by
/// `TableEngine` (base rows, Auto-RAG records, cold vector/sparse manifests, and branch overlays).
pub struct TableExtentRootVisitor {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
}

impl TableExtentRootVisitor {
    pub fn new(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self { store, slab }
    }
}

impl ExtentRootVisitor for TableExtentRootVisitor {
    fn domain(&self) -> ExtentRootDomain {
        ExtentRootDomain::Table
    }

    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()> {
        if store_id.is_some_and(|wanted| self.store.id() != wanted) {
            return Ok(());
        }
        let snap = self.store.snapshot()?;
        visit_table_snapshot_extents(&snap, self.slab.as_ref(), sink)
    }
}

/// Trace all live `TableEngine` & `Auto-RAG` `SlabPort` [`ExtentPtr`]s directly from `snap`.
pub fn visit_table_snapshot_extents(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    // 1. Live `\x82tbl/` entries (spilled rows, vector/sparse blobs, and cold manifests).
    scan_snapshot_prefix(snap, TABLE_KEY_PREFIX, None, true, |key, val| {
        emit_table_value_extents(key, val, slab, sink)?;
        Ok(true)
    })?;

    // 2. Live Auto-RAG slab-spilled index and DLQ entries.
    for prefix in [AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        scan_snapshot_prefix(snap, prefix, None, true, |_, val| {
            emit_tagged_slab_ptrs(val, sink)?;
            Ok(true)
        })?;
    }

    // 3. Branch overlays (`\x82br/`), base history (`\x82branch_hist/`), and overlay history (`\x82branch_ohist/`).
    scan_snapshot_prefix(snap, bkeys::OVERLAY, None, true, |key, val| {
        if let Ok((_, uk)) = bkeys::decode_branch_overlay_key(key)
            && is_table_or_rag_key(uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            emit_table_value_extents(uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    for sub in [TABLE_KEY_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        let mut pfx = Vec::with_capacity(bkeys::HIST.len() + sub.len());
        pfx.extend_from_slice(bkeys::HIST);
        pfx.extend_from_slice(sub);
        scan_snapshot_prefix(snap, &pfx, None, true, |key, val| {
            if let Ok((uk, _)) = bkeys::decode_branch_hist_key(key)
                && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
            {
                emit_table_value_extents(uk, raw, slab, sink)?;
            }
            Ok(true)
        })?;
    }

    scan_snapshot_prefix(snap, bkeys::OHIST, None, true, |key, val| {
        if let Ok((_, uk, _)) = bkeys::decode_branch_ohist_key(key)
            && is_table_or_rag_key(uk)
            && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(val)?
        {
            emit_table_value_extents(uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    Ok(())
}

fn is_table_or_rag_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
}

fn emit_tagged_slab_ptrs(raw: &[u8], sink: &mut dyn ExtentRootSink) -> Result<()> {
    if matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
    ) && let Ok(ptrs) = decode_slab_row_ptrs(raw)
    {
        for ptr in ptrs {
            emit_table_ptr(sink, ptr)?;
        }
    }
    Ok(())
}

fn emit_table_value_extents(
    user_key: &[u8],
    raw: &[u8],
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    if row_is_expired(raw) && is_row_key(user_key) {
        for ptr in decode_slab_row_ptrs(raw)? {
            emit_table_ptr(sink, ptr)?;
        }
        return Ok(());
    }
    emit_tagged_slab_ptrs(raw, sink)?;

    // Also inspect cold vector/sparse manifests (inline or slab-spilled).
    if raw.starts_with(Magic::TableColdVectorManifest.as_bytes()) {
        emit_cold_vector_manifest(raw, sink)?;
    } else if raw.starts_with(Magic::TableColdSparse.as_bytes()) {
        emit_cold_sparse_manifest(raw, sink)?;
    } else if matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
    ) && let Ok(decoded) = decode_raw_or_slab(slab, raw)
    {
        if decoded.starts_with(Magic::TableColdVectorManifest.as_bytes()) {
            emit_cold_vector_manifest(&decoded, sink)?;
        } else if decoded.starts_with(Magic::TableColdSparse.as_bytes()) {
            emit_cold_sparse_manifest(&decoded, sink)?;
        }
    }
    Ok(())
}

fn emit_cold_vector_manifest(bytes: &[u8], sink: &mut dyn ExtentRootSink) -> Result<()> {
    let manifest = ColdVectorManifest::decode(bytes)?;
    for entry in manifest.lists.values() {
        emit_table_ptr(sink, entry.posting_ptr)?;
        for &raw_ptr in &entry.raw_ptrs {
            emit_table_ptr(sink, raw_ptr)?;
        }
    }
    Ok(())
}

fn emit_cold_sparse_manifest(bytes: &[u8], sink: &mut dyn ExtentRootSink) -> Result<()> {
    let manifest = ColdSparseManifest::decode(bytes)?;
    for &ptr in manifest.buckets.values() {
        emit_table_ptr(sink, ptr)?;
    }
    Ok(())
}

fn emit_table_ptr(sink: &mut dyn ExtentRootSink, ptr: ExtentPtr) -> Result<()> {
    sink.visit_extent(TracedExtentRoot {
        domain: ExtentRootDomain::Table,
        ptr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{TableEngine, codec::SLAB_SPILL_THRESHOLD_BYTES};
    use bytes::Bytes;
    use contracts::{
        slab::{Codec, CompactReport, ContentId, SlabId, StagedExtents},
        table::{
            AttributeType, AttributeValue, KeyAttribute, KeySchema, ProvisionedThroughput,
            PutItemReq, ReturnValues, TableId, TableOwnership, TablePort, TableSchema,
        },
    };
    use model::cdc::Sketch;
    use parking_lot::Mutex;
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::Read,
    };
    use volume::{Limits, device::Group};

    #[derive(Default)]
    struct CountingSlab {
        live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
        next_off: Mutex<u32>,
    }

    impl CountingSlab {
        fn live_refs(&self) -> usize {
            self.live.lock().values().map(|(_, rc)| *rc).sum()
        }
        fn live_offsets(&self) -> BTreeSet<u32> {
            self.live.lock().keys().copied().collect()
        }
    }

    impl SlabPort for CountingSlab {
        fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
            let mut off = self.next_off.lock();
            let cur = *off;
            *off = cur.saturating_add(raw.len() as u32 + 32);
            self.live
                .lock()
                .insert(cur, (Bytes::copy_from_slice(raw), 1));
            Ok(ExtentPtr {
                content_id: ContentId::from_bytes(raw),
                slab_id: SlabId(9),
                byte_offset: cur,
                stored_len: raw.len() as u32,
                raw_len: raw.len() as u32,
                codec: Codec::Raw,
                delta_base: None,
            })
        }
        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            chunks.iter().map(|(raw, _)| self.put(raw)).collect()
        }
        fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            Ok(Vec::new())
        }
        fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
            Ok(vec![self.put(raw)?])
        }
        fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            if let Some((_, rc)) = self.live.lock().get_mut(&ptr.byte_offset) {
                *rc += 1;
            }
            Ok(*ptr)
        }
        fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
            self.live
                .lock()
                .get(&ptr.byte_offset)
                .map(|(b, _)| b.clone())
                .ok_or(model::Error::NotFound)
        }
        fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            ptrs.iter().map(|p| self.get(p)).collect()
        }
        fn release(&self, ptr: &ExtentPtr) -> Result<()> {
            let mut map = self.live.lock();
            if let Some((_, rc)) = map.get_mut(&ptr.byte_offset) {
                *rc = rc.saturating_sub(1);
                if *rc == 0 {
                    map.remove(&ptr.byte_offset);
                }
            }
            Ok(())
        }
        fn compact(&self) -> Result<CompactReport> {
            Ok(CompactReport::default())
        }
    }

    #[test]
    fn table_extent_root_visitor_traces_spilled_rows_and_staged_extents_rollback_leaks_zero() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("tbl-gc.img");
        let store = Arc::new(
            Store::new(
                Group::create_image(&img, 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let slab = Arc::new(CountingSlab::default());
        let engine = TableEngine::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);

        let schema = TableSchema {
            id: TableId(1),
            name: "docs".into(),
            ownership: TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        };
        engine.create_table(&schema).unwrap();

        // 1. Put a spilled row (> SLAB_SPILL_THRESHOLD_BYTES) and verify `TableExtentRootVisitor` traces it.
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("big-1".into()));
        item.insert(
            "blob".into(),
            AttributeValue::S("A".repeat(SLAB_SPILL_THRESHOLD_BYTES + 4096)),
        );
        engine
            .put_item(&PutItemReq {
                table_id: TableId(1),
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        assert!(slab.live_refs() >= 1);

        let visitor =
            TableExtentRootVisitor::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);
        assert_eq!(visitor.domain(), ExtentRootDomain::Table);
        let mut traced = BTreeSet::new();
        visitor
            .visit_extent_roots(Some(store.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Table);
                traced.insert(root.ptr.byte_offset);
                Ok(())
            })
            .unwrap();
        assert_eq!(traced, slab.live_offsets());

        // 2. Dropping an armed `StagedExtents` without `disarm_after_kv_commit` leaks 0 extents.
        let before = slab.live_refs();
        {
            let mut staged = StagedExtents::new(Arc::clone(&slab) as Arc<dyn SlabPort>);
            let ptr = slab.put(b"staged-uncommitted-payload").unwrap();
            staged.track(ptr);
            assert_eq!(slab.live_refs(), before + 1);
        }
        assert_eq!(slab.live_refs(), before);
    }

    fn insert_index_roots(store: &Store, slab: &CountingSlab, range: std::ops::Range<usize>) {
        let rows: Vec<_> = range
            .map(|i| {
                let key = [AUTO_RAG_IDX_PREFIX, &i.to_be_bytes()].concat();
                let ptr = slab.put(&i.to_be_bytes()).unwrap();
                let mut value = vec![ROW_TAG_SLAB];
                ptr.encode_into(&mut value).unwrap();
                (key, value)
            })
            .collect();
        let ops: Vec<_> = rows.iter().map(|(k, v)| volume::KvOp::Put(k, v)).collect();
        store
            .commit_kv_ops(&ops, std::time::Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn snapshot_roots_visit_exact_and_partial_pages_once_and_stop_on_sink_error() {
        use volume::tree::MAX_SCAN;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("pages.img"), 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap();
        let slab = CountingSlab::default();
        let mut start = 0;
        for end in [0, MAX_SCAN, 2 * MAX_SCAN, 2 * MAX_SCAN + 1] {
            if start < end {
                insert_index_roots(&store, &slab, start..end);
            }
            let mut offsets = Vec::new();
            visit_table_snapshot_extents(
                &store.snapshot().unwrap(),
                &slab,
                &mut |root: TracedExtentRoot| {
                    offsets.push(root.ptr.byte_offset);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(offsets, slab.live_offsets().into_iter().collect::<Vec<_>>());
            start = end;
        }

        let mut visits = 0;
        let result = visit_table_snapshot_extents(
            &store.snapshot().unwrap(),
            &slab,
            &mut |_: TracedExtentRoot| {
                visits += 1;
                if visits == MAX_SCAN + 1 {
                    return Err(model::Error::corruption("sink stopped"));
                }
                Ok(())
            },
        );
        assert!(matches!(result, Err(model::Error::Corruption(msg)) if msg == "sink stopped"));
        assert_eq!(visits, MAX_SCAN + 1);
    }

    #[test]
    fn snapshot_roots_propagate_scan_budget_failure_before_emission() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_result_bytes: 1024,
            ..Limits::default()
        };
        let store = Store::new(
            Group::create_image(dir.path().join("budget.img"), 32 << 20).unwrap(),
            limits,
        )
        .unwrap();
        let slab = CountingSlab::default();
        insert_index_roots(&store, &slab, 0..volume::tree::MAX_SCAN);
        let result = visit_table_snapshot_extents(
            &store.snapshot().unwrap(),
            &slab,
            &mut |_: TracedExtentRoot| panic!("failed scan emitted a root"),
        );
        assert!(matches!(result, Err(model::Error::ResourceExhausted(_))));
    }
}
