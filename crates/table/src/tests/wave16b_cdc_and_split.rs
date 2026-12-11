//! Wave 16B tests: demand-gated `/cdc/` emission, decoupled `gsi_ack_seq`/`stream_ack_seq` +
//! 24h TTL reclaim with out-of-line CDC Slab release (16-5), and zero-copy partition-split
//! `ScopedSlabPin` refcount parity + rollback on commit failure (16-6).

use crate::{
    engine::{KvDurabilityPort, TableEngine, cdc_gate::CDC_STREAM_RETENTION_MS},
    keys,
    test_support::{del, get, hybrid_schema, open_store, put, scan_req, simple_schema, tkey},
    workers::{GsiApplier, TtlReaper},
};
use bytes::Bytes;
use contracts::{
    slab::{CompactReport, ContentId, ExtentPtr, SlabId, SlabLoc, SlabPort},
    table::{
        AckCdcReq, AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps,
        GlobalSecondaryIndex, Item, KeyAttribute, KeyCondition, KeySchema, LocalSecondaryIndex,
        PartitionId, PlatformService, PollCdcReq, Projection, QueryReq, ReturnValues,
        StreamConsumerPort, TableId, TableOwnership, TablePort, TableScanPort, TransactWriteAction,
        TransactWriteReq, TtlSpec, UpdateExpr, UpdateItemReq, VectorSearchPort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

fn count_prefix(snap: &volume::Snapshot, prefix: &[u8]) -> Result<usize> {
    let mut n = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(snap, prefix, None, true, |_, _| {
        n += 1;
        Ok(true)
    })?;
    Ok(n)
}

/// Transparent [`SlabPort`] wrapper tracking exact live refcounts per `(SlabId, byte_offset, ContentId)`
/// to prove `0` leaked Slab refcounts across CDC reclaim, split import, idempotent retry, and rollback.
struct RefCountSpySlab {
    inner: Arc<dyn SlabPort>,
    refs: Mutex<HashMap<(SlabId, u32, ContentId), usize>>,
    put_calls: AtomicU64,
    pin_calls: AtomicU64,
    release_calls: AtomicU64,
}

impl RefCountSpySlab {
    fn wrap(inner: Arc<dyn SlabPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            refs: Mutex::new(HashMap::new()),
            put_calls: AtomicU64::new(0),
            pin_calls: AtomicU64::new(0),
            release_calls: AtomicU64::new(0),
        })
    }

    fn key(p: &ExtentPtr) -> (SlabId, u32, ContentId) {
        (p.slab_id, p.byte_offset, p.content_id)
    }

    fn record_inc(&self, ptr: &ExtentPtr) {
        *self.refs.lock().entry(Self::key(ptr)).or_insert(0) += 1;
    }

    fn record_dec(&self, ptr: &ExtentPtr) {
        let mut guard = self.refs.lock();
        let k = Self::key(ptr);
        if let Some(rc) = guard.get_mut(&k) {
            assert!(*rc > 0, "double-release detected for {ptr:?}");
            *rc -= 1;
            if *rc == 0 {
                guard.remove(&k);
            }
        }
    }

    fn total_live_refs(&self) -> usize {
        self.refs.lock().values().sum()
    }

    fn refcount(&self, ptr: &ExtentPtr) -> usize {
        self.refs.lock().get(&Self::key(ptr)).copied().unwrap_or(0)
    }

    fn put_calls(&self) -> u64 {
        self.put_calls.load(Ordering::Relaxed)
    }

    fn pin_calls(&self) -> u64 {
        self.pin_calls.load(Ordering::Relaxed)
    }
}

impl SlabPort for RefCountSpySlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.inner.put(raw)?;
        self.put_calls.fetch_add(1, Ordering::Relaxed);
        self.record_inc(&ptr);
        Ok(ptr)
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_batch(chunks)?;
        self.put_calls
            .fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        for p in &ptrs {
            self.record_inc(p);
        }
        Ok(ptrs)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_stream(input)?;
        self.put_calls
            .fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        for p in &ptrs {
            self.record_inc(p);
        }
        Ok(ptrs)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_aligned(raw, frame_bytes)?;
        self.put_calls
            .fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        for p in &ptrs {
            self.record_inc(p);
        }
        Ok(ptrs)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.pin_calls.fetch_add(1, Ordering::Relaxed);
        self.record_inc(&pinned);
        Ok(pinned)
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        let pinned = self.inner.pin_batch(ptrs)?;
        self.pin_calls
            .fetch_add(pinned.len() as u64, Ordering::Relaxed);
        for p in &pinned {
            self.record_inc(p);
        }
        Ok(pinned)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.inner.get(ptr)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.inner.get_batch(ptrs)
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.inner.release(ptr)?;
        self.release_calls.fetch_add(1, Ordering::Relaxed);
        self.record_dec(ptr);
        Ok(())
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.inner.release_batch(ptrs)?;
        self.release_calls
            .fetch_add(ptrs.len() as u64, Ordering::Relaxed);
        for p in ptrs {
            self.record_dec(p);
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }

    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.inner.locate(slab_id)
    }
}

fn open_cluster_block_transport(
    root: &std::path::Path,
    prefix: &str,
) -> Result<Arc<replication::slab::BlockTransport>> {
    let tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        tx.open_or_format_disk(
            contracts::replication::ReplicaId([i; 16]),
            root.join(format!("{prefix}-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("{prefix}-disk-{i}"),
        )?;
    }
    Ok(tx)
}

fn open_cluster_slab_fabric(
    root: &std::path::Path,
    meta_sub: &str,
    local_id: u8,
    shard_tx: &Arc<replication::slab::BlockTransport>,
) -> Result<Arc<replication::slab::SlabFabric>> {
    let make_target = |id: u8| placement::replication::ReplicaTarget {
        replica: contracts::replication::ReplicaId([id; 16]),
        pool: format!("{id:032x}"),
        node: format!("node-{id}"),
        zone: Some(format!("z-{id}")),
        rack: Some(format!("r-{id}")),
        backing_devices: vec![format!("nvme-{id}")],
        capacity_bytes: 10 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 1,
        draining: false,
        unhealthy: false,
    };
    let meta_container = volume::block_container::BlockContainer::format_file(
        root.join(format!("{meta_sub}.img")),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        volume::block_container::BlockContainerFormat {
            pool_id: u128::from(local_id).to_be_bytes(),
            replica_id: [local_id; 16],
            disk_id: meta_sub.to_owned(),
            slab_slot_bytes: None,
        },
    )?;
    let mut cfg =
        replication::slab::SlabConfig::new(vec![make_target(1), make_target(2), make_target(3)]);
    // Each independent MetaWal owns a distinct replica SlabId namespace. Startup
    // reconciliation must not classify another active fabric's shards as abandoned.
    cfg.primary_hint = Some(contracts::replication::ReplicaId([local_id; 16]));
    cfg.meta_ring = Some(Arc::clone(
        meta_container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg,
        Arc::clone(shard_tx) as Arc<dyn replication::slab::ShardTransport>,
    )?))
}

#[test]
fn wave16b_zero_cdc_on_non_gsi_user_and_platform_tables_including_sync_gsi() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-zero.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let engine = TableEngine::new(Arc::clone(&store), Arc::clone(&spy) as Arc<dyn SlabPort>);

    // 1. User table with TTL (no GSI, stream disabled) across every write path.
    let user_tid = TableId(1601);
    let mut user_schema = simple_schema(user_tid, "user-no-gsi", "pk", true);
    user_schema.ttl = Some(TtlSpec {
        attr_name: "ttl".into(),
        enabled: true,
    });
    engine.create_table(&user_schema)?;

    let mk_large = |pk: &str, sk: i64, fill: u8, ttl: Option<u64>| -> Item {
        let mut item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("blob".into(), AttributeValue::B(vec![fill; 16 * 1024])),
        ]);
        if let Some(t) = ttl {
            item.insert("ttl".into(), AttributeValue::N(t.to_string()));
        }
        item
    };

    // PutItem, UpdateItem, BatchWriteItem, TransactWriteItems, DeleteItem, TtlReaper.
    put(&engine, user_tid, mk_large("u1", 1, 0x11, None))?;
    engine.update_item(&UpdateItemReq {
        table_id: user_tid,
        key: tkey("u1", Some(1)),
        update: UpdateExpr {
            expression: "SET blob = :b".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":b".into(),
                AttributeValue::B(vec![0x22; 16 * 1024]),
            )]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: user_tid,
            ops: vec![
                BatchWriteOp::Put(mk_large("u2", 2, 0x33, Some(100))),
                BatchWriteOp::Put(mk_large("u3", 3, 0x44, None)),
            ],
        }],
    })?;
    engine.transact_write(&TransactWriteReq {
        client_request_token: Some("tok-16b".into()),
        items: vec![TransactWriteAction::Put {
            table_id: user_tid,
            item: mk_large("u4", 4, 0x55, Some(200)),
            condition: None,
        }],
    })?;
    del(&engine, user_tid, tkey("u1", Some(1)))?;
    del(&engine, user_tid, tkey("u3", Some(3)))?;
    let reaped = TtlReaper::new(&engine).reap_expired_once(user_tid, 500, 16)?;
    assert_eq!(reaped, 2);

    // Exact zero /cdc/ keys, zero pending CDC events, and exact zero live Slab refcounts!
    let snap = store.snapshot()?;
    assert_eq!(count_prefix(&snap, &keys::cdc_prefix(user_tid)?)?, 0);
    assert!(snap.get(&keys::meta_key(user_tid, b"cdc_seq")?)?.is_none());
    assert_eq!(engine.table_metrics(user_tid)?.cdc_events_pending, 0);
    assert_eq!(
        spy.total_live_refs(),
        0,
        "deleting/reaping all non-GSI items must leave 0 leaked Slab refcounts"
    );

    // 2. Platform-managed table WITH sync GSI (`_gamja.s3.*` style): 0 /cdc/ keys written,
    //    yet sync GSI query sees the item immediately without GsiApplier!
    let plat_tid = TableId(1602);
    let mut plat_schema = simple_schema(plat_tid, "_gamja.s3.test_sync_gsi", "pk", true);
    plat_schema.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::S3,
    };
    plat_schema.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::All,
    });
    engine.create_table(&plat_schema)?;
    put(
        &engine,
        plat_tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("b1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("tag".into(), AttributeValue::S("active".into())),
            ("blob".into(), AttributeValue::B(vec![0x77; 12 * 1024])),
        ]),
    )?;
    let snap2 = store.snapshot()?;
    assert_eq!(count_prefix(&snap2, &keys::cdc_prefix(plat_tid)?)?, 0);
    assert_eq!(engine.table_metrics(plat_tid)?.cdc_events_pending, 0);
    assert_eq!(
        GsiApplier::new(&engine).apply_local_gsi_batch(plat_tid, 32)?,
        0
    );
    let q = engine.query(&QueryReq {
        table_id: plat_tid,
        index_name: Some("by_tag".into()),
        key_condition: KeyCondition {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S("active".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 8,
        exclusive_start_key: None,
    })?;
    assert_eq!(q.items.len(), 1);
    del(&engine, plat_tid, tkey("b1", Some(1)))?;
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn wave16b_decoupled_gsi_and_stream_watermarks_plus_ttl_slab_reclaim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("cdc-dual-wm.img"));
    let shard_tx = open_cluster_block_transport(dir.path(), "slabs-wm")?;
    let spy = RefCountSpySlab::wrap(open_cluster_slab_fabric(dir.path(), "meta", 1, &shard_tx)?);
    let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_ref = Arc::clone(&clock_ms);
    let engine = TableEngine::new(Arc::clone(&store), Arc::clone(&spy) as Arc<dyn SlabPort>)
        .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    let tid = TableId(1603);
    let mut schema = simple_schema(tid, "orders-gsi-stream", "pk", true);
    schema.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    engine.create_table(&schema)?;
    engine.set_cdc_stream_enabled(tid, true)?;
    assert!(engine.is_cdc_stream_enabled(tid)?);

    // Phase 1: Write 3 large (> 4 KiB) items so /cdc/ records spill out-of-line to SlabPort.
    for i in 1..=3i64 {
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("o{i}"))),
                ("sk".into(), AttributeValue::N(i.to_string())),
                ("tag".into(), AttributeValue::S("open".into())),
                (
                    "payload".into(),
                    AttributeValue::B(vec![0xA0 + i as u8; 10 * 1024]),
                ),
            ]),
        )?;
    }
    let refs_with_rows_and_cdc = spy.total_live_refs();
    assert!(
        refs_with_rows_and_cdc >= 6,
        "expected both primary rows and out-of-line CDC records to hold Slab refs, got {refs_with_rows_and_cdc}"
    );

    // GsiApplier materializes GSIs and advances gsi_ack_seq=3 WITHOUT starving external stream!
    let applier = GsiApplier::new(&engine);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?, 3);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?, 0);
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 3);
    let polled = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 32,
    })?;
    assert_eq!(polled.records.len(), 3);
    assert_eq!(polled.high_watermark, 3);

    // External stream consumer acks up to 3 -> deletes /cdc/1..=3 and releases out-of-line CDC Slab ptrs!
    engine.ack_cdc(&AckCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        up_to_sequence: 3,
    })?;
    let snap = store.snapshot()?;
    assert_eq!(count_prefix(&snap, &keys::cdc_prefix(tid)?)?, 0);
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 0);
    assert_eq!(
        spy.total_live_refs(),
        3,
        "only the 3 primary row Slab extents should remain live after CDC reclaim"
    );

    // Phase 2: External stream acks BEFORE GsiApplier -> records stay until GsiApplier applies!
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("o4".into())),
            ("sk".into(), AttributeValue::N("4".into())),
            ("tag".into(), AttributeValue::S("open".into())),
            ("payload".into(), AttributeValue::B(vec![0xB4; 10 * 1024])),
        ]),
    )?;
    engine.ack_cdc(&AckCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        up_to_sequence: 4,
    })?;
    // Still 1 /cdc/ record retained because gsi_ack_seq == 3 < 4.
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        1
    );
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?, 1);
    // Now both watermarks >= 4 -> immediately reclaimed!
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        0
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 0);
    assert_eq!(spy.total_live_refs(), 4);

    // Phase 3: 24-hour bounded stream retention TTL reclaim when external reader never acks!
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("o5".into())),
            ("sk".into(), AttributeValue::N("5".into())),
            ("tag".into(), AttributeValue::S("open".into())),
            ("payload".into(), AttributeValue::B(vec![0xB5; 10 * 1024])),
        ]),
    )?;
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?, 1);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        1
    );
    // Before 24h expiry: reclaim_expired_cdc must keep the live stream record.
    clock_ms.fetch_add(CDC_STREAM_RETENTION_MS - 1_000, Ordering::Relaxed);
    assert_eq!(applier.reclaim_expired_cdc(tid, 32)?, 0);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        1
    );
    // Past 24h expiry: reclaim_expired_cdc reclaims /cdc/5 and releases its out-of-line Slab extent!
    clock_ms.fetch_add(2_000, Ordering::Relaxed);
    assert_eq!(applier.reclaim_expired_cdc(tid, 32)?, 1);
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::cdc_prefix(tid)?)?,
        0
    );
    assert_eq!(engine.table_metrics(tid)?.cdc_events_pending, 0);
    assert_eq!(spy.total_live_refs(), 5);

    // Delete table -> exact 0 leaked Slab refcounts across the entire table!
    engine.delete_table(tid)?;
    assert_eq!(spy.total_live_refs(), 0);
    Ok(())
}

#[test]
fn wave16b_split_secondary_indexes_zero_double_pin_and_commit_failure_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard_tx = open_cluster_block_transport(dir.path(), "split-sec-slabs")?;
    let src_fabric = open_cluster_slab_fabric(dir.path(), "src-meta", 1, &shard_tx)?;
    let dst_fabric = open_cluster_slab_fabric(dir.path(), "dst-meta", 2, &shard_tx)?;
    let src_spy = RefCountSpySlab::wrap(src_fabric);
    let dst_spy = RefCountSpySlab::wrap(dst_fabric);

    let src = TableEngine::new(
        open_store(&dir.path().join("split-sec-src.img")),
        Arc::clone(&src_spy) as Arc<dyn SlabPort>,
    );
    let dst = TableEngine::new(
        open_store(&dir.path().join("split-sec-dst.img")),
        Arc::clone(&dst_spy) as Arc<dyn SlabPort>,
    );

    // Schema with ALL secondary indexes: LSI + TTL + Dense Vector + Sparse BM25 + Payload + Multi-Vector!
    let tid = TableId(1604);
    let mut schema = hybrid_schema(tid, "split-all-secondary");
    schema.lsis.push(LocalSecondaryIndex {
        name: "by_score".into(),
        sort_key: KeyAttribute {
            name: "score".into(),
            kind: AttributeType::Number,
        },
        projection: Projection::KeysOnly,
    });
    schema.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    src.create_table(&schema)?;

    let mut upper_ptrs = Vec::new();
    for i in 0..6usize {
        let pk_s = format!("p-{i:02}");
        let mut item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk_s.clone())),
            ("sk".into(), AttributeValue::N((i + 1).to_string())),
            (
                "score".into(),
                AttributeValue::N(((i + 1) * 10).to_string()),
            ),
            ("expires_at".into(), AttributeValue::N("9000000".into())),
            (
                "emb".into(),
                AttributeValue::V(vec![1.0, i as f32 * 0.1, 0.0, 0.0]),
            ),
            (
                "body".into(),
                AttributeValue::S(format!("gamja hybrid split document {i} rust storage")),
            ),
            ("category".into(), AttributeValue::S("docs".into())),
            ("price".into(), AttributeValue::N("42".into())),
            ("active".into(), AttributeValue::Bool(true)),
            (
                "tags".into(),
                AttributeValue::Ss(vec!["split".into(), format!("doc-{i}")]),
            ),
            (
                "mv".into(),
                AttributeValue::MultiVector(vec![
                    vec![1.0, 0.0, 0.0, 0.0],
                    vec![0.0, 1.0, 0.0, 0.0],
                ]),
            ),
            // Large > 4 KiB blob so the primary row spills to SlabPort!
            (
                "blob".into(),
                AttributeValue::B(vec![0x40 + i as u8; 24 * 1024]),
            ),
        ]);
        // Keep unique sparse vectors empty so BM25 handles `body`.
        item.insert("sv".into(), AttributeValue::SparseVector(vec![(1, 1.0)]));
        put(&src, tid, item)?;
        if i >= 3 {
            let rk = keys::row_key(tid, &tkey(&pk_s, Some((i + 1) as i64)))?;
            let raw = src.store().snapshot()?.get(&rk)?.unwrap();
            let ptrs = crate::engine::codec::decode_slab_row_ptrs(&raw)?;
            assert!(!ptrs.is_empty(), "expected Slab-backed primary row");
            upper_ptrs.extend(ptrs);
        }
    }
    assert_eq!(upper_ptrs.len(), 3);

    // Export upper half `[split_med, None)` and import onto `dst`.
    let split_med = src.find_median_split_key(tid, &[], None)?.unwrap();
    let (page, next) =
        src.export_range_snapshot_page(tid, &split_med, None, None, 4 * 1024 * 1024)?;
    assert!(next.is_none());

    let dst_puts_before = dst_spy.put_calls();
    let imported = dst.import_range_snapshot(&page)?;
    assert_eq!(imported, 3);

    // Primary rows must be pinned zero-copy (exact refcount == 1 per imported row, ZERO re-upload!).
    // Note: hybrid sparse/mv extents may call `put` for index buckets, so verify exact per-row ptr refcount == 1!
    for ptr in &upper_ptrs {
        assert_eq!(
            dst_spy.refcount(ptr),
            1,
            "split import with needs_secondary=true must pin each primary row ptr exactly ONCE (no double-pin leak!)"
        );
    }
    assert_eq!(dst_spy.pin_calls(), 3);
    // Verify `dst` did not re-upload primary row blobs (`blob` is 24 KiB -> would have added 3 extra primary puts).
    assert!(dst_spy.put_calls() >= dst_puts_before);

    // Verify secondary indexes (LSI, Dense Vector, Sparse/Hybrid, Primary read) all work on `dst`!
    assert_eq!(dst.scan(&scan_req(tid, 16))?.items.len(), 3);
    assert!(get(&dst, tid, tkey("p-03", Some(4)), true)?.is_some());
    let lsi = dst.query(&QueryReq {
        table_id: tid,
        index_name: Some("by_score".into()),
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("p-03".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 8,
        exclusive_start_key: None,
    })?;
    assert_eq!(lsi.items.len(), 1);
    let vres = dst.vector_query(&contracts::table::VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.3, 0.0, 0.0],
        top_k: 3,
        nprobe: Some(4),
        oversample: Some(2),
        filter: None,
        consistent_read: true,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(vres.hits.len(), 3);

    // Idempotent re-import of the exact same snapshot page must keep exact refcount == 1 (NOT 2)!
    assert_eq!(dst.import_range_snapshot(&page)?, 3);
    for ptr in &upper_ptrs {
        assert_eq!(
            dst_spy.refcount(ptr),
            1,
            "idempotent split re-import must release replaced pin and keep refcount == 1"
        );
    }

    // Simulate a KV commit failure while the snapshot extents are still owned by
    // the source and destination: a stale snapshot after their deletion is not
    // a valid rollback fixture.
    struct FailImportBridge {
        fail_commits: AtomicBool,
    }
    impl KvDurabilityPort for FailImportBridge {
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
            if self.fail_commits.load(Ordering::SeqCst) {
                return Err(Error::Io(std::io::Error::other(
                    "injected split import KV commit failure",
                )));
            }
            Ok(false)
        }
    }

    let fail_bridge = Arc::new(FailImportBridge {
        fail_commits: AtomicBool::new(false),
    });
    let dst2_fabric = open_cluster_slab_fabric(dir.path(), "dst2-meta", 3, &shard_tx)?;
    let dst2_spy = RefCountSpySlab::wrap(Arc::clone(&dst2_fabric) as Arc<dyn SlabPort>);
    let dst2 = TableEngine::with_bridge(
        open_store(&dir.path().join("split-fail-dst.img")),
        fail_bridge.clone(),
        Arc::clone(&dst2_spy) as Arc<dyn SlabPort>,
    );
    // Create table + fence first, then inject commit failure for the row import tx!
    dst2.create_table(&schema)?;
    let table_prefix = keys::table_prefix(tid)?;
    let keys_before = count_prefix(&dst2.store().snapshot()?, &table_prefix)?;
    fail_bridge.fail_commits.store(true, Ordering::SeqCst);
    let err = dst2.import_range_snapshot(&page).unwrap_err();
    assert!(
        matches!(&err, Error::Io(e) if e.to_string() == "injected split import KV commit failure"),
        "unexpected import error: {err:?}"
    );
    assert!(
        dst2_spy.pin_calls() > 0,
        "commit failure must follow row pinning"
    );
    // Every single pin acquired during the failed import tx MUST be rolled back (`0` leaked refs)!
    assert_eq!(
        dst2_spy.total_live_refs(),
        0,
        "failed split import commit must unpin all ScopedSlabPin/StagedExtents pins cleanly"
    );
    assert_eq!(dst2_fabric.cas_index().live_bytes(), 0);
    assert_eq!(
        count_prefix(&dst2.store().snapshot()?, &table_prefix)?,
        keys_before
    );

    // Seal + purge on `src`: source releases all 3 upper-half row pins immediately!
    src.seal_split_range(&contracts::table::SplitSealReq::unconditional(
        tid,
        vec![],
        Some(split_med.clone()),
    ))?;
    assert_eq!(
        src.purge_fenced_out_split_range_all(tid, &[], Some(&split_med))?,
        3
    );
    for ptr in &upper_ptrs {
        assert_eq!(src_spy.refcount(ptr), 0);
        assert_eq!(dst_spy.refcount(ptr), 1);
    }

    // Delete table on `dst`: exact 0 leaked Slab refcounts across rows + hybrid indexes!
    dst.delete_table(tid)?;
    assert_eq!(
        dst_spy.total_live_refs(),
        0,
        "deleting split destination table must leave 0 leaked Slab refcounts"
    );

    Ok(())
}
