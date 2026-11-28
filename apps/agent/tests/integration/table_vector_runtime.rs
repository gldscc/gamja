//! Integration tests for `gamja-agent` Table & Vector runtime:
//! - Durable `:7000` `TableClient` CRUD, queries, scans, 2PC, hybrid vector ANN + compaction,
//!   CDC polling/ack, `:9090` `gamja_table_*` / `gamja_vector_*` metrics, and restart durability.
//! - Phase 7C `TaskSupervisor` background workers (`TtlReaper`, `SpfreshMaintainer`, `GsiApplier`)
//!   with clean cooperative LIFO shutdown.
//! - Tier 1 `pool::approval::Runtime` durability bridge (`ConsistentRead` `ReadFence`, stale-term
//!   step-down, and follower write/consistent-read fencing).
//! - `:7000` `TableSplitPort` online partition split range transfer & out-of-range write fencing.

use contracts::{
    replication::{
        AuthorityTerm, ErasureScheme, QuorumReplica, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        ShardKey, ShardMeta, ShardStore,
    },
    table::{
        AckCdcReq, AttributeType, AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp,
        BatchWriteReq, BatchWriteTableOps, CompactVectorsReq, ConditionExpr, DistanceMetric,
        GetItemReq, GlobalSecondaryIndex, Item, KeyAttribute, KeyCondition, KeyScalar, KeySchema,
        LocalSecondaryIndex, PartitionId, PollCdcReq, Projection, ProvisionedThroughput,
        PutItemReq, QuantizationKind, QueryReq, ReturnValues, ScanReq, StreamConsumerPort, TableId,
        TableKey, TablePort, TableSchema, TableStreamRecord, TransactWriteAction, TransactWriteReq,
        TtlSpec, UpdateExpr, UpdateItemReq, VectorIndexSpec, VectorQueryReq, VectorSearchPort,
    },
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{EcSettings, GcSettings, MemoryLimits, StorageSettings},
    table_runtime::{
        GsiRecordSink, PoolColdVectorTier, TableRuntime, TableRuntimeConfig, TableRuntimeMetrics,
    },
};
use model::{Error, Result};
use placement::replication::{MediaClass, ReplicaTarget, TierRole};
use pool::{
    approval::{Owner, Runtime},
    replication::{
        CatchupLog, LocalShardStore, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
        ReplicaApplier,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use table::{
    engine::{
        TableEngine,
        vector_tiering::{ColdVectorManifest, ColdVectorTierPort},
    },
    workers::SpfreshMaintainer,
};
use transport::{
    ClientConfig, ReplicationClient, ServerConfig, TableClient, TableSplitPort,
    TableTelemetryMetrics, TaskSupervisor, start_replication,
};
use volume::Limits;

const AGENT_TOKEN: &str = "gamja-agent-table-vector-runtime-32b";

fn gid(byte: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = byte;
    ReplicaGroupId(b)
}

fn rid(byte: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = byte;
    ReplicaId(b)
}

pub(super) fn free_agent_config(image: &Path, metrics: bool) -> AgentConfig {
    AgentConfig {
        node_id: "table-agent-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image.to_path_buf()],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        heartbeat_interval_ms: 5_000,
        limits: MemoryLimits::default(),
        storage: StorageSettings::default(),
        gc: GcSettings {
            interval_secs: 0,
            ..GcSettings::default()
        },
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 15,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(AGENT_TOKEN.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: false,
        shares_enabled: false,
        buckets: BTreeMap::new(),
        nfs_root: None,
        block: None,
        replication: None,
    }
}

fn test_schema(id: TableId, name: &str, with_gsi: bool) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: vec![LocalSecondaryIndex {
            name: "lsi_score".into(),
            sort_key: KeyAttribute {
                name: "score".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::All,
        }],
        gsis: if with_gsi {
            vec![GlobalSecondaryIndex {
                name: "gsi_tag".into(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "tag".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "sk".into(),
                        kind: AttributeType::Number,
                    }),
                },
                projection: Projection::All,
            }]
        } else {
            Vec::new()
        },
        vector_indexes: vec![VectorIndexSpec {
            name: "vec_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 2,
        }],
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: Some(TtlSpec {
            attr_name: "ttl".into(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

fn make_item(pk: &str, sk: i64, score: i64, tag: &str, emb: [f32; 4], ttl: Option<i64>) -> Item {
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(pk.into()));
    item.insert("sk".into(), AttributeValue::N(sk.to_string()));
    item.insert("score".into(), AttributeValue::N(score.to_string()));
    item.insert("tag".into(), AttributeValue::S(tag.into()));
    item.insert("emb".into(), AttributeValue::V(emb.to_vec()));
    if let Some(t) = ttl {
        item.insert("ttl".into(), AttributeValue::N(t.to_string()));
    }
    item
}

fn scrape_metrics(addr: SocketAddr) -> Result<String> {
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    Ok(raw
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned()))
}

#[test]
fn durable_table_and_vector_rpcs_survive_restart_and_export_metrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("table-agent.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        Limits::default(),
    )?);

    let tid = TableId(901);
    let schema = test_schema(tid, "docs-vector", false);

    // Phase 1: Start AgentNode, register table, exercise `:7000` Table/Vector/CDC RPCs & `:9090`.
    {
        let node = AgentNode::start(free_agent_config(&image, true))?;
        node.table_runtime()
            .expect("table runtime")
            .create_table(&schema)?;

        let rpc_addr = node.rpc_addr();
        let metrics_addr = node.metrics_addr().expect("metrics listener");
        let client = TableClient::with_config(ClientConfig::new(rpc_addr, AGENT_TOKEN))?;

        // PutItem + GetItem (ConsistentRead: true) + UpdateItem + TransactWrite
        client.put_item(&PutItemReq {
            table_id: tid,
            item: make_item("u1", 1, 10, "a", [1.0, 0.0, 0.0, 0.0], None),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let got = client.get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("u1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        })?;
        assert!(got.item.is_some());

        client.update_item(&UpdateItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("u1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            update: UpdateExpr {
                expression: "SET tag = :new_tag".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":new_tag".into(),
                    AttributeValue::S("updated".into()),
                )]),
            },
            condition: Some(ConditionExpr {
                expression: "attribute_exists(pk)".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::AllNew,
        })?;

        client.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(make_item("u1", 2, 20, "b", [0.9, 0.1, 0.0, 0.0], None)),
                    BatchWriteOp::Put(make_item("u2", 3, 30, "c", [0.0, 1.0, 0.0, 0.0], None)),
                ],
            }],
        })?;

        let tx_resp = client.transact_write(&TransactWriteReq {
            client_request_token: Some("tx-agent-1".into()),
            items: vec![TransactWriteAction::Put {
                table_id: tid,
                item: make_item("u3", 4, 40, "d", [0.0, 0.0, 1.0, 0.0], None),
                condition: None,
            }],
        })?;
        assert!(tx_resp.committed_at_ms > 0);

        // Query + Scan + BatchGet
        let q = client.query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("u1".into()))]),
            },
            filter: None,
            projection_expr: None,
            consistent_read: true,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })?;
        assert_eq!(q.items.len(), 2);

        let bget = client.batch_get(&BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![TableKey {
                    pk: KeyScalar::String("u2".into()),
                    sk: Some(KeyScalar::Number("3".into())),
                }],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        })?;
        assert_eq!(bget.tables[0].items.len(), 1);

        let scan = client.scan(&ScanReq {
            table_id: tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            consistent_read: false,
            segment: 0,
            total_segments: 1,
            limit: 16,
            exclusive_start_key: None,
        })?;
        assert_eq!(scan.items.len(), 4);

        // Vector query pre-compaction + compact_vectors + post-compaction query
        let pre = client.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: "vec_idx".into(),
            vector: vec![1.0, 0.0, 0.0, 0.0],
            top_k: 2,
            nprobe: Some(2),
            oversample: Some(2),
            partition_key: None,
            filter: None,
            consistent_read: true,
            include_vector: false,
            include_item: true,
        })?;
        assert_eq!(pre.hits.len(), 2);
        assert_eq!(pre.hits[0].key.pk, KeyScalar::String("u1".into()));

        let compacted = client.compact_vectors(&CompactVectorsReq {
            table_id: tid,
            index_name: "vec_idx".into(),
            partition_id: None,
        })?;
        assert_eq!(compacted.compacted_vectors, 4);
        assert!(compacted.segment_bytes > 0);

        let post = client.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: "vec_idx".into(),
            vector: vec![0.0, 1.0, 0.0, 0.0],
            top_k: 1,
            nprobe: Some(2),
            oversample: Some(2),
            partition_key: None,
            filter: None,
            consistent_read: true,
            include_vector: false,
            include_item: true,
        })?;
        assert_eq!(post.hits.len(), 1);
        assert_eq!(post.hits[0].key.pk, KeyScalar::String("u2".into()));

        // CDC Poll + Ack
        let cdc = client.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 10,
        })?;
        assert!(!cdc.records.is_empty());
        client.ack_cdc(&AckCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            up_to_sequence: cdc.high_watermark,
        })?;

        // `:9090/metrics` exposes gamja_table_* and gamja_vector_* series
        let prom = scrape_metrics(metrics_addr)?;
        assert!(prom.contains("gamja_table_ops_total{op=\"read\"}"));
        assert!(prom.contains("gamja_table_ops_total{op=\"write\"}"));
        assert!(prom.contains("gamja_table_items 4"));
        assert!(prom.contains("gamja_vector_queries_total 2"));
        assert!(prom.contains("gamja_vector_segments 1"));
        assert!(prom.contains("gamja_vector_compacted_delta_vectors_total 4"));
        assert!(prom.contains("gamja_vector_oversample_factor 2"));
        assert!(prom.contains("gamja_vector_nprobe 2"));

        node.shutdown()?;
    }

    // Phase 2: Reopen AgentNode on the same image and verify full durable recovery via `:7000`.
    {
        let node = AgentNode::start(free_agent_config(&image, false))?;
        let client = TableClient::with_config(ClientConfig::new(node.rpc_addr(), AGENT_TOKEN))?;
        let got = client.get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("u1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        })?;
        let item = got.item.expect("persisted item after restart");
        assert_eq!(item.get("tag"), Some(&AttributeValue::S("updated".into())));

        let vq = client.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: "vec_idx".into(),
            vector: vec![0.0, 0.0, 1.0, 0.0],
            top_k: 1,
            nprobe: Some(2),
            oversample: Some(2),
            partition_key: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true,
        })?;
        assert_eq!(vq.hits[0].key.pk, KeyScalar::String("u3".into()));

        node.shutdown()?;
    }

    Ok(())
}

struct RecordingGsiSink {
    records: Mutex<Vec<(TableId, u64)>>,
}

impl GsiRecordSink for RecordingGsiSink {
    fn apply(&self, schema: &TableSchema, record: &TableStreamRecord) -> Result<()> {
        self.records
            .lock()
            .unwrap()
            .push((schema.id, record.sequence));
        Ok(())
    }
}

#[test]
fn task_supervisor_runs_table_workers_and_tears_down_lifo() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("workers.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        Limits::default(),
    )?);

    let owner = Arc::new(Owner::open_for_serving(&[image], None, Limits::default())?);
    let sink = Arc::new(RecordingGsiSink {
        records: Mutex::new(Vec::new()),
    });
    let table_rt = TableRuntime::open_with_gsi_sink(
        owner.raw_store(),
        owner.runtime().clone(),
        TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: gid(1),
            ttl_reap_interval: Duration::from_millis(25),
            ttl_batch_limit: 16,
            vector_compact_interval: Duration::from_millis(25),
            gsi_apply_interval: Duration::from_millis(25),
            gsi_batch_limit: 16,
            auto_rag_poll_interval: Duration::ZERO,
            ..TableRuntimeConfig::default()
        },
        sink.clone(),
    )?;

    let tid = TableId(902);
    let schema = test_schema(tid, "workers-table", true);
    table_rt.create_table(&schema)?;

    // Put 1 expired TTL item + 2 live items with vector embeddings.
    table_rt.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("p1", 1, 10, "expired", [1.0, 0.0, 0.0, 0.0], Some(1)),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    table_rt.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "p2",
            2,
            20,
            "live",
            [0.0, 1.0, 0.0, 0.0],
            Some(i64::MAX / 2),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    table_rt.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("p3", 3, 30, "live", [0.0, 0.0, 1.0, 0.0], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Spawn TtlReaper, SpfreshMaintainer, and GsiApplier onto TaskSupervisor.
    let supervisor = TaskSupervisor::new();
    let teardown_order = Arc::new(Mutex::new(Vec::new()));
    let sentinel_order = teardown_order.clone();
    supervisor.spawn("test-sentinel-first", move |signal| {
        while signal.wait_interval(Duration::from_secs(30)) {}
        sentinel_order.lock().unwrap().push("sentinel");
        Ok(())
    })?;
    table_rt.spawn_workers(&supervisor)?;
    assert_eq!(supervisor.len(), 4);

    // Wait until all 3 table background workers have completed at least one sweep.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = table_rt.metrics_snapshot();
        let gsi_count = sink.records.lock().unwrap().len();
        if snap.ttl_reaped_total >= 1 && snap.vector_segments_total >= 1 && gsi_count >= 3 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for table workers: metrics={snap:?}, gsi_count={gsi_count}"
        );
        thread::sleep(Duration::from_millis(20));
    }

    // Expired item was reaped; live items remain.
    let expired = table_rt.get_item(&GetItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("p1".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
    })?;
    assert!(expired.item.is_none());

    // Shutdown wakes all workers immediately and joins cleanly in LIFO order.
    let started = Instant::now();
    supervisor.shutdown()?;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(supervisor.is_empty());
    assert!(!supervisor.has_failed());
    assert_eq!(*teardown_order.lock().unwrap(), vec!["sentinel"]);

    drop(table_rt);
    owner.runtime().close_admission()?;
    Arc::try_unwrap(owner)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn tier1_durability_bridge_enforces_read_fence_and_follower_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = gid(77);
    let img_p = dir.path().join("primary.img");
    let img_f1 = dir.path().join("follower1.img");
    let img_f2 = dir.path().join("follower2.img");
    for p in [&img_p, &img_f1, &img_f2] {
        drop(pool::Pool::create_image(p, 32 << 20, Limits::default())?);
    }

    let rt_p = Runtime::open(&[img_p], Limits::default())?;
    let rt_f1 = Runtime::open(&[img_f1], Limits::default())?;
    let rt_f2 = Runtime::open(&[img_f2], Limits::default())?;

    let tid = TableId(903);
    let schema = test_schema(tid, "tier1-bridge", false);
    let tbl_p = TableRuntime::open(
        rt_p.pool().raw_store(),
        rt_p.clone(),
        TableRuntimeConfig::default(),
    )?;
    let tbl_f1 = TableRuntime::open(
        rt_f1.pool().raw_store(),
        rt_f1.clone(),
        TableRuntimeConfig::default(),
    )?;
    rt_f1.set_follower_mode();
    rt_f2.set_follower_mode();

    let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let st_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
    let st_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));
    let cl_p = Arc::new(CatchupLog::open(
        dir.path().join("cl-p"),
        rt_p.pool().raw_store(),
        4 << 20,
    )?);
    let cl_f1 = Arc::new(CatchupLog::open(
        dir.path().join("cl-f1"),
        rt_f1.pool().raw_store(),
        4 << 20,
    )?);
    let cl_f2 = Arc::new(CatchupLog::open(
        dir.path().join("cl-f2"),
        rt_f2.pool().raw_store(),
        4 << 20,
    )?);

    let app_f1 = Arc::new(ReplicaApplier::new(
        group,
        rid(2),
        rt_f1.clone(),
        st_f1,
        cl_f1,
    )?);
    let app_f2 = Arc::new(ReplicaApplier::new(
        group,
        rid(3),
        rt_f2.clone(),
        st_f2,
        cl_f2,
    )?);
    let srv_f1 = start_replication(ServerConfig::loopback(0, AGENT_TOKEN), Some(app_f1), None)?;
    let srv_f2 = start_replication(ServerConfig::loopback(0, AGENT_TOKEN), Some(app_f2), None)?;

    let cli_f1 = Arc::new(ReplicationClient::with_config(
        rid(2),
        ClientConfig::new(srv_f1.address(), AGENT_TOKEN),
    )?);
    let cli_f2 = Arc::new(ReplicationClient::with_config(
        rid(3),
        ClientConfig::new(srv_f2.address(), AGENT_TOKEN),
    )?);

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rid(1), AuthorityTerm(2)),
        vec![
            QuorumPeer {
                replica: rid(2),
                node: "f1".into(),
                client: cli_f1.clone(),
            },
            QuorumPeer {
                replica: rid(3),
                node: "f2".into(),
                client: cli_f2.clone(),
            },
        ],
        st_p,
        cl_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let rt_worker = rt_p.clone();
    let dispatch_worker = thread::spawn(move || -> Result<()> {
        while !rt_worker.is_closed_and_idle()? {
            match rt_worker.dispatch_batch(Duration::from_millis(10)) {
                Ok(_) => {}
                Err(Error::OutcomeUnknown(_)) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    });

    tbl_p.create_table(&schema)?;
    tbl_p.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("pk1", 1, 10, "ok", [1.0, 0.0, 0.0, 0.0], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert!(tbl_p.bridge().writes_committed_total() >= 2);
    assert!(tbl_p.bridge().last_commit_generation() > 0);

    // ConsistentRead on active Primary invokes Tier 1 ReadFence across quorum.
    let got = tbl_p.get_item(&GetItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("pk1".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
    })?;
    assert!(got.item.is_some());
    assert_eq!(tbl_p.bridge().read_fences_total(), 1);

    // Follower runtime rejects both writes and ConsistentRead: true fail-closed,
    // while non-consistent local reads observe TKV1-replicated schema & item!
    assert!(matches!(
        tbl_f1.put_item(&PutItemReq {
            table_id: tid,
            item: make_item("pk1", 1, 10, "ok", [1.0, 0.0, 0.0, 0.0], None),
            condition: None,
            return_values: ReturnValues::None,
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        tbl_f1.get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("pk1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        }),
        Err(Error::Conflict(_))
    ));
    let replicated_on_f1 = tbl_f1
        .get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("pk1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?
        .item
        .expect("TKV1 must replicate item to Follower");
    assert_eq!(
        replicated_on_f1.get("tag"),
        Some(&AttributeValue::S("ok".into()))
    );

    // Depose Primary at term 3 across follower quorum -> ConsistentRead ReadFence fails with Conflict!
    for cli in [&cli_f1, &cli_f2] {
        cli.read_fence(ReadFenceRequest {
            group,
            term: AuthorityTerm(3),
            leader: rid(4),
            read_order: 1,
        })?;
    }
    let stale_read = tbl_p.get_item(&GetItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("pk1".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
    });
    assert!(matches!(stale_read, Err(Error::Conflict(_))));
    assert!(coord.is_stepped_down());

    // Subsequent write on deposed Primary is also rejected fail-closed.
    let stale_write = tbl_p.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("pk2", 2, 20, "bad", [0.0, 1.0, 0.0, 0.0], None),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(matches!(stale_write, Err(Error::Conflict(_))));

    drop(tbl_p);
    drop(tbl_f1);
    coord.shutdown();
    srv_f1.shutdown()?;
    srv_f2.shutdown()?;
    rt_p.close_admission()?;
    dispatch_worker.join().expect("dispatch worker panicked")?;
    rt_f1.close_admission()?;
    rt_f2.close_admission()?;
    Arc::try_unwrap(rt_p)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(rt_f1)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(rt_f2)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn partition_split_range_transfer_and_epoch_fencing_over_rpc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img_src = dir.path().join("split-src.img");
    let img_dst = dir.path().join("split-dst.img");
    drop(pool::Pool::create_image(
        &img_src,
        32 << 20,
        Limits::default(),
    )?);
    drop(pool::Pool::create_image(
        &img_dst,
        32 << 20,
        Limits::default(),
    )?);

    let src_node = AgentNode::start(free_agent_config(&img_src, true))?;
    let dst_node = AgentNode::start(free_agent_config(&img_dst, true))?;
    let src_client = TableClient::with_config(ClientConfig::new(src_node.rpc_addr(), AGENT_TOKEN))?;
    let dst_client = TableClient::with_config(ClientConfig::new(dst_node.rpc_addr(), AGENT_TOKEN))?;

    let tid = TableId(904);
    let schema = test_schema(tid, "split-table", false);
    src_node.table_runtime().unwrap().create_table(&schema)?;

    for i in 0..10 {
        src_client.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                &format!("k-{i:02}"),
                i,
                i * 10,
                "split",
                [i as f32, 1.0, 0.0, 0.0],
                None,
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    // 1. Sample median split key over `:7000` TableSplitPort RPC.
    let split_key = src_client
        .find_median_split_key(tid, b"", None)?
        .expect("median split key");

    // 2. Export upper-half range snapshot from source & import onto destination replica.
    let snap_bytes = src_client.export_range_snapshot(tid, &split_key, None)?;
    let imported = dst_client.import_range_snapshot(&snap_bytes)?;
    assert_eq!(imported, 5);

    // 3. Seal split ranges on both source `[ "", split_key )` and destination `[ split_key, None )`.
    let src_epoch = src_client.seal_split_range(tid, b"", Some(&split_key))?;
    let dst_epoch = dst_client.seal_split_range(tid, &split_key, None)?;
    assert!(src_epoch >= 2);
    assert!(dst_epoch >= 2);

    // 4. Verify destination has upper-half rows `[k-05 .. k-09]`.
    let dst_scan = dst_client.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 20,
        exclusive_start_key: None,
    })?;
    let dst_pks: BTreeSet<String> = dst_scan
        .items
        .iter()
        .filter_map(|it| match it.get("pk") {
            Some(AttributeValue::S(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        dst_pks,
        ["k-05", "k-06", "k-07", "k-08", "k-09"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    // 5. Out-of-range writes fail closed with Error::Conflict; in-range writes succeed!
    let err_src_upper = src_client.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("k-09", 99, 1, "bad", [0.0; 4], None),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(matches!(err_src_upper, Err(Error::Conflict(_))));

    let err_dst_lower = dst_client.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("k-00", 99, 1, "bad", [0.0; 4], None),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(matches!(err_dst_lower, Err(Error::Conflict(_))));

    src_client.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("k-00", 100, 1, "ok", [0.0; 4], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    dst_client.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("k-09", 100, 1, "ok", [0.0; 4], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let src_prom = scrape_metrics(src_node.metrics_addr().unwrap())?;
    let dst_prom = scrape_metrics(dst_node.metrics_addr().unwrap())?;
    assert!(src_prom.contains("gamja_table_partition_splits_total 1"));
    assert!(dst_prom.contains("gamja_table_partition_splits_total 1"));

    src_node.shutdown()?;
    dst_node.shutdown()?;
    Ok(())
}

#[test]
fn tier1_tkv1_replicates_schema_overflow_vectors_and_survives_crash_replay_and_failover()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = gid(88);
    let img_p = dir.path().join("p.img");
    let img_f1 = dir.path().join("f1.img");
    let img_f2 = dir.path().join("f2.img");
    for p in [&img_p, &img_f1, &img_f2] {
        drop(pool::Pool::create_image(p, 64 << 20, Limits::default())?);
    }

    let rt_p = Runtime::open(std::slice::from_ref(&img_p), Limits::default())?;
    let rt_f1 = Runtime::open(std::slice::from_ref(&img_f1), Limits::default())?;
    let rt_f2 = Runtime::open(std::slice::from_ref(&img_f2), Limits::default())?;
    rt_f1.set_follower_mode();
    rt_f2.set_follower_mode();

    let app_f1 = Arc::new(ReplicaApplier::new(
        group,
        rid(2),
        rt_f1.clone(),
        Arc::new(ReplState::new(rt_f1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-f1"),
            rt_f1.pool().raw_store(),
            4 << 20,
        )?),
    )?);
    let app_f2 = Arc::new(ReplicaApplier::new(
        group,
        rid(3),
        rt_f2.clone(),
        Arc::new(ReplState::new(rt_f2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-f2"),
            rt_f2.pool().raw_store(),
            4 << 20,
        )?),
    )?);
    let srv_f1 = start_replication(
        ServerConfig::loopback(0, AGENT_TOKEN),
        Some(app_f1.clone()),
        None,
    )?;
    let srv_f2 = start_replication(
        ServerConfig::loopback(0, AGENT_TOKEN),
        Some(app_f2.clone()),
        None,
    )?;
    let cli_f1 = Arc::new(ReplicationClient::with_config(
        rid(2),
        ClientConfig::new(srv_f1.address(), AGENT_TOKEN),
    )?);
    let cli_f2 = Arc::new(ReplicationClient::with_config(
        rid(3),
        ClientConfig::new(srv_f2.address(), AGENT_TOKEN),
    )?);

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rid(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: rid(2),
                node: "f1".into(),
                client: cli_f1,
            },
            QuorumPeer {
                replica: rid(3),
                node: "f2".into(),
                client: cli_f2.clone(),
            },
        ],
        Arc::new(ReplState::new(rt_p.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            rt_p.pool().raw_store(),
            4 << 20,
        )?),
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;

    let rt_p_worker = rt_p.clone();
    let p_worker = thread::spawn(move || -> Result<()> {
        while !rt_p_worker.is_closed_and_idle()? {
            match rt_p_worker.dispatch_batch(Duration::from_millis(10)) {
                Ok(_) => {}
                Err(Error::OutcomeUnknown(_)) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    });

    let tbl_p = TableRuntime::open(
        rt_p.pool().raw_store(),
        rt_p.clone(),
        TableRuntimeConfig::default(),
    )?;
    let tbl_f1 = TableRuntime::open(
        rt_f1.pool().raw_store(),
        rt_f1.clone(),
        TableRuntimeConfig::default(),
    )?;
    let tbl_f2 = TableRuntime::open(
        rt_f2.pool().raw_store(),
        rt_f2.clone(),
        TableRuntimeConfig::default(),
    )?;

    let tid = TableId(990);
    let schema = test_schema(tid, "tkv1-e2e", false);
    tbl_p.create_table(&schema)?;

    let mut big_item = make_item("alpha", 1, 10, "big", [1.0, 0.0, 0.0, 0.0], None);
    big_item.insert("blob".into(), AttributeValue::B(vec![0x5Au8; 72 * 1024]));
    tbl_p.put_item(&PutItemReq {
        table_id: tid,
        item: big_item.clone(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    tbl_p.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("alpha", 2, 20, "small", [0.8, 0.2, 0.0, 0.0], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let compacted = tbl_p.compact_vectors(&CompactVectorsReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_id: None,
    })?;
    assert_eq!(compacted.compacted_vectors, 2);

    // Follower f1 & f2 both observe replicated schema, 72 KiB overflow row, and compacted vector segment!
    for (label, tbl) in [("f1", &tbl_f1), ("f2", &tbl_f2)] {
        let got = tbl
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("alpha".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
            })?
            .item
            .unwrap_or_else(|| panic!("{label} missing overflow item"));
        assert_eq!(
            got.get("blob"),
            Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
        );
        let hits = tbl.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: "vec_idx".into(),
            partition_key: Some(AttributeValue::S("alpha".into())),
            vector: vec![1.0, 0.0, 0.0, 0.0],
            top_k: 2,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true,
        })?;
        assert_eq!(hits.hits.len(), 2, "{label} missing vector hits");
    }

    // Simulate Primary crash & uncheckpointed Follower f1 restart (crash replay).
    drop(tbl_p);
    coord.shutdown();
    rt_p.close_admission()?;
    p_worker.join().expect("p dispatch worker panicked")?;

    drop(tbl_f1);
    srv_f1.shutdown()?;
    drop(app_f1);
    drop(rt_f1);

    let rt_f1_reopened = Runtime::open(std::slice::from_ref(&img_f1), Limits::default())?;
    let st_f1_reopened = Arc::new(ReplState::new(rt_f1_reopened.pool().raw_store()));
    let cl_f1_reopened = Arc::new(CatchupLog::open(
        dir.path().join("cl-f1"),
        rt_f1_reopened.pool().raw_store(),
        4 << 20,
    )?);
    let app_f1_reopened = Arc::new(ReplicaApplier::new(
        group,
        rid(2),
        rt_f1_reopened.clone(),
        st_f1_reopened.clone(),
        cl_f1_reopened.clone(),
    )?);
    let durable_order = app_f1_reopened.applied_order();
    app_f1_reopened.promote_to_term(AuthorityTerm(2), durable_order)?;

    let coord_f1 = QuorumCoordinator::new(
        QuorumConfig::new(group, rid(2), AuthorityTerm(2)),
        vec![QuorumPeer {
            replica: rid(3),
            node: "f2".into(),
            client: cli_f2,
        }],
        st_f1_reopened,
        cl_f1_reopened,
        durable_order,
        AuthorityTerm(1),
    )?;
    rt_f1_reopened.attach_quorum(coord_f1.clone())?;
    let rt_f1_worker = rt_f1_reopened.clone();
    let f1_worker = thread::spawn(move || -> Result<()> {
        while !rt_f1_worker.is_closed_and_idle()? {
            match rt_f1_worker.dispatch_batch(Duration::from_millis(10)) {
                Ok(_) => {}
                Err(Error::OutcomeUnknown(_)) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    });

    let tbl_f1_promoted = TableRuntime::open(
        rt_f1_reopened.pool().raw_store(),
        rt_f1_reopened.clone(),
        TableRuntimeConfig::default(),
    )?;
    // Promoted Primary serves ConsistentRead on pre-crash 72 KiB item (RPO=0) & replicates new writes!
    let rpo0 = tbl_f1_promoted.get_item(&GetItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("alpha".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
    })?;
    assert_eq!(
        rpo0.item.as_ref().and_then(|it| it.get("blob")),
        Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
    );
    tbl_f1_promoted.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("beta", 3, 30, "post-failover", [0.0, 0.0, 1.0, 0.0], None),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert!(
        tbl_f2
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("beta".into()),
                    sk: Some(KeyScalar::Number("3".into())),
                },
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
            })?
            .item
            .is_some()
    );

    tbl_f1_promoted.engine().delete_table(tid)?;
    assert!(matches!(tbl_f2.get_table_schema(tid), Err(Error::NotFound)));

    drop(tbl_f1_promoted);
    drop(tbl_f2);
    drop(coord);
    coord_f1.shutdown();
    drop(coord_f1);
    srv_f2.shutdown()?;
    drop(app_f1_reopened);
    drop(app_f2);
    rt_f1_reopened.close_admission()?;
    f1_worker.join().expect("f1 dispatch worker panicked")?;
    rt_f2.close_admission()?;
    Arc::try_unwrap(rt_p)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(rt_f1_reopened)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(rt_f2)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(5))?;
    Ok(())
}

pub(super) struct CountingShardStore {
    inner: Arc<LocalShardStore>,
    get_shard_calls: AtomicUsize,
    get_shard_range_calls: AtomicUsize,
}

impl CountingShardStore {
    pub(super) fn new(inner: Arc<LocalShardStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            get_shard_calls: AtomicUsize::new(0),
            get_shard_range_calls: AtomicUsize::new(0),
        })
    }

    pub(super) fn reset(&self) {
        self.get_shard_calls.store(0, Ordering::Relaxed);
        self.get_shard_range_calls.store(0, Ordering::Relaxed);
    }

    fn total_read_calls(&self) -> usize {
        self.get_shard_calls.load(Ordering::Relaxed)
            + self.get_shard_range_calls.load(Ordering::Relaxed)
    }
}

impl ShardStore for CountingShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        self.inner.put_shard(meta, input)
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        self.get_shard_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_shard(key, output)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        self.get_shard_range_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_shard_range(key, offset, length, output)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        self.inner.head_shard(key, verify_checksum)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.inner.delete_shard(key)
    }
}

fn deterministic_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(dim);
    for _ in 0..dim {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bits = ((x >> 40) as f32) / ((1u32 << 24) as f32);
        out.push(bits * 2.0 - 1.0);
    }
    let norm = out.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-8);
    for v in &mut out {
        *v /= norm;
    }
    out
}

#[test]
fn pool_cold_vector_tier_lrc_12_2_2_range_reads_and_local_xor_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("cold-tier.img");
    let pool = pool::Pool::create_image(&img, 64 << 20, Limits::default())?;
    let store = pool.raw_store();

    let mut targets = Vec::with_capacity(16);
    let mut local_stores = Vec::with_capacity(16);
    let mut counting_stores = Vec::with_capacity(16);
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=16u8 {
        let rep = rid(idx);
        let local = Arc::new(LocalShardStore::open(
            rep,
            dir.path().join(format!("shards-{idx:02}")),
            store.clone(),
        )?);
        let counting = CountingShardStore::new(local.clone());
        targets.push(ReplicaTarget {
            replica: rep,
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(format!("rack-{}", (idx - 1) % 4)),
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 64 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: 100,
            draining: false,
            unhealthy: false,
        });
        local_stores.push(local);
        counting_stores.push(counting.clone());
        shard_stores.insert(rep, counting);
    }

    let cold_tier = Arc::new(PoolColdVectorTier::new(
        store.clone(),
        dir.path().join("sealer-scratch"),
        gid(66),
        None, // auto-selects ErasureScheme::LRC_12_2_2 with 16 failure-domain targets
        targets,
        shard_stores,
        None,
    )?);
    assert_eq!(cold_tier.scheme(), ErasureScheme::LRC_12_2_2);

    let engine = TableEngine::new(store.clone()).with_cold_tier(cold_tier.clone());
    let tid = TableId(950);
    let dim = 64usize;
    let schema = TableSchema {
        id: tid,
        name: "cold-lrc-runtime".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "vec_idx".into(),
            vector_attr: "emb".into(),
            dimension: dim as u16,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 4,
        }],
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    };
    engine.create_table(&schema)?;

    let mut dataset = Vec::with_capacity(260);
    for i in 0..260usize {
        let center = deterministic_vec((i % 6) as u64 + 10, dim);
        let noise = deterministic_vec(i as u64 + 10_000, dim);
        let mut mixed: Vec<f32> = center
            .iter()
            .zip(&noise)
            .map(|(&c, &n)| c * 0.84 + n * 0.16)
            .collect();
        let norm = mixed.iter().map(|v| v * v).sum::<f32>().sqrt();
        for v in &mut mixed {
            *v /= norm;
        }
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("p0".into()));
        item.insert("sk".into(), AttributeValue::N(i.to_string()));
        item.insert("emb".into(), AttributeValue::V(mixed.clone()));
        engine.put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        dataset.push(mixed);
    }

    SpfreshMaintainer::new(&engine).maintain_once(tid, "vec_idx")?;
    let pre_seal = engine.vector_perf_metrics();
    assert!(pre_seal.hot_extent_bytes > 0);
    assert!(pre_seal.spfresh_splits_total >= 1);

    let seal_report = engine.seal_cold_vector_lists(tid, "vec_idx", None, cold_tier.as_ref())?;
    assert!(seal_report.sealed_lists >= 4);
    assert!(seal_report.segment_bytes > 0);
    assert_eq!(engine.vector_perf_metrics().hot_extent_bytes, 0);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal_report.segment_bytes
    );

    // Query cold LRC(12,2,2) index with nprobe=1 -> sub-range bytes read << full segment bytes.
    let q_res = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_key: None,
        vector: dataset[0].clone(),
        top_k: 10,
        nprobe: Some(1),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(q_res.hits.len(), 10);

    let after_first_query = engine.vector_perf_metrics();
    assert!(after_first_query.cold_cache_misses_total >= 1);
    assert!(after_first_query.cold_lrc_range_bytes_total > 0);
    assert!(
        after_first_query.cold_lrc_range_bytes_total < after_first_query.cold_lrc_segment_bytes / 2,
        "expected range_bytes ({}) << segment_bytes ({})",
        after_first_query.cold_lrc_range_bytes_total,
        after_first_query.cold_lrc_segment_bytes
    );
    assert_eq!(after_first_query.rabitq4_fastscan_queries_total, 1);

    // Repeat query hits ColdPostingCache.
    let _repeat = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_key: None,
        vector: dataset[0].clone(),
        top_k: 10,
        nprobe: Some(1),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert!(
        engine.vector_perf_metrics().cold_cache_hits_total
            > after_first_query.cold_cache_hits_total
    );

    // Verify TableRuntimeMetrics::build_telemetry & snapshot propagate all 8 new metrics.
    let rt_metrics = TableRuntimeMetrics::default();
    let telemetry = rt_metrics.build_telemetry(&engine, TableTelemetryMetrics::default());
    let snap = rt_metrics.snapshot();
    assert_eq!(
        telemetry.vector_cold_lrc_segment_bytes,
        seal_report.segment_bytes
    );
    assert_eq!(
        snap.vector_cold_lrc_segment_bytes,
        seal_report.segment_bytes
    );
    assert_eq!(
        telemetry.vector_cold_lrc_range_bytes_total,
        snap.vector_cold_lrc_range_bytes_total
    );
    assert_eq!(telemetry.vector_rabitq4_fastscan_queries_total, 2);
    assert_eq!(snap.vector_rabitq4_fastscan_queries_total, 2);

    // Inject on-disk payload bit-rot in data shard 0 -> verify transparent LRC(12,2,2)
    // local-XOR recovery reading ONLY 6 local peers ([1,2,3,4,5,12]) and uncached query success!
    let vidx_id = table::keys::deterministic_index_id("vec_idx");
    let db_snap = store.snapshot()?;
    let meta_key = ColdVectorManifest::meta_key(tid, vidx_id)?;
    let raw_manifest = db_snap.get(&meta_key)?.expect("cold manifest key");
    let cold_manifest = ColdVectorManifest::decode(&raw_manifest)?;
    drop(db_snap);
    assert_eq!(
        cold_manifest.stripe_manifest.scheme,
        ErasureScheme::LRC_12_2_2
    );

    let shard0_replica = cold_manifest.stripe_manifest.shards[0].replica;
    let shard0_idx = (shard0_replica.0[15] - 1) as usize;
    let shard0_path = local_stores[shard0_idx].shard_path(ShardKey {
        segment: cold_manifest.segment_id,
        shard_index: 0,
    });
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&shard0_path)?;
    f.seek(SeekFrom::Start(4096))?;
    let mut b = [0u8; 1];
    f.read_exact(&mut b)?;
    b[0] ^= 0xFF;
    f.seek(SeekFrom::Start(4096))?;
    f.write_all(&b)?;
    f.sync_all()?;
    drop(f);

    let first_list = cold_manifest
        .lists
        .values()
        .next()
        .expect("at least 1 cold list");
    for c in &counting_stores {
        c.reset();
    }
    let mut recovered = Vec::new();
    let repair_report = cold_tier.reader().read_range_direct(
        &cold_manifest.stripe_manifest,
        first_list.offset,
        u64::from(first_list.byte_len),
        Some(first_list.digest),
        &mut recovered,
    )?;
    assert_eq!(*blake3::hash(&recovered).as_bytes(), first_list.digest);
    assert!(repair_report.degraded);
    assert!(repair_report.local_lrc_repair);
    assert_eq!(repair_report.corrupted_shards, vec![0]);
    assert_eq!(repair_report.shards_read, vec![1, 2, 3, 4, 5, 12]);
    // LRC(12,2,2) local XOR repair for shard 0 reads ONLY local group 0 peers {1,2,3,4,5,12}.
    for s_idx in [1usize, 2, 3, 4, 5, 12] {
        let r_idx = (cold_manifest.stripe_manifest.shards[s_idx].replica.0[15] - 1) as usize;
        assert!(
            counting_stores[r_idx].total_read_calls() >= 1,
            "expected local group-0 peer shard {s_idx} to be read"
        );
    }
    for untouched in [6usize, 7, 8, 9, 10, 11, 13, 14, 15] {
        let r_idx = (cold_manifest.stripe_manifest.shards[untouched].replica.0[15] - 1) as usize;
        assert_eq!(
            counting_stores[r_idx].total_read_calls(),
            0,
            "non-local shard {untouched} must NOT be read during LRC local XOR repair"
        );
    }

    // Fresh TableEngine (empty S3-FIFO cold cache) transparently queries all lists despite corrupt shard 0!
    let fresh_engine = TableEngine::new(store).with_cold_tier(cold_tier);
    let repaired_q = fresh_engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_key: None,
        vector: dataset[0].clone(),
        top_k: 10,
        nprobe: Some(4),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(repaired_q.hits.len(), 10);
    assert_eq!(
        fresh_engine
            .vector_perf_metrics()
            .rabitq4_fastscan_queries_total,
        1
    );

    Ok(())
}

#[test]
fn agent_vector_rpc_concurrent_microbatch_gemm_and_cascade_metrics() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let img = tmp.path().join("agent-microbatch.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);
    let mut cfg = free_agent_config(&img, false);
    cfg.max_blocking_workers = 8;
    let node = AgentNode::start(cfg)?;
    let table_rt = node.table_runtime().expect("table runtime");
    let tid = TableId(505);
    let schema = TableSchema {
        id: tid,
        name: "agent-mb-tbl".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "vec_idx".into(),
            vector_attr: "emb".into(),
            dimension: 32,
            metric: DistanceMetric::L2,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 4,
        }],
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    };
    table_rt.create_table(&schema)?;

    let dim = 32usize;
    let total_docs = 320usize;
    let mut vectors = Vec::with_capacity(total_docs * dim);
    let mut rng_state: u64 = 0xA6E7_F05E_1234_5678;
    let mut next_val = || {
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((rng_state >> 40) as f32) / ((1u32 << 24) as f32) - 0.5
    };
    for batch_start in (0..total_docs).step_by(25) {
        let end = (batch_start + 25).min(total_docs);
        let mut ops = Vec::with_capacity(end - batch_start);
        for doc_id in batch_start..end {
            let cluster = doc_id % 4;
            let mut v = Vec::with_capacity(dim);
            for d in 0..dim {
                let base = if d == cluster * 8 { 4.0 } else { 0.0 };
                v.push(base + next_val() * 0.3);
            }
            vectors.push(v.clone());
            let mut item = BTreeMap::new();
            item.insert("pk".into(), AttributeValue::S("mb".into()));
            item.insert("sk".into(), AttributeValue::N(doc_id.to_string()));
            item.insert("emb".into(), AttributeValue::V(v));
            ops.push(BatchWriteOp::Put(item));
        }
        table_rt.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }
    table_rt.compact_vectors(&CompactVectorsReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_id: None,
    })?;

    let client = TableClient::with_config(ClientConfig::new(node.rpc_addr(), AGENT_TOKEN))?;

    // 1. Sequential single-thread bypass over GJRPC01.
    let q0 = vectors[0].clone();
    let expected = client.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_key: None,
        vector: q0.clone(),
        top_k: 10,
        nprobe: Some(4),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(expected.hits.len(), 10);
    assert!(expected.hits.iter().all(|h| h.item.is_none()));
    let snap_seq = table_rt.metrics_snapshot();
    assert_eq!(snap_seq.vector_microbatch_bypassed_total, 1);
    assert_eq!(snap_seq.vector_microbatch_fused_batches_total, 0);
    assert!(snap_seq.vector_cascade_stage1_screened_total > 0);

    // 2. 8 concurrent threads firing RPCs over GJRPC01 fuse into GEMM batches inside TableRuntime.
    let threads = 8usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let bar = Arc::clone(&barrier);
        let cli = client.clone();
        let q = q0.clone();
        let exp = expected.hits.clone();
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..4 {
                let resp = cli
                    .vector_query(&VectorQueryReq {
                        table_id: tid,
                        index_name: "vec_idx".into(),
                        partition_key: None,
                        vector: q.clone(),
                        top_k: 10,
                        nprobe: Some(4),
                        oversample: Some(4),
                        filter: None,
                        consistent_read: false,
                        include_vector: false,
                        include_item: false,
                    })
                    .unwrap();
                assert_eq!(resp.hits, exp);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let snap_conc = table_rt.metrics_snapshot();
    assert!(
        snap_conc.vector_microbatch_fused_batches_total > 0
            && snap_conc.vector_microbatch_fused_queries_total >= 2,
        "expected agent GJRPC01 concurrent vector queries to fuse via MicroBatchFusion: {snap_conc:?}"
    );
    Ok(())
}
