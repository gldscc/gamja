//! Wave 16B Item 16-7 multi-shard (`K = 4`) E2E tests for `AgentAutoRagRpc`:
//! - Pre-`CreateTable` -> `CreateTable` (on non-authority shard) -> indexing (`0` DLQ failures)
//! - Re-upsert after `CreateTable` (`0` duplicate policies across all 4 shards)
//! - `O(1)` in-memory bucket-prefix short-circuit on non-matching `CloudEvent`s (`0` shard scans)
//! - Restart persistence across all 4 shards.

use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    events::{CloudEvent, EventSeverity},
    slab::SlabPort,
    table::{AttributeValue, KeyCondition, QueryReq, TableId, TableName, TablePort, TableSpec},
};
use gamja_agent::{
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::{AgentAutoRagRpc, AutoRagObjectReader, TableRuntimeConfig},
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{collections::HashMap, path::Path, sync::Arc};
use table::auto_rag::default_rag_table_schema;
use transport::AutoRagRpcHandler;

#[derive(Default)]
struct InMemoryObjectReader {
    objects: RwLock<HashMap<(String, String), Vec<u8>>>,
}

impl InMemoryObjectReader {
    fn put(&self, bucket: &str, key: &str, bytes: &[u8]) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), bytes.to_vec());
    }
}

impl AutoRagObjectReader for InMemoryObjectReader {
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let guard = self.objects.read();
        let data = guard
            .get(&(bucket.to_owned(), key.to_owned()))
            .ok_or(Error::NotFound)?;
        if data.len() as u64 > max_bytes {
            return Err(Error::InvalidArgument("object exceeds max_bytes".into()));
        }
        Ok(data.clone())
    }
}

fn open_k4_router(
    root: &Path,
) -> Result<(
    Arc<MicroStoreRouter>,
    Arc<MicroStoreTableRouter>,
    Arc<AgentAutoRagRpc>,
)> {
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        root.join("slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
    let disks: Vec<DiskSpec> = (0..4)
        .map(|i| DiskSpec {
            disk_id: format!("disk-{i}"),
            control_path: root.join(format!("disk-{i}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        16 << 20,
        Some(fabric),
    )?);
    assert_eq!(router.shards().len(), 4);
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&router),
        TableRuntimeConfig::default(),
        slab,
        None,
    ));
    let rag_rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
    Ok((router, table_router, rag_rpc))
}

/// Creates `spec` through the agent's table catalog (#889) until its assigned id hashes onto a
/// non-primary shard: an id landing on the primary is re-taken by a pad table instead.
fn create_on_non_primary_shard(
    router: &MicroStoreRouter,
    table_router: &MicroStoreTableRouter,
    spec: &TableSpec,
) -> Result<TableId> {
    let primary_id = router.primary_shard().shard_id;
    for pad in 0..64 {
        let tid = table_router.create_table(spec)?.id;
        if router.shard_for_key_healthy(&tid.0.to_be_bytes())?.shard_id != primary_id {
            return Ok(tid);
        }
        table_router.delete_table(tid)?;
        let mut pad_spec = spec.clone();
        pad_spec.name = format!("kb_pad_{pad}");
        table_router.create_table(&pad_spec)?;
    }
    panic!("failed to place a table on a non-primary shard");
}

fn make_put_event(id: &str, bucket: &str, key: &str, ts_ms: u64) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        ts_ms,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        serde_json::json!({"bucket": bucket, "key": key, "etag": format!("etag-{id}")}),
    )
}

#[test]
fn wave16b_autorag_pre_create_table_multishard_zero_dups_short_circuit_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemoryObjectReader::default());
    reader.put(
        "kb-docs",
        "guides/consensus.md",
        b"Gamja multi-shard Raft consensus and Auto-RAG canonical authority guide.",
    );
    reader.put(
        "kb-docs",
        "guides/restart.md",
        b"Post-restart Auto-RAG indexing across K=4 MicroStoreShards without split-brain.",
    );

    let target_tid;
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        // Attach reader only to the primary authority engine (non-primary shards are not even spawned yet!).
        table_router
            .primary_engine()?
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        // 1. Upsert AutoRagPolicy BEFORE `target_table` ("kb_chunks") exists!
        let req_v1: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"pol-precreate","source_bucket":"kb-docs","prefix_filter":"guides/","target_table":"kb_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
        )
        .unwrap();
        let policy_v1 = req_v1.into_policy(1_700_000_000_000)?;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v1.clone()))?;

        // 2. Now create `kb_chunks` with a TableId hashed onto a NON-authority shard (shard != 0)!
        let target_spec = default_rag_table_schema(TableId(2000), &policy_v1)?.into();
        target_tid = create_on_non_primary_shard(&router, &table_router, &target_spec)?;
        assert_eq!(
            table_router
                .get_table_schema_by_name(&TableName::parse("kb_chunks")?)?
                .id,
            target_tid
        );

        // 3. Deliver matching S3 CloudEvent and drain -> MUST index directly onto target_tid's
        //    non-authority shard with ZERO DLQ failures!
        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-1", "kb-docs", "guides/consensus.md", 1_700_000_001_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);

        let dlq = match rag_rpc.handle(AutoRagRpcReq::ListDlq {
            policy_id: Some("pol-precreate".into()),
        })? {
            AutoRagRpcResp::Dlq(entries) => entries,
            other => panic!("unexpected dlq resp: {other:?}"),
        };
        assert!(
            dlq.is_empty(),
            "cross-shard Auto-RAG must have 0 DLQ failures, got {dlq:?}"
        );

        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 1);
        assert!(status.stats.indexed_chunks >= 1);

        // Verify chunks actually landed on `target_tid`'s owning shard!
        let q = table_router.query(&QueryReq {
            table_id: target_tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(
                    ":pk".into(),
                    AttributeValue::S(table::auto_rag::object_partition_key(
                        "kb-docs",
                        "guides/consensus.md",
                    )),
                )]
                .into_iter()
                .collect(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        })?;
        assert!(!q.items.is_empty());

        // 4. Re-upsert the SAME policy AFTER CreateTable -> ZERO duplicate policies across all 4 shards!
        let mut policy_v2 = policy_v1.clone();
        policy_v2.chunk_tokens = 128;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v2))?;

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        // Inspect EVERY shard directly: total persisted policy records across all 4 shards MUST be 1!
        let mut total_across_all_shards = 0usize;
        for rt in table_router.all_shard_engines()? {
            total_across_all_shards += rt.auto_rag().list_policies_masked()?.len();
        }
        assert_eq!(
            total_across_all_shards, 1,
            "re-upsert after CreateTable must produce 0 duplicate policies across K=4 shards"
        );

        // 5. O(1) non-matching CloudEvent short-circuit: 0 matcher refreshes, 0 enqueues!
        let refreshes_before = rag_rpc.matcher_refresh_count();
        let short_before = rag_rpc.event_short_circuit_count();
        let qstats_before = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        for i in 0..10 {
            // Unmatched bucket
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-b-{i}"),
                    "unrelated-bucket",
                    "guides/foo.md",
                    1_700_000_002_000 + i,
                ),
                dataset_hint_id: None,
            })?;
            // Matched bucket, unmatched prefix
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-p-{i}"),
                    "kb-docs",
                    "raw-logs/foo.log",
                    1_700_000_003_000 + i,
                ),
                dataset_hint_id: None,
            })?;
        }
        assert_eq!(
            rag_rpc.event_short_circuit_count() - short_before,
            20,
            "all 20 non-matching events must short-circuit in O(1)"
        );
        assert_eq!(
            rag_rpc.matcher_refresh_count(),
            refreshes_before,
            "O(1) short-circuit must trigger 0 matcher refreshes / shard scans"
        );
        let qstats_after = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        assert_eq!(qstats_after.enqueued_total, qstats_before.enqueued_total);

        table_router.shutdown();
    }

    // 6. Restart persistence across all K=4 shards: policy + chunks survive, new event indexes cleanly!
    {
        let (_router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        table_router
            .primary_engine()?
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-2", "kb-docs", "guides/restart.md", 1_700_000_010_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);
        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 2);
        assert!(status.dlq_entries.is_empty());

        // Delete policy -> clean 0 policies across all 4 shards.
        rag_rpc.handle(AutoRagRpcReq::DeletePolicy {
            policy_id: "pol-precreate".into(),
        })?;
        let mut remaining = 0usize;
        for rt in table_router.all_shard_engines()? {
            remaining += rt.auto_rag().list_policies_masked()?.len();
        }
        assert_eq!(remaining, 0);
        assert!(table_router.get_table_schema(target_tid).is_ok());

        table_router.shutdown();
    }
    Ok(())
}

fn assert_retryable_unavailable(err: Error, context: &str) {
    assert_eq!(
        err.kind(),
        model::ErrorKind::ResourceExhausted,
        "{context}: expected retryable ResourceExhausted when primary shard is fenced, got {err:?}"
    );
    assert!(
        volume::fault::is_transient(&err),
        "{context}: expected transient/retryable error, got {err:?}"
    );
}

#[test]
fn autorag_metadata_authority_pinned_to_primary_shard_fails_closed_on_fence_and_recovers()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let req_v1: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"pol-authority","source_bucket":"kb-docs","prefix_filter":"guides/","target_table":"kb_auth_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();
    let policy_v1 = req_v1.into_policy(1_700_000_000_000)?;
    let mut policy_v2 = policy_v1.clone();
    policy_v2.chunk_tokens = 256;
    let req_other: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"pol-while-fenced","source_bucket":"kb-docs","prefix_filter":"notes/","target_table":"kb_fenced_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();
    let policy_fenced = req_other.into_policy(1_700_000_000_100)?;

    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        let primary_shard = router.primary_shard();
        assert_eq!(primary_shard.shard_id, 0);
        let primary_before = table_router.primary_engine()?;

        // Persist canonical policy on Shard 0.
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v1.clone()))?;

        // Fencing a non-primary sibling shard must leave primary authority unchanged.
        let sibling_replica = router.shards()[1].replica_id;
        assert!(router.fence_replica(sibling_replica, "simulated sibling fence"));
        let primary_after_sibling_fence = table_router.primary_engine()?;
        assert!(Arc::ptr_eq(&primary_before, &primary_after_sibling_fence));
        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].policy_id, "pol-authority");

        // Pick a TableId that routes to a healthy non-primary shard for EnsureTableAndUpsertPolicy.
        let sibling_tid = (5000..5128)
            .map(TableId)
            .find(|tid| {
                router
                    .shard_for_key_healthy(&tid.0.to_be_bytes())
                    .is_ok_and(|s| s.shard_id != primary_shard.shard_id)
            })
            .expect("expected a TableId hashing to a healthy non-primary shard");

        // Fence Shard 0 so healthy_shards().first() shifts to a healthy sibling shard.
        assert!(router.fence_replica(primary_shard.replica_id, "simulated primary disk fault"));
        let first_healthy = router
            .healthy_shards()
            .first()
            .expect("healthy sibling shards must remain")
            .shard_id;
        assert_ne!(
            first_healthy, primary_shard.shard_id,
            "first healthy shard must have moved off Shard 0"
        );

        // primary_engine and every Auto-RAG metadata RPC must fail closed with a retryable error.
        let primary_err = table_router
            .primary_engine()
            .err()
            .expect("primary_engine must fail closed while Shard 0 is fenced");
        assert_retryable_unavailable(primary_err, "primary_engine");
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::ListPolicies).unwrap_err(),
            "ListPolicies",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::GetStatus {
                    policy_id: "pol-authority".into(),
                })
                .unwrap_err(),
            "GetStatus",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::ListDlq { policy_id: None })
                .unwrap_err(),
            "ListDlq",
        );
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::QueueStats).unwrap_err(),
            "QueueStats",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::UpsertPolicy(policy_v2.clone()))
                .unwrap_err(),
            "UpsertPolicy(update)",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::UpsertPolicy(policy_fenced.clone()))
                .unwrap_err(),
            "UpsertPolicy(new)",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::EnsureTableAndUpsertPolicy {
                    table_id: sibling_tid,
                    policy: policy_fenced.clone(),
                })
                .unwrap_err(),
            "EnsureTableAndUpsertPolicy",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::DeletePolicy {
                    policy_id: "pol-authority".into(),
                })
                .unwrap_err(),
            "DeletePolicy",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::EnqueueEvent {
                    event: make_put_event(
                        "evt-fenced",
                        "kb-docs",
                        "guides/fenced.md",
                        1_700_000_005_000,
                    ),
                    dataset_hint_id: None,
                })
                .unwrap_err(),
            "EnqueueEvent",
        );
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::DrainNow).unwrap_err(),
            "DrainNow",
        );

        // Zero metadata or table writes may have landed on any healthy sibling shard.
        for rt in table_router.all_shard_engines()? {
            assert!(
                rt.auto_rag().list_policies_masked()?.is_empty(),
                "sibling shard must contain 0 Auto-RAG policies while primary is fenced"
            );
        }
        assert!(
            table_router.get_table_schema(sibling_tid).is_err(),
            "EnsureTableAndUpsertPolicy must not create target table on sibling when primary is fenced"
        );

        table_router.shutdown();
    }

    // Recover Shard 0 (reopen all K=4 shards): original canonical state is intact and writable.
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        assert_eq!(router.primary_shard().shard_id, 0);

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp after recovery: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].policy_id, "pol-authority");
        assert_eq!(listed[0].chunk_tokens, 64);

        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v2))?;
        let updated = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp after update: {other:?}"),
        };
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].chunk_tokens, 256);

        let mut total_policies = 0usize;
        for rt in table_router.all_shard_engines()? {
            total_policies += rt.auto_rag().list_policies_masked()?.len();
        }
        assert_eq!(total_policies, 1);

        table_router.shutdown();
    }
    Ok(())
}
