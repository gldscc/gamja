//! End-to-end `apps/agent` branch tests:
//! 1. `BranchObjectRouter` + `ObjectBranchStore` + `BranchOverlayView` object isolation
//! 2. `TableRuntime` + `BranchStore` + `__gamja_table_branch` remote StateStore RPC + `as_of`
//! 3. `BlockHandle::clone_volume_cow_branch` / `AgentNode::clone_volume_cow_branch` COW block isolation

use contracts::{
    ObjectService, StateStore,
    block::{Access, Attachment, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, CreateBranchReq},
    routing::OwnerEpoch,
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, FusionStrategy, GetItemReq,
        HybridQueryReq, Item, KeyAttribute, KeySchema, ProvisionedThroughput, PutItemReq,
        QuantizationKind, ReturnValues, ScanReq, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TableBranchContext, TableId, TableKey, TableSchema, VectorIndexSpec,
        VectorQueryReq,
    },
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{BlockConfig, EcSettings, GcSettings, MemoryLimits, StorageSettings},
};
use model::{DatasetId, ObjectCondition, Result};
use objects::encode_branch_object_key;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
};
use transport::{ClientConfig, ObjectClient, StateClient};

fn start_branch_test_agent(dir: &std::path::Path, token: &str) -> Result<AgentNode> {
    let image = dir.join("agent-branch.img");
    let pool = pool::Pool::create_image(&image, 32 << 20, volume::Limits::default())?;
    drop(pool);
    let cfg = AgentConfig {
        node_id: "agent-branch-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: None,
        heartbeat_interval_ms: 1_000,
        limits: MemoryLimits::default(),
        storage: StorageSettings::default(),
        gc: GcSettings::default(),
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 15,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(token.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: true,
        shares_enabled: true,
        buckets: BTreeMap::from([("demo".into(), 10)]),
        nfs_root: None,
        block: Some(BlockConfig {
            shard: 1,
            local_writer: Some("11".repeat(16)),
            admin_identity: None,
            cold: None,
            standalone_attachment_recovery: false,
        }),
        replication: None,
    };
    AgentNode::start(cfg)
}

#[test]
fn agent_object_branch_router_isolation_and_list_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = "gamja-agent-branch-obj-token-32b";
    let node = start_branch_test_agent(dir.path(), token)?;
    let ds = DatasetId(10);

    let objects = ObjectClient::with_config(ClientConfig::new(node.rpc_addr(), token), 1)?
        .with_scope("user")?;

    // Write initial objects on main (`0ns` fast-path bypass).
    let info_a = objects.put_object_bytes(ds, "a.txt", b"main-a", ObjectCondition::Any, b"")?;
    objects.put_object_bytes(ds, "b.txt", b"main-b", ObjectCondition::Any, b"")?;
    assert_eq!(info_a.key, "a.txt");

    // Create branch via BranchStore.
    let bid = BranchId::parse("feat-obj")?;
    node.branch_store()?.create_branch(&CreateBranchReq {
        branch_id: bid,
        parent_branch: None,
        scope: BranchScope::Bucket("demo".into()),
        as_of: None,
    })?;
    let feat_sel = contracts::branch::BranchSelector {
        branch_name: Some("feat-obj".into()),
        as_of_ms: None,
    };

    // Mutate `a.txt`, add `c.txt`, delete `b.txt` on branch.
    let env_a = encode_branch_object_key(&feat_sel, "a.txt")?;
    let env_b = encode_branch_object_key(&feat_sel, "b.txt")?;
    let env_c = encode_branch_object_key(&feat_sel, "c.txt")?;
    objects.put_object_bytes(ds, &env_a, b"branch-a-v2", ObjectCondition::Any, b"")?;
    objects.put_object_bytes(ds, &env_c, b"branch-c", ObjectCondition::Any, b"")?;
    objects.delete_object(ds, &env_b, ObjectCondition::Any)?;

    // Main stays completely isolated.
    let main_head = objects.head_object(ds, "a.txt")?;
    let mut main_buf = Vec::new();
    objects.get_range(&main_head, 0, main_head.size, &mut main_buf)?;
    assert_eq!(main_buf, b"main-a");
    assert_eq!(objects.head_object(ds, "b.txt")?.size, 6);
    assert!(objects.head_object(ds, "c.txt").is_err());

    // Branch sees override + addition and hides deleted `b.txt`.
    let br_head = objects.head_object(ds, &env_a)?;
    let mut br_buf = Vec::new();
    objects.get_range(&br_head, 0, br_head.size, &mut br_buf)?;
    assert_eq!(br_buf, b"branch-a-v2");
    assert!(objects.head_object(ds, &env_b).is_err());

    let env_prefix = encode_branch_object_key(&feat_sel, "")?;
    let page = objects.list_objects(ds, &env_prefix, None, 16)?;
    let keys: Vec<_> = page.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, vec![env_a.as_str(), env_c.as_str()]);

    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_table_runtime_and_remote_branch_state_rpc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = "gamja-agent-branch-tbl-token-32b";
    let node = start_branch_test_agent(dir.path(), token)?;
    let tr = node.table_runtime().expect("table runtime");
    let tid = TableId(55);

    tr.create_table(&TableSchema {
        id: tid,
        name: "docs".into(),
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
            name: "vec-idx".into(),
            vector_attr: "emb".into(),
            dimension: 2,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 2,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25-idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    })?;

    let mk_item = |sk: i64, body: &str, emb: [f32; 2]| -> Item {
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p1".into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("body".into(), AttributeValue::S(body.into())),
            ("emb".into(), AttributeValue::V(emb.to_vec())),
        ])
    };
    tr.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: mk_item(1, "main initial text", [1.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        None,
    )?;
    tr.record_branch_timestamp(10_000)?;

    // Update main key so as_of_ms=10_000 exercises historical recovery.
    tr.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: mk_item(1, "main overwritten text", [0.0, 1.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        None,
    )?;

    tr.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("feat-tbl")?,
        parent_branch: None,
        scope: BranchScope::Table("docs".into()),
        as_of: None,
    })?;

    // Exercise live `:7000` `__gamja_table_branch` StateStore tunnel matching `apps/gw-table`.
    let rpc = StateClient::with_config(
        ClientConfig::new(node.rpc_addr(), token),
        "__gamja_table_branch",
    )?;
    let put_json = serde_json::json!({
        "PutItem": {
            "req": PutItemReq {
                table_id: tid,
                item: mk_item(2, "branch consensus rust", [1.0, 0.0]),
                condition: None,
                return_values: ReturnValues::None,
            },
            "ctx": TableBranchContext {
                branch_name: Some("feat-tbl".into()),
                as_of_ms: None,
            }
        }
    });
    rpc.load(&put_json.to_string())?.expect("put resp");

    let del_json = serde_json::json!({
        "DeleteItem": {
            "req": DeleteItemReq {
                table_id: tid,
                key: TableKey { pk: contracts::table::KeyScalar::String("p1".into()), sk: Some(contracts::table::KeyScalar::Number("1".into())) },
                condition: None,
                return_values: ReturnValues::None,
            },
            "ctx": TableBranchContext {
                branch_name: Some("feat-tbl".into()),
                as_of_ms: None,
            }
        }
    });
    rpc.load(&del_json.to_string())?.expect("del resp");

    let scan_json = serde_json::json!({
        "Scan": {
            "req": ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                consistent_read: false,
                segment: 0,
                total_segments: 1,
                limit: 16,
                exclusive_start_key: None,
            },
            "ctx": TableBranchContext {
                branch_name: Some("feat-tbl".into()),
                as_of_ms: None,
            }
        }
    });
    let scan_bytes = rpc.load(&scan_json.to_string())?.expect("scan resp");
    let scan_val: serde_json::Value = serde_json::from_slice(&scan_bytes).unwrap();
    assert_eq!(scan_val["Scan"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        scan_val["Scan"]["items"][0]["body"]["S"],
        "branch consensus rust"
    );

    // Verify historical main item + vector + hybrid branch queries via TableRuntime directly.
    let hist = tr.get_item_branch(
        &GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: contracts::table::KeyScalar::String("p1".into()),
                sk: Some(contracts::table::KeyScalar::Number("1".into())),
            },
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        },
        Some(&TableBranchContext {
            branch_name: None,
            as_of_ms: Some(10_000),
        }),
    )?;
    assert_eq!(
        hist.item.as_ref().and_then(|i| i.get("body")),
        Some(&AttributeValue::S("main initial text".into()))
    );

    let br_ctx = TableBranchContext {
        branch_name: Some("feat-tbl".into()),
        as_of_ms: None,
    };
    let vec_resp = tr.vector_query_branch(
        &VectorQueryReq {
            table_id: tid,
            index_name: "vec-idx".into(),
            partition_key: None,
            vector: vec![1.0, 0.0],
            top_k: 4,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true,
        },
        Some(&br_ctx),
    )?;
    assert_eq!(vec_resp.hits.len(), 1);

    let hyb_resp = tr.hybrid_query_branch(
        &HybridQueryReq {
            table_id: tid,
            dense_index: Some("vec-idx".into()),
            dense_vector: Some(vec![1.0, 0.0]),
            sparse_index: Some("bm25-idx".into()),
            sparse_vector: None,
            text_query: Some("consensus".into()),
            fusion: FusionStrategy::Rrf { k: 60 },
            payload_filter: None,
            top_k: 4,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: true,
            explain: true,
        },
        Some(&br_ctx),
    )?;
    assert_eq!(hyb_resp.items.len(), 1);
    assert!(!tr.list_branches(None)?.is_empty());

    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_block_handle_clone_volume_cow_branch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = "gamja-agent-branch-blk-token-32b";
    let node = start_branch_test_agent(dir.path(), token)?;

    let admin = node.block_admin().expect("block admin");
    let owner = node.block_owner().expect("block owner");
    let vol = VolumeId([0x42; 16]);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [0x11; 16],
    };
    admin.create(vol, epoch, (SECTOR_BYTES * 16) as u64)?;
    admin.grant(vol, epoch, attachment)?;

    let access = Access {
        volume: vol,
        shard: admin.shard(),
        owner_epoch: epoch,
        attachment,
    };
    let s0 = vec![0xAAu8; SECTOR_BYTES];
    owner.write(access, 0, &s0)?;
    owner.flush(access)?;

    let branch_vol = node.clone_volume_cow_branch(vol, BranchId::parse("csi-snap-1")?, None)?;
    let s0_branch = vec![0xCCu8; SECTOR_BYTES];
    branch_vol.write(0, &s0_branch)?;

    let mut main_read = vec![0u8; SECTOR_BYTES];
    owner.read(access, 0, &mut main_read)?;
    assert_eq!(main_read, s0);

    let reopened = node.open_volume_cow_branch(vol, BranchId::parse("csi-snap-1")?, None)?;
    let mut br_read = vec![0u8; SECTOR_BYTES];
    reopened.read(0, &mut br_read)?;
    assert_eq!(br_read, s0_branch);

    node.shutdown()?;
    Ok(())
}
