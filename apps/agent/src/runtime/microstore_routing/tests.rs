//! Multi-disk unit/integration tests proving tables, block volumes, S3 COW branches,
//! batch/transact ops, and housekeeping spread across non-primary shards without `self.primary`.

use super::*;
use crate::{
    catalog::BranchObjectRouter,
    runtime::housekeeping::{NodeHousekeeping, NodeHousekeepingParams},
    table_runtime::TableRuntimeConfig,
};
use ::table::engine::TableEngine;
use arc_swap::ArcSwapOption;
use contracts::{
    ObjectService,
    agent::OnlineGcRequest,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, RelocationChange,
        RelocationImport, SECTOR_BYTES, VolumeId,
    },
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq},
    routing::{OwnerEpoch, ShardId},
    slab::SlabPort,
    table::*,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{
    BitRotScrubber, DiskSpec, MicroStoreConfig, MicroStoreRouter, ScrubConfig,
    branch::BranchStore,
    gc::{OnlineGcConfig, OnlineGcEngine},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};
use tempfile::TempDir;
use transport::TableSplitPort;

struct MultiDiskFixture {
    _dir: TempDir,
    owner: Arc<pool::approval::Owner>,
    slab: Arc<dyn SlabPort>,
    router: Arc<MicroStoreRouter>,
}

impl MultiDiskFixture {
    fn open(shard_count: usize) -> Result<Self> {
        let dir = TempDir::new()?;
        let limits = volume::Limits::default();
        let primary_img = dir.path().join("primary.img");
        drop(pool::Pool::create_image(
            &primary_img,
            32 << 20,
            limits.clone(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            None,
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_local_dir(
            dir.path().join("slabs"),
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;

        let disks: Vec<DiskSpec> = (0..shard_count)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.path().join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            disks,
            16 << 20,
            Some(fabric),
        )?);
        assert_eq!(router.shards().len(), shard_count);
        Ok(Self {
            _dir: dir,
            owner,
            slab,
            router,
        })
    }

    fn find_table_id_for_shard(&self, target_shard: u32, start: u64) -> TableId {
        for raw in start..start + 10_000 {
            let tid = TableId(raw);
            let s = self
                .router
                .shard_for_key_healthy(&tid.0.to_be_bytes())
                .unwrap();
            if s.shard_id == target_shard {
                return tid;
            }
        }
        panic!("no TableId mapped to shard {target_shard}");
    }

    fn find_volume_id_for_shard(&self, target_shard: u32, seed: u8) -> VolumeId {
        for i in 1u16..10_000 {
            let mut bytes = [0u8; 16];
            bytes[0] = seed;
            bytes[14..16].copy_from_slice(&i.to_be_bytes());
            let vid = VolumeId(bytes);
            let s = self.router.shard_for_key_healthy(&vid.0).unwrap();
            if s.shard_id == target_shard {
                return vid;
            }
        }
        panic!("no VolumeId mapped to shard {target_shard}");
    }

    fn find_dataset_id_for_shard(&self, target_shard: u32, start: u64) -> DatasetId {
        for raw in start..start + 10_000 {
            let ds = DatasetId(raw);
            let s = self.router.shard_for_dataset_healthy(ds).unwrap();
            if s.shard_id == target_shard {
                return ds;
            }
        }
        panic!("no DatasetId mapped to shard {target_shard}");
    }
}

fn user_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        ownership: TableOwnership::User,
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
        throughput: ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

fn item(pk: &str, val: &str) -> Item {
    let mut attrs = BTreeMap::new();
    attrs.insert("pk".into(), AttributeValue::S(pk.into()));
    attrs.insert("val".into(), AttributeValue::S(val.into()));
    attrs
}

fn key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: None,
    }
}

#[test]
fn multidisk_tables_route_ddl_crud_directory_split_and_platform_ensure_without_primary_fallback()
-> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let router = MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        fx.owner.runtime().clone(),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    );

    let tid0 = fx.find_table_id_for_shard(0, 100);
    let tid1 = fx.find_table_id_for_shard(1, 200);
    let tid2 = fx.find_table_id_for_shard(2, 300);

    let s0 = user_schema(tid0, "orders_s0");
    let s1 = user_schema(tid1, "orders_s1");
    let s2 = user_schema(tid2, "orders_s2");

    router.create_table(&s0)?;
    router.create_table(&s1)?;
    router.sync_table_schema(&s2)?;

    // Duplicate name across shards must conflict cleanly.
    let dup_id = fx.find_table_id_for_shard(2, 900);
    assert!(matches!(
        router.create_table(&user_schema(dup_id, "orders_s1")),
        Err(Error::Conflict(_))
    ));

    // Verify tid1 lives strictly on shard[1] and NOT on shard[0] or Disk 0 primary!
    let shards = fx.router.shards();
    let shard0_eng = TableEngine::new(Arc::clone(&shards[0].store), Arc::clone(&fx.slab));
    let shard1_eng = TableEngine::new(Arc::clone(&shards[1].store), Arc::clone(&fx.slab));
    let primary_eng = TableEngine::new(fx.owner.raw_store(), Arc::clone(&fx.slab));
    assert!(matches!(
        shard0_eng.get_table_schema(tid1),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        primary_eng.get_table_schema(tid1),
        Err(Error::NotFound)
    ));
    assert_eq!(shard1_eng.get_table_schema(tid1)?.name, "orders_s1");

    // PartitionDirectoryPort + list_tables + CRUD route directly to shard[1].
    assert_eq!(
        PartitionDirectoryPort::get_table_schema(&router, tid1)?.name,
        "orders_s1"
    );
    assert_eq!(
        PartitionDirectoryPort::get_table_schema_by_name(&router, &TableName::parse("orders_s1")?)?
            .id,
        tid1
    );
    assert_eq!(router.get_directory(tid1)?.table_id, tid1);
    assert_eq!(router.route_key(tid1, b"k1")?.table_id, tid1);

    let listed = router.list_tables()?;
    let listed_ids: Vec<TableId> = listed.iter().map(|s| s.id).collect();
    assert_eq!(listed_ids, vec![tid0, tid1, tid2]);

    router.put_item(&PutItemReq {
        table_id: tid1,
        item: item("k1", "on-shard-1"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let got = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("k1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(got.item, Some(item("k1", "on-shard-1")));

    // TableSplitPort export/import routes deterministically to shard[1].
    let snap_bytes = router.export_range_snapshot(tid1, &[], None)?;
    assert_eq!(router.import_range_snapshot(&snap_bytes)?, 1);

    // PlatformTableEnsurePort allocates across shards and stays idempotent.
    let pk_only = || KeySchema {
        partition_key: KeyAttribute {
            name: "pk".into(),
            kind: AttributeType::String,
        },
        sort_key: None,
    };
    let ensure_req = EnsurePlatformTablesRequest {
        tables: vec![
            EnsurePlatformTableSpec {
                name: "_gamja.auth.policies".into(),
                service: PlatformService::Auth,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
            EnsurePlatformTableSpec {
                name: "_gamja.auth.sessions".into(),
                service: PlatformService::Auth,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
            EnsurePlatformTableSpec {
                name: "_gamja.s3.uploads".into(),
                service: PlatformService::S3,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
        ],
    };
    let r1 = router.ensure_platform_tables(&ensure_req)?;
    assert_eq!(r1.tables.len(), 3);
    assert!(r1.tables.iter().all(|t| t.created));
    let r2 = router.ensure_platform_tables(&ensure_req)?;
    assert!(r2.tables.iter().all(|t| !t.created));
    for t in &r1.tables {
        assert_eq!(
            PartitionDirectoryPort::is_platform_managed_table(&router, t.table_id),
            Some(true)
        );
        router.put_item(&PutItemReq {
            table_id: t.table_id,
            item: item("p1", "ok"),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    router.delete_table(tid2)?;
    assert!(matches!(
        PartitionDirectoryPort::get_table_schema(&router, tid2),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn multidisk_batch_and_transact_write_span_shards_atomically() -> Result<()> {
    let fx = MultiDiskFixture::open(2)?;
    let router = MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        fx.owner.runtime().clone(),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    );

    let tid0 = fx.find_table_id_for_shard(0, 10);
    let tid1 = fx.find_table_id_for_shard(1, 50);
    router.create_table(&user_schema(tid0, "batch_s0"))?;
    router.create_table(&user_schema(tid1, "batch_s1"))?;

    // Empty batch/transact requests fail validation cleanly (no primary fallback).
    assert!(matches!(
        router.batch_get(&BatchGetReq { tables: Vec::new() }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        router.batch_write(&BatchWriteReq { tables: Vec::new() }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        router.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: Vec::new(),
        }),
        Err(Error::InvalidArgument(_))
    ));

    // Cross-shard BatchWrite spanning shard[0] and shard[1].
    let bw = router.batch_write(&BatchWriteReq {
        tables: vec![
            BatchWriteTableOps {
                table_id: tid0,
                ops: vec![BatchWriteOp::Put(item("a1", "v0"))],
            },
            BatchWriteTableOps {
                table_id: tid1,
                ops: vec![BatchWriteOp::Put(item("b1", "v1"))],
            },
        ],
    })?;
    assert!(bw.unprocessed.is_empty());

    // Cross-shard BatchGet preserves requested table ordering [tid1, tid0].
    let bg = router.batch_get(&BatchGetReq {
        tables: vec![
            BatchGetTableKeys {
                table_id: tid1,
                keys: vec![key("b1")],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            BatchGetTableKeys {
                table_id: tid0,
                keys: vec![key("a1")],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
        ],
    })?;
    assert_eq!(bg.tables.len(), 2);
    assert_eq!(bg.tables[0].table_id, tid1);
    assert_eq!(bg.tables[0].items, vec![item("b1", "v1")]);
    assert_eq!(bg.tables[1].table_id, tid0);
    assert_eq!(bg.tables[1].items, vec![item("a1", "v0")]);

    // Cross-shard TransactWrite rolls back shard[0] when shard[1] condition fails.
    let failing_tx = TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id: tid0,
                item: item("tx-rollback", "should-not-commit"),
                condition: None,
            },
            TransactWriteAction::ConditionCheck {
                table_id: tid1,
                key: key("b1"),
                condition: ConditionExpr {
                    expression: "attribute_not_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
            },
        ],
    };
    assert!(router.transact_write(&failing_tx).is_err());
    let rolled_back = router.get_item(&GetItemReq {
        table_id: tid0,
        key: key("tx-rollback"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(rolled_back.item, None);

    // Cross-shard TransactWrite commits atomically across shard[0] + shard[1] with idempotency.
    let ok_tx = TransactWriteReq {
        client_request_token: Some("tok-cross-shard-1".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid0,
                item: item("tx-ok-0", "s0"),
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: tid1,
                item: item("tx-ok-1", "s1"),
                condition: None,
            },
        ],
    };
    let resp1 = router.transact_write(&ok_tx)?;
    let resp2 = router.transact_write(&ok_tx)?;
    assert_eq!(resp1.committed_at_ms, resp2.committed_at_ms);

    let got0 = router.get_item(&GetItemReq {
        table_id: tid0,
        key: key("tx-ok-0"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    let got1 = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("tx-ok-1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(got0.item, Some(item("tx-ok-0", "s0")));
    assert_eq!(got1.item, Some(item("tx-ok-1", "s1")));

    // Explicit 2PC prepare -> cold commit (cache evicted) finds prepared record on shard[1].
    let tx_id = TransactId([0x42; 16]);
    let pid = PartitionId(7);
    router.prepare_transact_item(&PrepareTransactReq {
        tx_id,
        partition_id: pid,
        action: TransactWriteAction::Put {
            table_id: tid1,
            item: item("2pc-cold", "from-shard-1"),
            condition: None,
        },
    })?;
    router.tx_shards.remove(&(tx_id, pid));
    router.commit_transact(&CommitTransactReq {
        tx_id,
        partition_id: pid,
    })?;
    let cold_item = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("2pc-cold"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(cold_item.item, Some(item("2pc-cold", "from-shard-1")));
    Ok(())
}

#[test]
fn multidisk_block_admin_owner_and_import_route_to_non_primary_shard() -> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let block_shard = ShardId(1);
    let block_router = MicroStoreBlockRouter::new(
        Arc::clone(&fx.router),
        MicroStoreBlockRouterConfig {
            shard_id: block_shard,
            pool_id: fx.owner.raw_store().id(),
            cold: None,
            standalone_attachment_recovery: true,
        },
    );

    let vol0 = fx.find_volume_id_for_shard(0, 0x10);
    let vol1 = fx.find_volume_id_for_shard(1, 0x20);
    let vol_imp = fx.find_volume_id_for_shard(2, 0x30);
    let epoch = OwnerEpoch(1);
    let att = Attachment {
        generation: 1,
        writer: [0xaa; 16],
    };
    let cap = (SECTOR_BYTES * 8) as u64;

    block_router.create(vol0, epoch, cap)?;
    block_router.grant(vol0, epoch, att)?;
    block_router.create(vol1, epoch, cap)?;
    block_router.grant(vol1, epoch, att)?;

    let access1 = Access {
        volume: vol1,
        shard: block_shard,
        owner_epoch: epoch,
        attachment: att,
    };
    let payload = vec![0x5c; SECTOR_BYTES];
    block_router.write_and_flush(access1, 0, &payload)?;
    let mut readback = vec![0u8; SECTOR_BYTES];
    block_router.read(access1, 0, &mut readback)?;
    assert_eq!(readback, payload);

    // vol1 MUST reside strictly on shard[1] and NEVER on shard[0] or Disk 0 primary.
    let shards = fx.router.shards();
    assert!(pool::block::get_block_volume(&shards[1].store, Some(block_shard), vol1)?.is_some());
    assert!(pool::block::get_block_volume(&shards[0].store, Some(block_shard), vol1)?.is_none());
    assert!(pool::block::get_block_volume(&fx.owner.raw_store(), None, vol1)?.is_none());

    // Cross-shard list_volumes enumerates both vol0 and vol1.
    let listed = block_router.list_volumes(Some(block_shard), 64)?;
    let listed_ids: Vec<String> = listed.into_iter().map(|v| v.volume_id).collect();
    assert!(listed_ids.contains(&vol0.to_hex()));
    assert!(listed_ids.contains(&vol1.to_hex()));

    // Unknown volume fails closed with NotFound (no fallback).
    let missing = fx.find_volume_id_for_shard(1, 0x99);
    let missing_access = Access {
        volume: missing,
        shard: block_shard,
        owner_epoch: epoch,
        attachment: att,
    };
    assert!(matches!(
        block_router.read(missing_access, 0, &mut readback),
        Err(Error::NotFound)
    ));

    // BlockImport routes directly to shard[2] without touching shard[0].
    let import = RelocationImport {
        volume: vol_imp,
        epoch: OwnerEpoch(2),
        source_pool: [0xbb; 16],
        bytes: cap,
        attachment: att,
    };
    let ticket = block_router.begin_import(import, false)?;
    let sector = [0x77u8; SECTOR_BYTES];
    block_router.import_batch(
        import,
        ticket.revision,
        1,
        &[RelocationChange {
            index: 0,
            data: Some(&sector),
        }],
    )?;
    block_router.check_import(import, ticket.revision, 1)?;
    block_router.publish_import(import, ticket.revision, 1)?;
    assert!(pool::block::get_block_volume(&shards[2].store, Some(block_shard), vol_imp)?.is_some());
    assert!(pool::block::get_block_volume(&shards[0].store, Some(block_shard), vol_imp)?.is_none());
    Ok(())
}

#[test]
fn multidisk_s3_cow_branch_object_router_resolves_per_dataset_shard() -> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let ds1 = fx.find_dataset_id_for_shard(1, 100);
    let inner: Arc<dyn ObjectService> =
        Arc::new(MicroStoreObjectRouter::new(Arc::clone(&fx.router)));
    let branched = BranchObjectRouter::with_microstore(inner, Arc::clone(&fx.router));

    // Put base object on main (routed to shard[1]).
    branched.put_object_bytes(ds1, "doc.txt", b"main-v1", ObjectCondition::Any, b"m1")?;

    // Create branch on shard[1]'s BranchStore.
    let shards = fx.router.shards();
    let bs = BranchStore::new(Arc::clone(&shards[1].store));
    let branch_id = BranchId::parse("feat-s1")?;
    bs.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("test-bucket".into()),
        as_of: None,
    })?;

    let sel = BranchSelector {
        branch_name: Some(branch_id.as_str().to_owned()),
        as_of_ms: None,
    };
    let br_key = objects::encode_branch_object_key(&sel, "doc.txt")?;
    branched.put_object_bytes(ds1, &br_key, b"branch-v2", ObjectCondition::Any, b"b2")?;

    // Main still reads main-v1; branch reads branch-v2.
    let main_info = branched.head_object(ds1, "doc.txt")?;
    let mut main_buf = Vec::new();
    branched.get_range(&main_info, 0, main_info.size, &mut main_buf)?;
    assert_eq!(main_buf, b"main-v1");

    let br_info = branched.head_object(ds1, &br_key)?;
    let mut br_buf = Vec::new();
    branched.get_range(&br_info, 0, br_info.size, &mut br_buf)?;
    assert_eq!(br_buf, b"branch-v2");

    // Shard 0 must have zero objects for ds1.
    assert!(
        shards[0]
            .pool
            .user_objects()
            .head_object(ds1, "doc.txt")
            .is_err()
    );
    Ok(())
}

#[test]
fn multidisk_housekeeping_gc_and_scrub_run_across_all_shards() -> Result<()> {
    let fx = MultiDiskFixture::open(2)?;
    let ds1 = fx.find_dataset_id_for_shard(1, 50);
    let obj_router = MicroStoreObjectRouter::new(Arc::clone(&fx.router));
    obj_router.put_object_bytes(ds1, "live", b"hello-shard-1", ObjectCondition::Any, b"")?;

    let gc_config = OnlineGcConfig::default();
    let primary_gc = Arc::new(OnlineGcEngine::for_runtime(
        fx.owner.runtime().clone(),
        gc_config.clone(),
    )?);
    let scrub_iops_limit = Arc::new(AtomicU32::new(0));
    let scrub_config = ScrubConfig {
        source: "test-agent".into(),
        ..ScrubConfig::default()
    };
    let primary_scrubber = Arc::new(
        BitRotScrubber::with_config(fx.owner.raw_store(), scrub_config.clone())?
            .with_dynamic_iops_limit(Arc::clone(&scrub_iops_limit)),
    );
    let router_slot = Arc::new(ArcSwapOption::new(Some(Arc::clone(&fx.router))));
    let housekeeping = NodeHousekeeping::new(NodeHousekeepingParams {
        primary_store_id: fx.owner.raw_store().id(),
        primary_gc,
        primary_scrubber,
        router: router_slot,
        gc_config,
        scrub_config,
        scrub_iops_limit,
    });

    let gc_report = housekeeping.run_gc_once(OnlineGcRequest::default())?;
    assert!(gc_report.ran);
    // Primary + 2 MicroStoreShards = 3 independent GC engines executed.
    assert_eq!(housekeeping.online_gc_snapshot().runs_total, 3);

    let scrub_report = housekeeping.scrub_once(None)?;
    assert_eq!(scrub_report.corruptions_detected, 0);
    assert!(scrub_report.extents_checked > 0);
    Ok(())
}
