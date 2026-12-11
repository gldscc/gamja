use super::{
    ReconcileReport, SagaFaultAction, StackBranchDeps, StackBranchService,
    TrustedPeerStackAuthorizer,
};
use crate::{
    catalog::{AgentBranchRpc, BranchObjectRouter, Catalog, MicroStoreBranchRouter},
    runtime::microstore_routing::{MicroStoreObjectRouter, MicroStoreTableRouter},
    table_runtime::TableRuntimeConfig,
};
use contracts::{
    ObjectService,
    branch::{AsOfPoint, BranchSelector},
    branch_rpc::{StackBranchRpcReq, StackBranchRpcResp},
    branch_stack::{
        CreateStackReq, ListStackReq, MemberService, MemberSpec, PageReq, STACK_SAGA_LEASE_MS,
        StackAuthContext, StackBranchAuthorizer, StackBranchError, StackBranchPort, StackState,
    },
    containers::{Create as CreateContainer, Directory, Kind as ContainerKind, UploadActivity},
    iam_actions::{branch as branch_act, dynamodb, gamjavector, s3},
    slab::SlabPort,
    table::{
        AttributeType, AttributeValue, DistanceMetric, GetItemReq, Item, KeyAttribute, KeyScalar,
        KeySchema, PlatformTableEnsurePort, ProvisionedThroughput, PutItemReq, QuantizationKind,
        ReturnValues, TableBranchContext, TableKey, TablePort, TableSpec, VectorIndexSpec,
        VectorQueryReq,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result, time::Clock};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};
use transport::BranchRpcHandler;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct FakeClock(AtomicU64);
impl FakeClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }
    fn advance(&self, delta_ms: u64) -> u64 {
        self.0.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

struct AllowSetAuthorizer {
    allowed: BTreeSet<(String, String)>,
}

impl AllowSetAuthorizer {
    fn new(pairs: &[(&str, &str)]) -> Arc<Self> {
        Arc::new(Self {
            allowed: pairs
                .iter()
                .map(|(a, r)| ((*a).to_owned(), (*r).to_owned()))
                .collect(),
        })
    }
}

impl StackBranchAuthorizer for AllowSetAuthorizer {
    fn authorize(&self, _ctx: &StackAuthContext, action: &str, resource_arn: &str) -> bool {
        self.allowed
            .contains(&(action.to_owned(), resource_arn.to_owned()))
    }
}

struct K4Parts {
    workers: crate::lifecycle::ApprovalWorkers,
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    table_router: Arc<MicroStoreTableRouter>,
    branch_router: Arc<MicroStoreBranchRouter>,
    objects: Arc<BranchObjectRouter>,
    slab: Arc<dyn SlabPort>,
    stack: Arc<StackBranchService>,
}

struct K4Fixture {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
    clock: Arc<FakeClock>,
    workers: Option<crate::lifecycle::ApprovalWorkers>,
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    table_router: Arc<MicroStoreTableRouter>,
    branch_router: Arc<MicroStoreBranchRouter>,
    objects: Arc<BranchObjectRouter>,
    slab: Arc<dyn SlabPort>,
    stack: Arc<StackBranchService>,
}

impl K4Fixture {
    fn open_new(start_ms: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let clock = FakeClock::new(start_ms);
        let parts = Self::open_at(&root, Arc::clone(&clock), None);
        Self {
            _dir: dir,
            root,
            clock,
            workers: Some(parts.workers),
            router: parts.router,
            catalog: parts.catalog,
            table_router: parts.table_router,
            branch_router: parts.branch_router,
            objects: parts.objects,
            slab: parts.slab,
            stack: parts.stack,
        }
    }

    fn open_at(
        root: &Path,
        clock: Arc<FakeClock>,
        fault_hook: Option<super::SagaFaultHook>,
    ) -> K4Parts {
        let fabric = Arc::new(
            replication::slab::SlabFabric::open_embedded_image(
                root.join("slabs.img"),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                None,
            )
            .unwrap(),
        );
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
        let router = Arc::new(
            MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                disks,
                16 << 20,
                Some(fabric),
            )
            .unwrap(),
        );
        assert_eq!(router.shards().len(), 4);
        let workers = {
            let shards_guard = router.shards();
            let owner_specs: Vec<(&pool::approval::Owner, usize)> = shards_guard
                .iter()
                .map(|shard| (shard.owner.as_ref(), 1))
                .collect();
            crate::lifecycle::ApprovalWorkers::start(&owner_specs).unwrap()
        };
        let config = toml::from_str("devices = []").unwrap();
        let catalog = Catalog::open(
            Arc::clone(&router.primary_shard().owner),
            Arc::clone(&router),
            &config,
            None,
            Arc::new(NoUploads),
        )
        .unwrap();
        let table_router = Arc::new(MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig::default(),
            Arc::clone(&slab),
            None,
        ));
        let branch_router = Arc::new(MicroStoreBranchRouter::new(
            Arc::clone(&router),
            Arc::clone(&catalog),
            Arc::clone(&table_router),
        ));
        let local_objects: Arc<dyn ObjectService> =
            Arc::new(MicroStoreObjectRouter::new(Arc::clone(&router)));
        let objects = Arc::new(BranchObjectRouter::with_microstore(
            local_objects,
            Arc::clone(&router),
        ));
        let table_port: Arc<dyn TablePort> = Arc::clone(&table_router) as Arc<dyn TablePort>;
        let ensure_port: Arc<dyn PlatformTableEnsurePort> =
            Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>;
        let mut svc = StackBranchService::new(StackBranchDeps {
            branch_router: Arc::clone(&branch_router),
            catalog: Arc::clone(&catalog),
            table_router: Arc::clone(&table_router),
            table_port,
            ensure_port,
        })
        .with_authorizer(Arc::new(TrustedPeerStackAuthorizer))
        .with_clock(clock as Arc<dyn Clock>);
        if let Some(hook) = fault_hook {
            svc = svc.with_fault_hook(hook);
        }
        K4Parts {
            workers,
            router,
            catalog,
            table_router,
            branch_router,
            objects,
            slab,
            stack: Arc::new(svc),
        }
    }

    fn reopen_clean(&mut self) {
        let root = self.root.clone();
        let clock = Arc::clone(&self.clock);
        // Shut down approval workers & drop old storage handles before reopening on-disk images.
        self.workers = None;
        let dummy_dir = tempfile::tempdir().unwrap();
        let dummy = Self::open_at(dummy_dir.path(), Arc::clone(&clock), None);
        self.stack = dummy.stack;
        self.objects = dummy.objects;
        self.branch_router = dummy.branch_router;
        self.table_router = dummy.table_router;
        self.catalog = dummy.catalog;
        self.router = dummy.router;
        self.slab = dummy.slab;
        drop(dummy.workers);
        drop(dummy_dir);

        let parts = Self::open_at(&root, clock, None);
        self.workers = Some(parts.workers);
        self.router = parts.router;
        self.catalog = parts.catalog;
        self.table_router = parts.table_router;
        self.branch_router = parts.branch_router;
        self.objects = parts.objects;
        self.slab = parts.slab;
        self.stack = parts.stack;
    }

    fn create_bucket(&self, name: &str) -> DatasetId {
        self.catalog
            .create(CreateContainer {
                kind: ContainerKind::Bucket,
                name: name.to_owned(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })
            .unwrap();
        self.catalog.bucket(name).unwrap()
    }

    fn create_kv_table(&self, name: &str) -> contracts::table::TableId {
        self.table_router
            .create_table(&TableSpec {
                name: name.to_owned(),
                ownership: Default::default(),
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
                    read_capacity_units: 0,
                    write_capacity_units: 0,
                },
                created_at_ms: 0,
                incarnation: 0,
            })
            .unwrap()
            .id
    }

    fn create_vector_table(&self, name: &str) -> contracts::table::TableId {
        self.table_router
            .create_table(&TableSpec {
                name: name.to_owned(),
                ownership: Default::default(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: Vec::new(),
                vector_indexes: vec![VectorIndexSpec {
                    name: "emb_idx".into(),
                    vector_attr: "emb".into(),
                    dimension: 4,
                    metric: DistanceMetric::Cosine,
                    quantization: QuantizationKind::Float32,
                    nlist: 1,
                }],
                sparse_indexes: Vec::new(),
                payload_indexes: Vec::new(),
                multi_vector_indexes: Vec::new(),
                ttl: None,
                throughput: ProvisionedThroughput {
                    read_capacity_units: 0,
                    write_capacity_units: 0,
                },
                created_at_ms: 0,
                incarnation: 0,
            })
            .unwrap()
            .id
    }

    fn put_table_str(&self, table_id: contracts::table::TableId, pk: &str, val: &str) {
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
        item.insert("val".into(), AttributeValue::S(val.to_owned()));
        self.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn put_vector_item(&self, table_id: contracts::table::TableId, pk: &str, emb: Vec<f32>) {
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
        item.insert("emb".into(), AttributeValue::V(emb));
        self.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn read_object_bytes(&self, ds: DatasetId, key: &str) -> Result<Vec<u8>> {
        let reply = self.objects.open_read(ds, key).ok_or(Error::NotFound)??;
        let mut buf = Vec::new();
        reply.body.copy(0, reply.object.size, &mut buf)?;
        Ok(buf)
    }

    fn kv_key_set_across_all_shards(&self) -> BTreeSet<Vec<u8>> {
        let mut keys = BTreeSet::new();
        for shard in self.router.shards().iter() {
            let snap = shard.raw_store().snapshot().unwrap();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = snap.scan_prefix(b"", cursor.as_deref(), 128).unwrap();
                for (k, _) in &page.entries {
                    keys.insert(k.clone());
                }
                let Some(next) = page.next_cursor.clone() else {
                    break;
                };
                cursor = Some(next);
            }
        }
        keys
    }
}

fn alice_ctx() -> StackAuthContext {
    StackAuthContext::new("alice", "root", "us-east-1")
}

#[test]
fn reconcile_unprovisioned_registry_is_read_only() {
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let name =
        contracts::table::TableName::parse(contracts::table::platform_specs::BRANCH_STACKS_TABLE)
            .unwrap();
    assert!(matches!(
        fx.table_router.get_table_schema_by_name(&name),
        Err(Error::NotFound)
    ));
    let before = fx.kv_key_set_across_all_shards();

    assert_eq!(
        fx.stack.reconcile_once().unwrap(),
        ReconcileReport::default()
    );
    assert!(matches!(
        fx.table_router.get_table_schema_by_name(&name),
        Err(Error::NotFound)
    ));
    assert_eq!(fx.kv_key_set_across_all_shards(), before);
}

#[test]
fn ac1_stack_point_in_time_isolation_across_s3_table_and_vector_k4() {
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let bucket_ds = fx.create_bucket("photos");
    let orders_tid = fx.create_kv_table("orders");
    let vec_tid = fx.create_vector_table("embeddings");

    // Pre-branch writes on `main`.
    fx.objects
        .put_object_bytes(
            bucket_ds,
            "doc.txt",
            b"v1-before",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    fx.put_table_str(orders_tid, "ord-1", "v1-before");
    fx.put_vector_item(vec_tid, "vec-1", vec![1.0, 0.0, 0.0, 0.0]);

    fx.clock.advance(1_000);
    let ctx = alice_ctx();
    let created = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "snap-1".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "photos"),
                    MemberSpec::new(MemberService::Table, "orders"),
                    MemberSpec::new(MemberService::Vector, "embeddings"),
                ],
                as_of: AsOfPoint::Latest,
            },
        )
        .unwrap();

    assert_eq!(created.state, StackState::Ready);
    assert_eq!(created.members.len(), 3);
    assert_eq!(created.arn, "arn:gamja:branch:us-east-1:root:stack/snap-1");
    for member in &created.members {
        assert_eq!(
            member.base_timestamp_ms, created.as_of_ms,
            "every member base_timestamp_ms must equal stack.as_of_ms"
        );
    }

    // Post-as_of writes to `main` across all three services.
    fx.clock.advance(2_000);
    fx.objects
        .put_object_bytes(bucket_ds, "after.txt", b"v2-new", ObjectCondition::Any, &[])
        .unwrap();
    fx.objects
        .put_object_bytes(
            bucket_ds,
            "doc.txt",
            b"v2-overwritten",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    fx.put_table_str(orders_tid, "ord-2", "v2-new");
    fx.put_table_str(orders_tid, "ord-1", "v2-overwritten");
    fx.put_vector_item(vec_tid, "vec-2", vec![0.0, 1.0, 0.0, 0.0]);

    // Verify S3 member branch isolation.
    let s3_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::S3)
        .unwrap();
    let s3_sel = BranchSelector {
        branch_name: Some(s3_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let br_doc = objects::encode_branch_object_key(&s3_sel, "doc.txt").unwrap();
    let br_after = objects::encode_branch_object_key(&s3_sel, "after.txt").unwrap();
    assert_eq!(
        fx.read_object_bytes(bucket_ds, &br_doc).unwrap(),
        b"v1-before"
    );
    assert!(matches!(
        fx.objects.head_object(bucket_ds, &br_after),
        Err(Error::NotFound)
    ));
    let br_prefix = objects::encode_branch_object_key(&s3_sel, "").unwrap();
    let br_list = fx
        .objects
        .list_objects(bucket_ds, &br_prefix, None, 32)
        .unwrap();
    assert_eq!(br_list.objects.len(), 1);
    assert!(br_list.objects[0].key.ends_with("doc.txt"));

    // Verify Table member branch isolation.
    let tbl_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    let tbl_rt = fx.table_router.engine_for_table(orders_tid).unwrap();
    let tbl_ctx = TableBranchContext {
        branch_name: Some(tbl_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let ord1 = tbl_rt
        .get_item_branch(
            &GetItemReq {
                table_id: orders_tid,
                key: TableKey {
                    pk: KeyScalar::String("ord-1".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&tbl_ctx),
        )
        .unwrap()
        .item
        .expect("ord-1 must exist on branch");
    assert_eq!(
        ord1.get("val"),
        Some(&AttributeValue::S("v1-before".into()))
    );
    let ord2 = tbl_rt
        .get_item_branch(
            &GetItemReq {
                table_id: orders_tid,
                key: TableKey {
                    pk: KeyScalar::String("ord-2".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&tbl_ctx),
        )
        .unwrap()
        .item;
    assert!(
        ord2.is_none(),
        "post-as_of table write must be invisible on branch"
    );

    // Verify Vector table member branch isolation (point get + vector search).
    let vec_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::Vector)
        .unwrap();
    let vec_rt = fx.table_router.engine_for_table(vec_tid).unwrap();
    let vec_ctx = TableBranchContext {
        branch_name: Some(vec_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let v2 = vec_rt
        .get_item_branch(
            &GetItemReq {
                table_id: vec_tid,
                key: TableKey {
                    pk: KeyScalar::String("vec-2".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&vec_ctx),
        )
        .unwrap()
        .item;
    assert!(
        v2.is_none(),
        "post-as_of vector item must be invisible on branch"
    );
    let vq = vec_rt
        .vector_query_branch(
            &VectorQueryReq {
                table_id: vec_tid,
                index_name: "emb_idx".into(),
                partition_key: None,
                vector: vec![0.0, 1.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: true,
                include_vector: false,
                include_item: true,
            },
            Some(&vec_ctx),
        )
        .unwrap();
    assert!(
        vq.hits.iter().all(|h| {
            h.item.as_ref().and_then(|item| item.get("pk"))
                != Some(&AttributeValue::S("vec-2".into()))
        }),
        "post-as_of vector must not appear in branch vector_query"
    );

    // List with prefix & cursor pagination + /v1/branch/stack RPC round-trip.
    fx.stack
        .create(
            &ctx,
            CreateStackReq {
                name: "snap-2".into(),
                members: vec![MemberSpec::new(MemberService::S3, "photos")],
                as_of: AsOfPoint::Latest,
            },
        )
        .unwrap();
    let page1 = fx
        .stack
        .list(
            &ctx,
            ListStackReq {
                prefix: Some("snap-".into()),
                page: PageReq {
                    limit: Some(1),
                    cursor: None,
                },
            },
        )
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].name, "snap-1");
    assert!(page1.next_cursor.is_some());
    let page2 = fx
        .stack
        .list(
            &ctx,
            ListStackReq {
                prefix: Some("snap-".into()),
                page: PageReq {
                    limit: Some(1),
                    cursor: page1.next_cursor,
                },
            },
        )
        .unwrap();
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].name, "snap-2");

    // Verify AgentBranchRpc::handle_stack_branch delegates cleanly.
    let rpc = AgentBranchRpc::new(
        Arc::clone(&fx.branch_router),
        Arc::clone(&fx.slab),
        Arc::clone(&fx.table_router),
        None,
        Arc::clone(&fx.stack),
    );
    match rpc
        .handle_stack_branch(StackBranchRpcReq::Get {
            ctx: ctx.clone(),
            name: "snap-1".into(),
        })
        .unwrap()
    {
        StackBranchRpcResp::Stack(Ok(s)) => assert_eq!(s.name, "snap-1"),
        other => panic!("unexpected RPC reply: {other:?}"),
    }

    // Delete both stacks -> zero leftover rows and zero leftover member branches.
    fx.stack.delete(&ctx, "snap-1").unwrap();
    fx.stack.delete(&ctx, "snap-2").unwrap();
    assert!(matches!(
        fx.stack.get(&ctx, "snap-1"),
        Err(StackBranchError::StackNotFound(_))
    ));
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
}

#[test]
fn ac2_step2_fault_compensates_and_step1_crash_resumes_after_lease() {
    let mut fx = K4Fixture::open_new(1_700_000_010_000);
    fx.create_bucket("photos");
    let orders_tid = fx.create_kv_table("orders");
    fx.create_vector_table("embeddings");
    fx.put_table_str(orders_tid, "k1", "before-crash");

    let ctx = alice_ctx();
    let members = vec![
        MemberSpec::new(MemberService::S3, "photos"),
        MemberSpec::new(MemberService::Table, "orders"),
        MemberSpec::new(MemberService::Vector, "embeddings"),
    ];

    // Part A: failure injected at step 2 leaves no member branches behind and stack is Failed.
    let failing_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_authorizer(Arc::new(TrustedPeerStackAuthorizer))
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|step, _| {
        if step == 2 {
            SagaFaultAction::FailMember("injected disk fault at step 2".into())
        } else {
            SagaFaultAction::Continue
        }
    }));

    let err = failing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "fault-step2".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StackBranchError::MemberCreateFailed { .. }));

    drop(failing_svc);
    let failed = fx.stack.get(&ctx, "fault-step2").unwrap();
    assert_eq!(failed.state, StackState::Failed);
    assert!(
        failed
            .error
            .as_deref()
            .is_some_and(|m| m.contains("injected disk fault at step 2")),
        "Failed stack must preserve error: {:?}",
        failed.error
    );
    assert!(
        fx.branch_router.list_branches(None).unwrap().is_empty(),
        "step-2 failure compensation must leave 0 member branches"
    );
    fx.stack.delete(&ctx, "fault-step2").unwrap();

    // Part B1: crash after step 1 -> process restart -> resumed to Ready by next `get` after 15s lease.
    let crashing_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_authorizer(Arc::new(TrustedPeerStackAuthorizer))
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|step, _| {
        if step == 1 {
            SagaFaultAction::SimulateCrash
        } else {
            SagaFaultAction::Continue
        }
    }));
    let crash_err = crashing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "crash-get".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
            },
        )
        .unwrap_err();
    assert!(matches!(crash_err, StackBranchError::Internal(_)));
    drop(crashing_svc);

    // Simulate process restart on the same disk directory.
    fx.reopen_clean();
    // Mutate `orders` on `main` during the crash window (after `as_of_ms`).
    let orders_after_reopen = fx
        .table_router
        .get_table_schema_by_name(&contracts::table::TableName::parse("orders").unwrap())
        .unwrap()
        .id;
    fx.put_table_str(orders_after_reopen, "k-during-crash", "must-not-appear");

    // Before 15s lease expires, `get` observes `Creating` at step 1.
    fx.clock.advance(5_000);
    let mid = fx.stack.get(&ctx, "crash-get").unwrap();
    assert_eq!(mid.state, StackState::Creating);
    assert_eq!(mid.step, 1);

    // After 15s lease expires, next `get` resumes saga to Ready!
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    let resumed = fx.stack.get(&ctx, "crash-get").unwrap();
    assert_eq!(resumed.state, StackState::Ready);
    assert_eq!(resumed.members.len(), 3);
    for m in &resumed.members {
        assert_eq!(m.base_timestamp_ms, resumed.as_of_ms);
    }
    // Even member 1 (created AFTER the crash) must not see writes made during the crash window.
    let tbl_member = resumed
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    let tbl_rt = fx
        .table_router
        .engine_for_table(orders_after_reopen)
        .unwrap();
    let leak = tbl_rt
        .get_item_branch(
            &GetItemReq {
                table_id: orders_after_reopen,
                key: TableKey {
                    pk: KeyScalar::String("k-during-crash".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&TableBranchContext {
                branch_name: Some(tbl_member.branch_id.to_string()),
                as_of_ms: None,
            }),
        )
        .unwrap()
        .item;
    assert!(
        leak.is_none(),
        "write during crash window must remain invisible to resumed member"
    );

    // Part B2: crash after step 1 -> resumed to Ready by `reconcile_once()` after 15s lease.
    let crashing_svc2 = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_authorizer(Arc::new(TrustedPeerStackAuthorizer))
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|step, _| {
        if step == 1 {
            SagaFaultAction::SimulateCrash
        } else {
            SagaFaultAction::Continue
        }
    }));
    let _ = crashing_svc2
        .create(
            &ctx,
            CreateStackReq {
                name: "crash-tick".into(),
                members,
                as_of: AsOfPoint::Latest,
            },
        )
        .unwrap_err();
    drop(crashing_svc2);

    // The worker must recover the existing registry without an in-memory table id.
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let report = fx.stack.reconcile_once().unwrap();
    assert_eq!(
        report,
        ReconcileReport {
            resumed_creating: 1,
            resumed_deleting: 0,
            errors: 0,
        }
    );
    let ready = fx.stack.get(&ctx, "crash-tick").unwrap();
    assert_eq!(ready.state, StackState::Ready);
}

#[test]
fn ac3_concurrent_creates_same_name_exactly_one_succeeds() {
    let fx = K4Fixture::open_new(1_700_000_020_000);
    fx.create_bucket("photos");
    fx.create_kv_table("orders");

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let svc = Arc::clone(&fx.stack);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let ctx = alice_ctx();
            let req = CreateStackReq {
                name: "race-stack".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "photos"),
                    MemberSpec::new(MemberService::Table, "orders"),
                ],
                as_of: AsOfPoint::Latest,
            };
            b.wait();
            svc.create(&ctx, req)
        }));
    }

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let exists_count = results
        .iter()
        .filter(|r| matches!(r, Err(StackBranchError::StackExists(n)) if n == "race-stack"))
        .count();
    assert_eq!(ok_count, 1, "expected exactly 1 winner, got {results:?}");
    assert_eq!(
        exists_count, 1,
        "expected exactly 1 StackExists loser, got {results:?}"
    );
}

#[test]
fn ac4_iam_denial_creates_nothing() {
    let fx = K4Fixture::open_new(1_700_000_030_000);
    fx.create_bucket("photos");
    fx.create_kv_table("orders");
    fx.create_vector_table("embeddings");

    let ctx = alice_ctx();
    let req = CreateStackReq {
        name: "denied-stack".into(),
        members: vec![
            MemberSpec::new(MemberService::S3, "photos"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ],
        as_of: AsOfPoint::Latest,
    };

    let make_svc = |authz: Arc<dyn StackBranchAuthorizer>| {
        StackBranchService::new(StackBranchDeps {
            branch_router: Arc::clone(&fx.branch_router),
            catalog: Arc::clone(&fx.catalog),
            table_router: Arc::clone(&fx.table_router),
            table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
            ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
        })
        .with_authorizer(authz)
        .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    };

    // Case 1: missing `branch:CreateBranch`, even with read access on all members.
    let no_branch_create = make_svc(AllowSetAuthorizer::new(&[
        (s3::GET_OBJECT, "arn:gamja:s3:::photos/*"),
        (
            dynamodb::GET_ITEM,
            "arn:gamja:table:us-east-1:root:table/orders",
        ),
        (
            gamjavector::QUERY,
            "arn:gamja:table:us-east-1:root:table/embeddings",
        ),
    ]));
    assert!(matches!(
        no_branch_create.create(&ctx, req.clone()),
        Err(StackBranchError::Unauthorized(_))
    ));

    // Case 2: has `branch:CreateBranch` + table/vector read, but missing `s3:GetObject`.
    let no_s3_read = make_svc(AllowSetAuthorizer::new(&[
        (
            branch_act::CREATE_BRANCH,
            "arn:gamja:branch:us-east-1:root:stack/denied-stack",
        ),
        (
            dynamodb::GET_ITEM,
            "arn:gamja:table:us-east-1:root:table/orders",
        ),
        (
            gamjavector::QUERY,
            "arn:gamja:table:us-east-1:root:table/embeddings",
        ),
    ]));
    assert!(matches!(
        no_s3_read.create(&ctx, req.clone()),
        Err(StackBranchError::Unauthorized(_))
    ));

    // Case 3: default fail-closed authorizer (no `.with_authorizer(...)`).
    let default_deny = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    });
    assert!(matches!(
        default_deny.create(&ctx, req),
        Err(StackBranchError::Unauthorized(_))
    ));

    // Verify NOTHING was created: 0 registry rows and 0 member branches.
    assert!(
        fx.stack
            .list(&ctx, ListStackReq::default())
            .unwrap()
            .items
            .is_empty()
    );
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
}

#[test]
fn ac6_five_member_stack_touches_o_members_metadata_keys_and_copies_no_data() {
    let measure = |items_per_member: usize| -> (usize, usize, usize, usize, usize) {
        let fx = K4Fixture::open_new(1_700_000_040_000);
        let b1 = fx.create_bucket("bucket-1");
        let b2 = fx.create_bucket("bucket-2");
        let t1 = fx.create_kv_table("table-1");
        let t2 = fx.create_kv_table("table-2");
        let v1 = fx.create_vector_table("vector-1");

        let payload = vec![b'X'; 4096];
        for i in 0..items_per_member {
            let k = format!("item-{i:03}");
            fx.objects
                .put_object_bytes(b1, &k, &payload, ObjectCondition::Any, &[])
                .unwrap();
            fx.objects
                .put_object_bytes(b2, &k, &payload, ObjectCondition::Any, &[])
                .unwrap();
            fx.put_table_str(t1, &k, "payload-data");
            fx.put_table_str(t2, &k, "payload-data");
            fx.put_vector_item(v1, &k, vec![1.0, i as f32 * 0.01, 0.0, 0.0]);
        }

        // Warm up `_gamja.branch.stacks` table schema so we measure stack creation itself.
        let ctx = alice_ctx();
        let _ = fx.stack.list(&ctx, ListStackReq::default()).unwrap();
        let stacks_tid = fx
            .table_router
            .get_table_schema_by_name(
                &contracts::table::TableName::parse(
                    contracts::table::platform_specs::BRANCH_STACKS_TABLE,
                )
                .unwrap(),
            )
            .unwrap()
            .id;

        let tbl_prefix = |tid: contracts::table::TableId| {
            let mut p = Vec::with_capacity(13);
            p.extend_from_slice(b"\x82tbl/");
            p.extend_from_slice(&tid.0.to_be_bytes());
            p
        };
        let p_stacks = tbl_prefix(stacks_tid);
        let p_t1 = tbl_prefix(t1);
        let p_t2 = tbl_prefix(t2);
        let p_v1 = tbl_prefix(v1);

        let before = fx.kv_key_set_across_all_shards();
        let created = fx
            .stack
            .create(
                &ctx,
                CreateStackReq {
                    name: "five-members".into(),
                    members: vec![
                        MemberSpec::new(MemberService::S3, "bucket-1"),
                        MemberSpec::new(MemberService::S3, "bucket-2"),
                        MemberSpec::new(MemberService::Table, "table-1"),
                        MemberSpec::new(MemberService::Table, "table-2"),
                        MemberSpec::new(MemberService::Vector, "vector-1"),
                    ],
                    as_of: AsOfPoint::Latest,
                },
            )
            .unwrap();
        let after = fx.kv_key_set_across_all_shards();
        assert_eq!(created.state, StackState::Ready);
        assert_eq!(created.members.len(), 5);

        let mut branch_meta = 0usize;
        let mut stack_rows = 0usize;
        let mut branch_hist = 0usize;
        let mut member_data_copies = 0usize;
        for k in after.difference(&before) {
            if k.starts_with(b"\x82branch/")
                || k.starts_with(b"\x82branch_pin/")
                || k.starts_with(b"\x82branch_state/")
                || k.starts_with(b"\x82branch_ts/")
            {
                branch_meta += 1;
            } else if k.starts_with(&p_stacks) {
                stack_rows += 1;
            } else if k.starts_with(b"\x82branch_hist/") {
                branch_hist += 1;
            } else if k.starts_with(b"\x82branch_kv/")
                || k.starts_with(b"\x82obj/")
                || k.starts_with(&p_t1)
                || k.starts_with(&p_t2)
                || k.starts_with(&p_v1)
            {
                member_data_copies += 1;
            }
        }
        let branch_core = after
            .difference(&before)
            .filter(|k| k.starts_with(b"\x82branch/"))
            .count();
        (
            branch_core,
            branch_meta,
            stack_rows,
            branch_hist,
            member_data_copies,
        )
    };

    // Compare 2 items/member (10 items) vs 40 items/member (200 items, 20x data):
    // stack creation must copy 0 data keys and touch only O(members) metadata keys.
    let (core_s, meta_s, rows_s, hist_s, copies_s) = measure(2);
    let (core_l, meta_l, rows_l, hist_l, copies_l) = measure(40);
    assert_eq!(core_s, 5, "expected exactly 1 branch meta key per member");
    assert_eq!(core_l, 5, "expected exactly 1 branch meta key per member");
    assert_eq!(rows_s, 3, "expected 1 stack base row + 2 GSI rows");
    assert_eq!(rows_l, 3, "expected 1 stack base row + 2 GSI rows");
    assert_eq!(copies_s, 0, "stack create must copy zero member data keys");
    assert_eq!(copies_l, 0, "stack create must copy zero member data keys");
    assert!(
        meta_s <= 35 && meta_l <= 35,
        "branch metadata keys must be O(members) <= 35 (small={meta_s}, large={meta_l})"
    );
    assert!(
        hist_s <= 35 && hist_l <= 35,
        "stack-row COW history keys must be O(members) <= 35 (small={hist_s}, large={hist_l})"
    );
}
