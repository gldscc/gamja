#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{io::Read, path::Path};

use contracts::slab::{CompactReport, ExtentPtr, SlabPort};
use contracts::table::*;
use model::{Error, Result, cdc::Sketch};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

use super::*;

const SHARD_COUNT: usize = 4;
const FUNCTIONS_TABLE: TableId = TableId(1);
const VERSIONS_TABLE: TableId = TableId(2);
const ALIASES_TABLE: TableId = TableId(3);

// These small metadata records fit inline. Fail if the fixture ever needs a slab.
struct InlineOnly;

impl SlabPort for InlineOnly {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        unreachable!("metadata must fit inline")
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        unreachable!("metadata must fit inline")
    }
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        unreachable!("metadata must fit inline")
    }
    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        unreachable!("metadata must fit inline")
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        unreachable!("metadata must fit inline")
    }
    fn compact(&self) -> Result<CompactReport> {
        unreachable!("metadata must fit inline")
    }
}

/// Routes requests to four independent volume images, with Lambda tables on
/// distinct shards. The table engines perform all actual writes and locking.
struct ShardedTables([TableEngine; SHARD_COUNT]);

impl ShardedTables {
    fn open(dir: &Path) -> Arc<Self> {
        let tables = Arc::new(Self(std::array::from_fn(|shard| {
            let path = dir.join(format!("shard-{shard}.img"));
            let group = if path.exists() {
                Group::open(&[path]).unwrap()
            } else {
                Group::create_image(path, 32 << 20).unwrap()
            };
            TableEngine::new(
                Arc::new(Store::new(group, Limits::default()).unwrap()),
                Arc::new(InlineOnly),
            )
        })));

        for (index, spec) in function_platform_table_specs().iter().enumerate() {
            let id = TableId(index as u64 + 1);
            let engine = tables.engine(id);
            let schema = spec.to_table_schema(id, model::time::now_ms()).unwrap();
            match engine.get_table_schema(id) {
                Err(Error::NotFound) => engine.create_table(&schema).unwrap(),
                result => assert!(spec.matches_existing(&result.unwrap())),
            }
        }
        tables
    }

    fn engine(&self, table: TableId) -> &TableEngine {
        &self.0[(table.get() as usize - 1) % SHARD_COUNT]
    }
}

impl PlatformTableEnsurePort for ShardedTables {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let specs = function_platform_table_specs();
        let mut tables = Vec::new();
        for spec in &req.tables {
            let index = specs
                .iter()
                .position(|entry| entry.name == spec.name)
                .unwrap();
            tables.extend(
                self.0[index % SHARD_COUNT]
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?
                    .tables,
            );
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

impl TablePort for ShardedTables {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.engine(req.table_id).put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.engine(req.table_id).get_item(req)
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        unreachable!()
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.engine(req.table_id).delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.engine(req.table_id).query(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let mut tables = Vec::new();
        for entry in &req.tables {
            tables.extend(
                self.engine(entry.table_id)
                    .batch_get(&BatchGetReq {
                        tables: vec![entry.clone()],
                    })?
                    .tables,
            );
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        unreachable!()
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let first = req.items[0].table_id();
        if req.items.iter().all(|action| action.table_id() == first) {
            return self.engine(first).transact_write(req);
        }
        if req.items.iter().any(|a| a.table_id() == FUNCTIONS_TABLE) {
            assert_eq!(req.items.last().unwrap().table_id(), FUNCTIONS_TABLE);
        }

        // Exercise the agent router's protocol: prepare each action, abort the
        // prepared prefix on rejection, and commit in original request order.
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let tx_id = TransactId(id);
        let mut prepared = Vec::new();
        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let engine = self.engine(table_id);
            let partition_id = PartitionId(index as u64 + 1);
            if let Err(error) = engine.prepare_transact_item(&PrepareTransactReq {
                tx_id,
                partition_id,
                action: action.clone(),
            }) {
                for (table_id, partition_id) in prepared {
                    self.engine(table_id).abort_transact(&AbortTransactReq {
                        tx_id,
                        table_id,
                        partition_id,
                    })?;
                }
                return Err(error);
            }
            prepared.push((table_id, partition_id));
        }
        for (table_id, partition_id) in prepared {
            self.engine(table_id).commit_transact(&CommitTransactReq {
                tx_id,
                table_id,
                partition_id,
            })?;
        }
        Ok(TransactWriteResp {
            committed_at_ms: model::time::now_ms(),
        })
    }

    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        unreachable!()
    }

    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        unreachable!()
    }

    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        unreachable!()
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine(table_id).table_metrics(table_id)
    }
}

fn service(
    tables: Arc<ShardedTables>,
    objects: Arc<MemObjects>,
) -> (Arc<TestService>, PlatformFunctionMetadataStore) {
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
            .unwrap();
    let service = FunctionService::new(
        "us-east-1",
        RuntimePolicyConfig::default(),
        store.clone(),
        ObjectCodeBundleStore::new(objects, DATASET, 1024),
        StubRuntime,
        Arc::new(NoopAsyncQueue),
    )
    .unwrap();
    (Arc::new(service), store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_update_tag_delete_leave_no_versions_or_blobs_on_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let tables = ShardedTables::open(dir.path());
    assert!(!std::ptr::eq(
        tables.engine(FUNCTIONS_TABLE),
        tables.engine(VERSIONS_TABLE)
    ));
    let objects = Arc::new(MemObjects::new());
    let (api, store) = service(tables.clone(), objects.clone());
    let create = json!({
        "FunctionName": "race", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04initial") },
    });
    let function = format!("{FUNCTIONS}/race");
    let versions = format!("{function}/versions");
    let code = format!("{function}/code");
    let aliases = format!("{function}/aliases");
    let tags = format!("/2017-03-31/tags/arn:aws:lambda:us-east-1:{NS}:function:race");
    let update = json!({"ZipFile": STANDARD.encode(b"PK\x03\x04replacement")});

    // Hold a real prepared lock to force both a cross-shard prepare rejection
    // and a single-row write rejection after the service has uploaded code.
    let created = request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
    let revision = &created["RevisionId"];
    assert!(revision.is_string());
    let engine = tables.engine(FUNCTIONS_TABLE);
    let tx_id = TransactId([1; 16]);
    let partition_id = PartitionId(1);
    engine
        .prepare_transact_item(&PrepareTransactReq {
            tx_id,
            partition_id,
            action: TransactWriteAction::ConditionCheck {
                table_id: FUNCTIONS_TABLE,
                key: TableKey {
                    pk: KeyScalar::String(NS.into()),
                    sk: Some(KeyScalar::String("race".into())),
                },
                condition: ConditionExpr {
                    expression: "attribute_exists(#pk)".into(),
                    expr_attr_names: [("#pk".into(), "namespace".into())].into(),
                    expr_attr_values: Default::default(),
                },
            },
        })
        .unwrap();
    request(
        &api,
        Method::POST,
        &versions,
        json!({"RevisionId": revision}),
        412,
    )
    .await;
    let mut locked_update = update.clone();
    locked_update["RevisionId"] = revision.clone();
    request(&api, Method::PUT, &code, locked_update, 412).await;
    assert_eq!(objects.len(), 1);
    engine
        .abort_transact(&AbortTransactReq {
            tx_id,
            table_id: FUNCTIONS_TABLE,
            partition_id,
        })
        .unwrap();
    assert!(store.get_version(NS, "race", 1).await.unwrap().is_none());

    for round in 0..16 {
        if round % 2 == 0 {
            request(&api, Method::POST, &versions, json!({}), 201).await;
            request(
                &api,
                Method::POST,
                &aliases,
                json!({"Name": "live", "FunctionVersion": "1"}),
                201,
            )
            .await;
            request(&api, Method::PUT, &code, update.clone(), 200).await;
        }
        let (published, updated, tagged, deleted) = tokio::join!(
            dispatch_request(&api, Method::POST, &versions, json!({})),
            dispatch_request(&api, Method::PUT, &code, update.clone()),
            dispatch_request(&api, Method::POST, &tags, json!({"Tags": {"run": "race"}})),
            dispatch_request(&api, Method::DELETE, &function, Value::Null),
        );
        for (operation, response, allowed) in [
            ("publish", published, &[201, 404, 409, 412][..]),
            ("update", updated, &[200, 404, 409, 412]),
            ("tag", tagged, &[204, 404, 412]),
            ("delete", deleted, &[204, 412]),
        ] {
            assert!(
                allowed.contains(&response.status.as_u16()),
                "round {round} {operation}: {} {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            );
        }
        if store.get_function(NS, "race").await.unwrap().is_some() {
            request(&api, Method::DELETE, &function, Value::Null, 204).await;
        }
        assert_eq!(objects.len(), 0, "round {round}: leaked code bundles");
        for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
            assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
        }
        request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
        assert_no_versions(&store).await;
    }

    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert_eq!(objects.len(), 0);
    drop((api, store, tables));

    let (api, reopened) = service(ShardedTables::open(dir.path()), objects.clone());
    request(&api, Method::POST, FUNCTIONS, create, 201).await;
    assert_no_versions(&reopened).await;
    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert!(objects.is_empty());
}

async fn assert_no_versions(store: &PlatformFunctionMetadataStore) {
    let versions = store.list_versions(NS, "race", None, 10).await.unwrap();
    assert!(versions.items.is_empty());
    assert!(!versions.has_more);
    for version in 1..=2 {
        assert!(
            store
                .get_version(NS, "race", version)
                .await
                .unwrap()
                .is_none()
        );
    }
}

struct DeleteOutage(ObjectCodeBundleStore);

#[async_trait]
impl CodeBundleStore for DeleteOutage {
    async fn put_bundle(
        &self,
        key: &str,
        bytes: Bytes,
    ) -> FunctionResult<function::ports::StoredBundleMeta> {
        self.0.put_bundle(key, bytes).await
    }

    async fn get_bundle(&self, key: &str) -> FunctionResult<Bytes> {
        self.0.get_bundle(key).await
    }

    async fn delete_bundles(&self, _: &[String]) -> FunctionResult<()> {
        Err(FunctionError::Service("object storage unavailable".into()))
    }
}

#[tokio::test]
async fn cleanup_survives_outage_and_gateway_restart_on_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let objects = Arc::new(MemObjects::new());
    let tables = ShardedTables::open(dir.path());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
            .unwrap();
    let api = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            DeleteOutage(ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024)),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let function = format!("{FUNCTIONS}/recover");
    request(&api, Method::POST, FUNCTIONS, json!({
        "FunctionName": "recover", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": {"ZipFile": STANDARD.encode(b"PK\x03\x04initial")}, "Publish": true,
    }), 201).await;
    request(
        &api,
        Method::PUT,
        &format!("{function}/code"),
        json!({
            "ZipFile": STANDARD.encode(b"PK\x03\x04replacement"),
        }),
        200,
    )
    .await;
    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert!(store.get_function(NS, "recover").await.unwrap().is_none());
    assert!(store.get_version(NS, "recover", 1).await.unwrap().is_none());
    assert_eq!(
        store
            .list_pending_cleanups(None, 16)
            .await
            .unwrap()
            .items
            .len(),
        2
    );
    assert_eq!(objects.len(), 3);
    drop((api, store));

    let tables = ShardedTables::open(dir.path());
    let (api, store) = service(tables.clone(), objects.clone());
    api.reconcile_pending_cleanups().await.unwrap();
    assert!(objects.is_empty());
    assert!(
        store
            .list_pending_cleanups(None, 16)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
        assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
    }
}
