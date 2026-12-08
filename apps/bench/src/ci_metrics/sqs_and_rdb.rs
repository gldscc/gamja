//! Deterministic `sqs` (`sqs::SqsEngine`) and `rdb` (`rdb::sql::parse_sql` + `rdb::RdbEngine`)
//! hot-path smoke scenarios.

use super::{Result, build_current_thread_rt, open_temp_store};
use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    sqs::{CreateQueueReq, DeleteMessageReq, ReceiveMessageReq, SendMessageReq, SqsPort},
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
};
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter, sql::parse_sql};
use sqs::{SqsConfig, SqsEngine};
use std::{hint::black_box, sync::Arc};
use table::engine::TableEngine;

const SQS_MESSAGES: usize = 4;
const SQS_FIXED_TS: &str = "1700000001";
const RDB_PARSE_ITERS: usize = 32;
const RDB_ROWS: usize = 4;

/// Normalizes wall-clock `created_ts`/`last_modified_ts` attributes written by `SqsCatalog`
/// to a fixed non-trailing-zero decimal timestamp so `AttributeValue::N` encoding is 100%
/// independent of wall-clock seconds.
struct DeterministicTimestampTablePort(Arc<TableEngine>);

impl TablePort for DeterministicTimestampTablePort {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        if req.item.contains_key("created_ts") || req.item.contains_key("last_modified_ts") {
            let mut patched = req.clone();
            if let Some(val) = patched.item.get_mut("created_ts") {
                *val = AttributeValue::N(SQS_FIXED_TS.to_owned());
            }
            if let Some(val) = patched.item.get_mut("last_modified_ts") {
                *val = AttributeValue::N(SQS_FIXED_TS.to_owned());
            }
            return self.0.put_item(&patched);
        }
        self.0.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        self.0.get_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        self.0.update_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.0.delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
        self.0.query(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        self.0.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> model::Result<BatchWriteResp> {
        self.0.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        self.0.transact_write(req)
    }

    fn prepare_transact_item(
        &self,
        req: &PrepareTransactReq,
    ) -> model::Result<PrepareTransactResp> {
        self.0.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> model::Result<()> {
        self.0.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> model::Result<()> {
        self.0.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> model::Result<TableMetricsSnapshot> {
        self.0.table_metrics(table_id)
    }
}

pub(super) fn run_sqs() -> Result<u64> {
    let dir = tempfile::tempdir()?;
    let store = open_temp_store(dir.path(), "sqs-metrics.img", 16 << 20)?;
    let slab: Arc<dyn SlabPort> = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let table = Arc::new(TableEngine::new(Arc::clone(&store), Arc::clone(&slab)));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = Arc::new(DeterministicTimestampTablePort(table));
    let engine = SqsEngine::open(store, slab, table_port, ensure, SqsConfig::default());
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let mut ops = 0u64;
        let created = engine
            .create_queue(&CreateQueueReq {
                queue_name: "ci-metrics-q".into(),
                ..Default::default()
            })
            .await?;
        ops += 1;

        for i in 0..SQS_MESSAGES {
            let sent = engine
                .send_message(&SendMessageReq {
                    queue_url: created.queue_url.clone(),
                    message_body: format!("ci-metrics-sqs-body-{i:04}"),
                    ..Default::default()
                })
                .await?;
            black_box(&sent.message_id);
            ops += 1;
        }

        let batch = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(SQS_MESSAGES as u32),
                ..Default::default()
            })
            .await?;
        if batch.messages.len() != SQS_MESSAGES {
            return Err(format!(
                "sqs receive_message returned {} messages (expected {SQS_MESSAGES})",
                batch.messages.len()
            )
            .into());
        }
        ops += 1;
        for msg in batch.messages {
            engine
                .delete_message(&DeleteMessageReq {
                    queue_url: created.queue_url.clone(),
                    receipt_handle: msg.receipt_handle,
                })
                .await?;
            ops += 1;
        }

        Ok(ops)
    })
}

pub(super) fn run_rdb() -> Result<u64> {
    let mut ops = 0u64;
    let sample_sql =
        "SELECT id, name, score FROM metrics_items WHERE score >= $1 ORDER BY id ASC LIMIT 10";
    for _ in 0..RDB_PARSE_ITERS {
        let stmt = parse_sql(sample_sql)?;
        black_box(stmt);
        ops += 1;
    }

    let dir = tempfile::tempdir()?;
    let store = open_temp_store(dir.path(), "rdb-metrics.img", 16 << 20)?;
    let slab: Arc<dyn SlabPort> = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let table = Arc::new(TableEngine::new(Arc::clone(&store), Arc::clone(&slab)));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    let platform = PlatformTableClient::new(table_port, ensure);
    let router = Arc::new(SingleStoreRouter::new(store));
    let engine = RdbEngine::open(router, slab, platform, None, RdbConfig::default());
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let session = RdbSessionContext::default();
        engine
            .execute_statement(
                &session,
                "CREATE TABLE metrics_items (id INT8 PRIMARY KEY, name TEXT NOT NULL, score INT4 NOT NULL)",
                &[],
            )
            .await?;
        ops += 1;

        for i in 0..RDB_ROWS {
            let id = (i + 1) as i64;
            let name = format!("item-{i:04}");
            let score = ((i * 7) % 100) as i32;
            engine
                .execute_statement(
                    &session,
                    "INSERT INTO metrics_items (id, name, score) VALUES ($1, $2, $3)",
                    &[
                        RdbValue::Int8(id),
                        RdbValue::Text(name),
                        RdbValue::Int4(score),
                    ],
                )
                .await?;
            ops += 1;
        }

        for threshold in [0i32, 25, 50, 75] {
            let result = engine
                .execute_statement(&session, sample_sql, &[RdbValue::Int4(threshold)])
                .await?;
            black_box(result.rows.len());
            ops += 1;
        }

        Ok(ops)
    })
}
