//! Deterministic mock `Clock` and in-memory `TablePort` for `crates/kvstore` tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use contracts::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchWriteOp,
    BatchWriteReq, BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq,
    GetItemResp, Item, KeyScalar, MAX_BATCH_GET_ITEMS, MAX_BATCH_WRITE_ITEMS,
    MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES, MAX_TRANSACT_WRITE_ITEMS, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableKey,
    TableMetricsSnapshot, TablePort, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    UpdateItemReq, UpdateItemResp,
};
use kvstore::{KvEngine, RespValue, SessionState};
use model::time::Clock;
use model::{Error, Result};
use parking_lot::RwLock;

/// Deterministic test clock with millisecond precision (zero sleeps).
pub struct MockClock {
    now_ms: AtomicU64,
}

impl MockClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Faithful in-memory `TablePort` enforcing DDB key/batch/transaction limits.
#[derive(Default)]
pub struct InMemoryTablePort {
    rows: RwLock<BTreeMap<(String, String), Item>>,
    pub batch_get_calls: AtomicUsize,
    pub batch_write_calls: AtomicUsize,
    pub transact_write_calls: AtomicUsize,
    pub query_calls: AtomicUsize,
}

impl InMemoryTablePort {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn row_count(&self) -> usize {
        self.rows.read().len()
    }

    pub fn get_raw_row(&self, pk: &str, sk: &str) -> Option<Item> {
        self.rows
            .read()
            .get(&(pk.to_owned(), sk.to_owned()))
            .cloned()
    }

    fn extract_pk_sk(item: &Item) -> Result<(String, String)> {
        let pk = match item.get("pk") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::InvalidArgument("missing string pk".into())),
        };
        let sk = match item.get("sk") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::InvalidArgument("missing string sk".into())),
        };
        if pk.len() > MAX_PARTITION_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "pk exceeds MAX_PARTITION_KEY_BYTES".into(),
            ));
        }
        if sk.len() > MAX_SORT_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "sk exceeds MAX_SORT_KEY_BYTES".into(),
            ));
        }
        Ok((pk, sk))
    }

    fn key_to_pair(key: &TableKey) -> Result<(String, String)> {
        let KeyScalar::String(pk) = &key.pk else {
            return Err(Error::InvalidArgument("expected string pk".into()));
        };
        let Some(KeyScalar::String(sk)) = &key.sk else {
            return Err(Error::InvalidArgument("expected string sk".into()));
        };
        Ok((pk.clone(), sk.clone()))
    }
}

impl TablePort for InMemoryTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let key = Self::extract_pk_sk(&req.item)?;
        self.rows.write().insert(key, req.item.clone());
        Ok(PutItemResp { attributes: None })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let key = Self::key_to_pair(&req.key)?;
        let item = self.rows.read().get(&key).cloned();
        Ok(GetItemResp { item })
    }

    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::InvalidArgument(
            "update_item not used in mock".into(),
        ))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let key = Self::key_to_pair(&req.key)?;
        self.rows.write().remove(&key);
        Ok(DeleteItemResp { attributes: None })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query_calls.fetch_add(1, Ordering::SeqCst);
        let Some(AttributeValue::S(target_pk)) = req.key_condition.expr_attr_values.get(":pk")
        else {
            return Err(Error::InvalidArgument("query missing :pk".into()));
        };
        let start_sk = match &req.exclusive_start_key {
            Some(k) => match &k.sk {
                Some(KeyScalar::String(s)) => Some(s.clone()),
                _ => None,
            },
            None => None,
        };

        let guard = self.rows.read();
        let mut matched: Vec<(String, Item)> = Vec::new();
        for ((pk, sk), item) in guard.iter() {
            if pk != target_pk {
                continue;
            }
            if let Some(ref s_sk) = start_sk
                && sk <= s_sk
            {
                continue;
            }
            let cond_ok = if req.key_condition.expression.contains("begins_with") {
                match req.key_condition.expr_attr_values.get(":pfx") {
                    Some(AttributeValue::S(pfx)) => sk.starts_with(pfx.as_str()),
                    _ => false,
                }
            } else if req.key_condition.expression.contains("BETWEEN") {
                match (
                    req.key_condition.expr_attr_values.get(":lo"),
                    req.key_condition.expr_attr_values.get(":hi"),
                ) {
                    (Some(AttributeValue::S(lo)), Some(AttributeValue::S(hi))) => {
                        sk >= lo && sk <= hi
                    }
                    _ => false,
                }
            } else {
                true
            };
            if cond_ok {
                matched.push((sk.clone(), item.clone()));
            }
        }

        let limit = req.limit.max(1);
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        let last_evaluated_key = if has_more {
            matched.last().map(|(sk, _)| TableKey {
                pk: KeyScalar::String(target_pk.clone()),
                sk: Some(KeyScalar::String(sk.clone())),
            })
        } else {
            None
        };
        let scanned_count = matched.len();
        let items = matched.into_iter().map(|(_, i)| i).collect();
        Ok(QueryResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.rows.read();
        let mut tables = Vec::with_capacity(req.tables.len());
        for t in &req.tables {
            if t.keys.len() > MAX_BATCH_GET_ITEMS {
                return Err(Error::InvalidArgument(
                    "batch_get exceeded MAX_BATCH_GET_ITEMS".into(),
                ));
            }
            let mut items = Vec::new();
            for k in &t.keys {
                let pair = Self::key_to_pair(k)?;
                if let Some(item) = guard.get(&pair) {
                    items.push(item.clone());
                }
            }
            tables.push(BatchGetTableItems {
                table_id: t.table_id,
                items,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.rows.write();
        for t in &req.tables {
            if t.ops.len() > MAX_BATCH_WRITE_ITEMS {
                return Err(Error::InvalidArgument(
                    "batch_write exceeded MAX_BATCH_WRITE_ITEMS".into(),
                ));
            }
            for op in &t.ops {
                match op {
                    BatchWriteOp::Put(item) => {
                        let pair = Self::extract_pk_sk(item)?;
                        guard.insert(pair, item.clone());
                    }
                    BatchWriteOp::Delete(key) => {
                        let pair = Self::key_to_pair(key)?;
                        guard.remove(&pair);
                    }
                }
            }
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_calls.fetch_add(1, Ordering::SeqCst);
        if req.items.len() > MAX_TRANSACT_WRITE_ITEMS {
            return Err(Error::InvalidArgument(
                "transact_write exceeded MAX_TRANSACT_WRITE_ITEMS".into(),
            ));
        }
        let mut guard = self.rows.write();
        for action in &req.items {
            match action {
                TransactWriteAction::Put { item, .. } => {
                    let pair = Self::extract_pk_sk(item)?;
                    guard.insert(pair, item.clone());
                }
                TransactWriteAction::Delete { key, .. } => {
                    let pair = Self::key_to_pair(key)?;
                    guard.remove(&pair);
                }
                TransactWriteAction::ConditionCheck { .. } | TransactWriteAction::Update { .. } => {
                }
            }
        }
        Ok(TransactWriteResp { committed_at_ms: 0 })
    }

    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn table_metrics(&self, _table_id: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }
}

/// Execute a string-slice command against `KvEngine`.
pub fn exec(engine: &KvEngine, session: &mut SessionState, parts: &[&str]) -> RespValue {
    let args: Vec<Bytes> = parts
        .iter()
        .map(|s| Bytes::copy_from_slice(s.as_bytes()))
        .collect();
    engine.execute(session, &args)
}
