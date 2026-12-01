//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

mod executor;
mod phases;
mod token_cache;

pub use executor::PartitionExecutor;

use crate::{error::DynamoError, gateway::gateway_backend::is_partition_retryable_error};
use contracts::table::{PartitionId, TableId, TransactId, TransactWriteReq, TransactWriteResp};
use executor::resolve_actions;
use model::time::unix_now_ms;
use phases::{ExecOutcome, commit_prepared, map_single_tx_error, prepare_parallel};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use token_cache::{IdempotencyTokenCache, request_digest};

/// Stateless 2PC coordinator using `TablePort::{prepare_transact_item, commit_transact, abort_transact}`.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
    next_seq: AtomicU64,
    token_cache: IdempotencyTokenCache,
}

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self {
            executor,
            next_seq: AtomicU64::new(1),
            token_cache: IdempotencyTokenCache::new(),
        }
    }

    pub fn execute(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, DynamoError> {
        req.validate()
            .map_err(|e| DynamoError::validation(e.to_string()))?;

        let req_digest = request_digest(req)?;
        if let Some(token) = &req.client_request_token
            && let Some(resp) = self.token_cache.lookup(token.as_str(), req_digest)?
        {
            return Ok(resp);
        }

        let resp = match self.execute_once(req) {
            Ok(r) => r,
            Err(ExecOutcome::PartitionMoved(tables)) => {
                for tid in tables {
                    let _ = self.executor.refresh_directory(tid);
                }
                self.execute_once(req)
                    .map_err(|e| e.into_dynamo(req.items.len()))?
            }
            Err(ExecOutcome::Error(err)) => return Err(err),
        };

        if let Some(token) = &req.client_request_token {
            self.token_cache.insert(token.clone(), req_digest, resp);
        }
        Ok(resp)
    }

    fn execute_once(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, ExecOutcome> {
        let resolved = resolve_actions(self.executor.as_ref(), req).map_err(ExecOutcome::Error)?;
        let unique_partitions: BTreeSet<(TableId, PartitionId)> = resolved
            .iter()
            .map(|r| (r.table_id, r.partition_id))
            .collect();

        if unique_partitions.len() == 1 {
            let first = &resolved[0];
            match first.port.transact_write(req) {
                Ok(resp) => return Ok(resp),
                Err(err) if is_partition_retryable_error(&err) => {
                    return Err(ExecOutcome::PartitionMoved(vec![first.table_id]));
                }
                Err(err) => {
                    return Err(ExecOutcome::Error(map_single_tx_error(
                        err,
                        req.items.len(),
                    )));
                }
            }
        }

        let base_tx = self.allocate_tx_id();
        let prepared = prepare_parallel(base_tx, req, &resolved)?;
        commit_prepared(&prepared)?;

        Ok(TransactWriteResp {
            committed_at_ms: unix_now_ms(),
        })
    }

    fn allocate_tx_id(&self) -> TransactId {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let now = unix_now_ms();
        let mut hasher = Sha256::new();
        hasher.update(now.to_be_bytes());
        hasher.update(seq.to_be_bytes());
        let digest = hasher.finalize();
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&digest[..16]);
        if raw == [0u8; 16] {
            raw[0] = 1;
        }
        TransactId(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::{token_cache::MAX_TOKEN_CACHE, *};
    use crate::{
        error::DynamoErrorCode,
        test_support::{
            ConcurrencyProbe, MapCluster, TestTablePort, impl_table_port, make_schema, pk_item,
            split_dir,
        },
    };
    use contracts::table::{
        AbortTransactReq, AttributeValue, CommitTransactReq, ConditionExpr, KeyScalar,
        PrepareTransactReq, PrepareTransactResp, TableKey, TransactWriteAction,
    };
    use model::{Error as ModelError, Result};
    use std::{
        collections::BTreeMap,
        sync::{
            Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[derive(Default)]
    struct State2pc {
        prepared: BTreeMap<(TransactId, PartitionId), TransactWriteAction>,
        aborted: usize,
        fail_pks: BTreeMap<String, String>,
        delay_ms: u64,
    }
    struct Mock2pc {
        st: Mutex<State2pc>,
        prep: Option<Arc<ConcurrencyProbe>>,
        commit: Option<Arc<ConcurrencyProbe>>,
        abort: Option<Arc<ConcurrencyProbe>>,
    }
    fn action_pk(a: &TransactWriteAction) -> &str {
        match a {
            TransactWriteAction::Put { item, .. } => match item.get("pk") {
                Some(AttributeValue::S(s)) => s.as_str(),
                _ => "",
            },
            TransactWriteAction::ConditionCheck { key, .. }
            | TransactWriteAction::Update { key, .. }
            | TransactWriteAction::Delete { key, .. } => match &key.pk {
                KeyScalar::String(s) => s.as_str(),
                _ => "",
            },
        }
    }
    impl TestTablePort for Mock2pc {
        fn prepare_transact_item(&self, r: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            if let Some(p) = &self.prep {
                p.enter_and_wait();
            }
            let d = self.st.lock().unwrap().delay_ms;
            if d > 0 {
                let _ = Condvar::new()
                    .wait_timeout(Mutex::new(()).lock().unwrap(), Duration::from_millis(d));
            }
            let mut g = self.st.lock().unwrap();
            if let Some(m) = g.fail_pks.get(action_pk(&r.action)) {
                return Err(ModelError::Conflict(m.clone()));
            }
            g.prepared
                .insert((r.tx_id, r.partition_id), r.action.clone());
            Ok(PrepareTransactResp { prepared: true })
        }
        fn commit_transact(&self, r: &CommitTransactReq) -> Result<()> {
            if let Some(p) = &self.commit {
                p.enter_and_wait();
            }
            self.st
                .lock()
                .unwrap()
                .prepared
                .remove(&(r.tx_id, r.partition_id))
                .ok_or(ModelError::NotFound)?;
            Ok(())
        }
        fn abort_transact(&self, r: &AbortTransactReq) -> Result<()> {
            if let Some(p) = &self.abort {
                p.enter_and_wait();
            }
            let mut g = self.st.lock().unwrap();
            g.prepared.remove(&(r.tx_id, r.partition_id));
            g.aborted += 1;
            Ok(())
        }
    }
    impl_table_port!(Mock2pc);

    fn c2pc(
        p: Option<Arc<ConcurrencyProbe>>,
        c: Option<Arc<ConcurrencyProbe>>,
        a: Option<Arc<ConcurrencyProbe>>,
    ) -> Arc<MapCluster<Mock2pc>> {
        let s = make_schema(77, "tx_tbl", false, 0, 0);
        let d = split_dir(s.id, 1, &["g", "p"]);
        let ports = [1, 2, 3]
            .into_iter()
            .map(|i| {
                (
                    PartitionId(i),
                    Arc::new(Mock2pc {
                        st: Mutex::default(),
                        prep: p.clone(),
                        commit: c.clone(),
                        abort: a.clone(),
                    }),
                )
            })
            .collect();
        MapCluster::with_ports(Some(s), Some(d), ports)
    }
    fn put_a(pk: &str) -> TransactWriteAction {
        TransactWriteAction::Put {
            table_id: TableId(77),
            item: pk_item(pk, None),
            condition: None,
        }
    }

    #[test]
    fn multi_partition_2pc_parallel_commit_idempotency_abort_and_ordered_reasons() {
        let (pp, cp) = (
            Arc::new(ConcurrencyProbe::new(3)),
            Arc::new(ConcurrencyProbe::new(3)),
        );
        let coord = Arc::new(TransactCoordinator::new(c2pc(
            Some(pp.clone()),
            Some(cp.clone()),
            None,
        )));
        let req = TransactWriteReq {
            client_request_token: Some("parallel-tok".into()),
            items: ["alpha", "mike", "zeta"].into_iter().map(put_a).collect(),
        };
        let first = coord.execute(&req).unwrap();
        assert_eq!(
            (pp.peak(), cp.peak(), coord.token_cache.total_capacity()),
            (3, 3, MAX_TOKEN_CACHE)
        );

        let hits = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let (c, r, h) = (Arc::clone(&coord), &req, &hits);
                s.spawn(move || {
                    assert_eq!(c.execute(r).unwrap().committed_at_ms, first.committed_at_ms);
                    h.fetch_add(1, Ordering::Relaxed);
                });
            }
        });
        assert_eq!(hits.load(Ordering::Relaxed), 4);
        assert_eq!(
            coord
                .execute(&TransactWriteReq {
                    client_request_token: Some("parallel-tok".into()),
                    items: vec![put_a("alpha")]
                })
                .unwrap_err()
                .code,
            DynamoErrorCode::IdempotentParameterMismatchException
        );

        // Parallel abort + index-ordered cancellation reasons.
        let ap = Arc::new(ConcurrencyProbe::new(2));
        let cl = c2pc(None, None, Some(ap.clone()));
        {
            let port1 = cl.port(PartitionId(1));
            let mut g = port1.st.lock().unwrap();
            g.delay_ms = 25;
            g.fail_pks.insert("alpha".into(), "condition failed".into());
        }
        let err = TransactCoordinator::new(cl.clone())
            .execute(&TransactWriteReq {
                client_request_token: None,
                items: ["alpha", "mike", "zeta"].into_iter().map(put_a).collect(),
            })
            .unwrap_err();
        assert_eq!(
            (err.code, ap.peak()),
            (DynamoErrorCode::TransactionCanceledException, 2)
        );
        assert_eq!(
            err.cancellation_reasons
                .iter()
                .map(|r| r.code.as_str())
                .collect::<Vec<_>>(),
            vec!["ConditionalCheckFailed", "None", "None"]
        );
        for pid in [PartitionId(2), PartitionId(3)] {
            let port = cl.port(pid);
            let st = port.st.lock().unwrap();
            assert_eq!((st.aborted, st.prepared.is_empty()), (1, true));
        }

        let cl2 = c2pc(None, None, None);
        cl2.port(PartitionId(1))
            .st
            .lock()
            .unwrap()
            .fail_pks
            .insert("alpha".into(), "row locked by tx_id".into());
        cl2.port(PartitionId(3))
            .st
            .lock()
            .unwrap()
            .fail_pks
            .insert("zeta".into(), "ConditionalCheckFailed".into());
        let err2 = TransactCoordinator::new(cl2.clone())
            .execute(&TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::ConditionCheck {
                        table_id: TableId(77),
                        key: TableKey {
                            pk: KeyScalar::String("alpha".into()),
                            sk: None,
                        },
                        condition: ConditionExpr {
                            expression: "attribute_exists(pk)".into(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::new(),
                        },
                    },
                    put_a("mike"),
                    put_a("zeta"),
                ],
            })
            .unwrap_err();
        assert_eq!(
            err2.cancellation_reasons
                .iter()
                .map(|r| r.code.as_str())
                .collect::<Vec<_>>(),
            vec!["TransactionConflict", "None", "ConditionalCheckFailed"]
        );
        assert_eq!(cl2.port(PartitionId(2)).st.lock().unwrap().aborted, 1);
    }
}
