//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

mod executor;
mod phases;
mod token_cache;

pub use executor::PartitionExecutor;

use crate::error::{DynamoError, DynamoErrorMapper};
use contracts::table::is_partition_moved_error;
use contracts::table::{PartitionId, TableId, TransactId, TransactWriteReq, TransactWriteResp};
use executor::resolve_actions;
use model::time::now_ms;
use phases::{ExecOutcome, commit_prepared, map_single_tx_error, prepare_parallel};
use std::{collections::BTreeSet, sync::Arc};
use token_cache::{IdempotencyTokenCache, request_digest};

/// Stateless 2PC coordinator using `TablePort::{prepare_transact_item, commit_transact, abort_transact}`.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
    token_cache: IdempotencyTokenCache,
}

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self {
            executor,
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

        let resp = match self.execute_once(req, req_digest) {
            Ok(r) => r,
            Err(ExecOutcome::PartitionMoved(tables)) => {
                for tid in tables {
                    let _ = self.executor.refresh_directory(tid);
                }
                self.execute_once(req, req_digest)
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
        req_digest: [u8; 32],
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
                Err(err) if is_partition_moved_error(&err) => {
                    return Err(ExecOutcome::PartitionMoved(vec![first.table_id]));
                }
                Err(err) => {
                    return Err(ExecOutcome::Error(map_single_tx_error(err, &req.items)));
                }
            }
        }

        let base_tx = base_tx_for_request(req, req_digest)?;
        let prepared = prepare_parallel(base_tx, req, &resolved)?;
        commit_prepared(&prepared)?;

        Ok(TransactWriteResp {
            committed_at_ms: now_ms(),
        })
    }
}

fn base_tx_for_request(
    req: &TransactWriteReq,
    req_digest: [u8; 32],
) -> std::result::Result<TransactId, ExecOutcome> {
    match req.client_request_token.as_deref() {
        Some(token) => Ok(TransactId::from_token_and_digest(token, req_digest)),
        None => TransactId::random()
            .map_err(|e| ExecOutcome::Error(DynamoErrorMapper::from_model_error(e))),
    }
}

#[cfg(test)]
mod tests;
