//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

mod executor;
mod phases;

pub use executor::PartitionExecutor;

use crate::error::{DynamoError, DynamoErrorMapper};
use contracts::table::{
    PartitionId, TableId, TransactId, TransactWriteReq, TransactWriteResp, hash_transact_write_req,
    is_partition_moved_error,
};
use executor::resolve_actions;
use model::time::now_ms;
use phases::{ExecOutcome, commit_prepared, map_single_tx_error, prepare_parallel};
use std::{collections::BTreeSet, sync::Arc};

/// Stateless 2PC coordinator using `TablePort::{prepare_transact_item, commit_transact, abort_transact}`
/// and `TableEngine`'s durable `GJTXH1` / `2pc_done` idempotency records.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
}

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self { executor }
    }

    pub fn execute(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, DynamoError> {
        req.validate()
            .map_err(|e| DynamoError::validation(e.to_string()))?;

        let req_digest = hash_transact_write_req(req)
            .map_err(|e| DynamoError::validation(format!("invalid transaction payload: {e}")))?;

        match self.execute_once(req, req_digest) {
            Ok(r) => Ok(r),
            Err(ExecOutcome::PartitionMoved(tables)) => {
                for tid in tables {
                    let _ = self.executor.refresh_directory(tid);
                }
                self.execute_once(req, req_digest)
                    .map_err(|e| e.into_dynamo(req.items.len()))
            }
            Err(ExecOutcome::Error(err)) => Err(err),
        }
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
