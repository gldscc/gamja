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
mod tests;
