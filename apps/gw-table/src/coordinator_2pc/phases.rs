//! Parallel 2PC Prepare, Commit, Abort phases and transaction cancellation error classification.

use super::executor::ResolvedAction;
use crate::{
    error::{CancellationReason, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, TableId, TablePort,
    TransactId, TransactWriteReq,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct PreparedEntry {
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

enum PrepareSlot {
    Prepared(PreparedEntry),
    Canceled {
        index: usize,
        code: &'static str,
        message: String,
    },
    PartitionMoved(TableId),
    Panicked,
}

pub(super) enum ExecOutcome {
    PartitionMoved(Vec<TableId>),
    Error(DynamoError),
}

impl ExecOutcome {
    pub(super) fn into_dynamo(self, len: usize) -> DynamoError {
        match self {
            Self::PartitionMoved(_) => build_canceled_error(
                len,
                0,
                "TransactionConflict",
                "partition moved during 2PC retry",
            ),
            Self::Error(e) => e,
        }
    }
}

pub(super) fn prepare_parallel(
    base_tx: TransactId,
    req: &TransactWriteReq,
    resolved: &[ResolvedAction],
) -> std::result::Result<Vec<PreparedEntry>, ExecOutcome> {
    let slots: Vec<PrepareSlot> = std::thread::scope(|scope| {
        let handles: Vec<_> = req
            .items
            .iter()
            .zip(resolved)
            .map(|(item, meta)| {
                scope.spawn(move || {
                    let sub_tx = derive_sub_tx_id(base_tx, meta.index);
                    let prep_req = PrepareTransactReq {
                        tx_id: sub_tx,
                        partition_id: meta.partition_id,
                        action: item.clone(),
                    };
                    match meta.port.prepare_transact_item(&prep_req) {
                        Ok(resp) if resp.prepared => PrepareSlot::Prepared(PreparedEntry {
                            tx_id: sub_tx,
                            partition_id: meta.partition_id,
                            port: meta.port.clone(),
                        }),
                        Ok(_) => PrepareSlot::Canceled {
                            index: meta.index,
                            code: "ConditionalCheckFailed",
                            message: "Transaction item prepare returned false".to_owned(),
                        },
                        Err(err) if is_partition_retryable_error(&err) => {
                            PrepareSlot::PartitionMoved(meta.table_id)
                        }
                        Err(err) => {
                            let (code, message) = classify_cancel_reason(err);
                            PrepareSlot::Canceled {
                                index: meta.index,
                                code,
                                message,
                            }
                        }
                    }
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or(PrepareSlot::Panicked))
            .collect()
    });

    let mut prepared = Vec::with_capacity(resolved.len());
    let mut moved_tables = BTreeSet::new();
    let mut cancel_failures: Vec<(usize, &'static str, String)> = Vec::new();
    let mut panicked = false;

    for slot in slots {
        match slot {
            PrepareSlot::Prepared(entry) => prepared.push(entry),
            PrepareSlot::Canceled {
                index,
                code,
                message,
            } => cancel_failures.push((index, code, message)),
            PrepareSlot::PartitionMoved(tid) => {
                moved_tables.insert(tid);
            }
            PrepareSlot::Panicked => panicked = true,
        }
    }

    if !moved_tables.is_empty() || !cancel_failures.is_empty() || panicked {
        abort_prepared(&prepared);
        if !moved_tables.is_empty() {
            return Err(ExecOutcome::PartitionMoved(
                moved_tables.into_iter().collect(),
            ));
        }
        if !cancel_failures.is_empty() {
            return Err(ExecOutcome::Error(build_multi_canceled_error(
                req.items.len(),
                &cancel_failures,
            )));
        }
        return Err(ExecOutcome::Error(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "2PC prepare worker panicked",
        )));
    }

    Ok(prepared)
}

pub(super) fn commit_prepared(prepared: &[PreparedEntry]) -> std::result::Result<(), ExecOutcome> {
    if prepared.is_empty() {
        return Ok(());
    }
    if prepared.len() == 1 {
        let entry = &prepared[0];
        return entry
            .port
            .commit_transact(&CommitTransactReq {
                tx_id: entry.tx_id,
                partition_id: entry.partition_id,
            })
            .map_err(|err| ExecOutcome::Error(DynamoErrorMapper::from_model_error(err)));
    }

    std::thread::scope(|scope| {
        let handles: Vec<_> = prepared
            .iter()
            .map(|entry| {
                scope.spawn(move || {
                    entry.port.commit_transact(&CommitTransactReq {
                        tx_id: entry.tx_id,
                        partition_id: entry.partition_id,
                    })
                })
            })
            .collect();

        let mut first_err: Option<ExecOutcome> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err =
                            Some(ExecOutcome::Error(DynamoErrorMapper::from_model_error(err)));
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(ExecOutcome::Error(DynamoError::new(
                            DynamoErrorCode::InternalServerError,
                            "2PC commit worker panicked",
                        )));
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    })
}

pub(super) fn abort_prepared(prepared: &[PreparedEntry]) {
    if prepared.is_empty() {
        return;
    }
    if prepared.len() == 1 {
        let entry = &prepared[0];
        let _ = entry.port.abort_transact(&AbortTransactReq {
            tx_id: entry.tx_id,
            partition_id: entry.partition_id,
        });
        return;
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = prepared
            .iter()
            .map(|entry| {
                scope.spawn(move || {
                    let _ = entry.port.abort_transact(&AbortTransactReq {
                        tx_id: entry.tx_id,
                        partition_id: entry.partition_id,
                    });
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    });
}

fn derive_sub_tx_id(base: TransactId, index: usize) -> TransactId {
    let mut hasher = Sha256::new();
    hasher.update(base.0);
    hasher.update((index as u64).to_be_bytes());
    let digest = hasher.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    if raw == [0u8; 16] {
        raw[0] = 1;
    }
    TransactId(raw)
}

fn classify_cancel_reason(err: model::Error) -> (&'static str, String) {
    match &err {
        model::Error::Conflict(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("locked") || lower.contains("tx_id") || lower.contains("prepared") {
                ("TransactionConflict", msg.clone())
            } else {
                ("ConditionalCheckFailed", msg.clone())
            }
        }
        model::Error::InvalidArgument(msg) => ("ValidationError", (*msg).to_owned()),
        model::Error::InvalidInput(msg) => ("ValidationError", msg.to_string()),
        _ => ("TransactionConflict", err.to_string()),
    }
}

pub(super) fn map_single_tx_error(err: model::Error, item_count: usize) -> DynamoError {
    match err {
        model::Error::Conflict(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("client_request_token") {
                return DynamoError::new(
                    DynamoErrorCode::IdempotentParameterMismatchException,
                    msg,
                );
            }
            let reasons = vec![
                CancellationReason {
                    code: "ConditionalCheckFailed".to_owned(),
                    message: Some(msg.clone()),
                };
                item_count
            ];
            DynamoError::transaction_canceled(format!("Transaction cancelled: {msg}"), reasons)
        }
        other => DynamoErrorMapper::from_model_error(other),
    }
}

fn build_multi_canceled_error(
    total_items: usize,
    failures: &[(usize, &'static str, String)],
) -> DynamoError {
    let mut reasons = vec![
        CancellationReason {
            code: "None".to_owned(),
            message: None,
        };
        total_items
    ];
    for (idx, code, msg) in failures {
        if let Some(slot) = reasons.get_mut(*idx) {
            *slot = CancellationReason {
                code: (*code).to_owned(),
                message: Some(msg.clone()),
            };
        }
    }
    let (first_code, first_msg) = failures.first().map_or(
        ("TransactionConflict", "unknown cancellation"),
        |(_, c, m)| (*c, m.as_str()),
    );
    DynamoError::transaction_canceled(
        format!(
            "Transaction cancelled, please refer cancellation reasons for specific reasons [{first_code}: {first_msg}]"
        ),
        reasons,
    )
}

fn build_canceled_error(
    total_items: usize,
    failed_idx: usize,
    code: &'static str,
    msg: &str,
) -> DynamoError {
    build_multi_canceled_error(total_items, &[(failed_idx, code, msg.to_owned())])
}
