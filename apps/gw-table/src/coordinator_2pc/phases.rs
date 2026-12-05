//! Parallel 2PC Prepare, Commit, Abort phases and transaction cancellation error classification.

use super::executor::ResolvedAction;
use crate::error::{
    CancellationCode, CancellationReason, DynamoError, DynamoErrorCode, DynamoErrorMapper,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, TableId, TablePort,
    TransactId, TransactWriteAction, TransactWriteReq,
};
use contracts::table::{TableConflictReason, is_partition_moved_error};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

pub(super) struct PreparedEntry {
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

struct PrepareJob {
    index: usize,
    table_id: TableId,
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
    action: TransactWriteAction,
}

impl PrepareJob {
    fn new(base_tx: TransactId, action: &TransactWriteAction, meta: &ResolvedAction) -> Self {
        Self {
            index: meta.index,
            table_id: meta.table_id,
            tx_id: derive_sub_tx_id(base_tx, meta.index),
            partition_id: meta.partition_id,
            port: Arc::clone(&meta.port),
            action: action.clone(),
        }
    }
}

struct CommitJob {
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

struct AbortJob {
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

enum PrepareSlot {
    Prepared(PreparedEntry),
    /// The prepare failed. `entry` names the participant so an
    /// [`PrepareFailure::Indeterminate`] prepare (which it may hold) is aborted.
    Failed {
        index: usize,
        failure: PrepareFailure,
        entry: PreparedEntry,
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
                CancellationCode::TransactionConflict,
                "partition moved during 2PC retry",
            ),
            Self::Error(e) => e,
        }
    }
}

fn run_prepare_job(job: PrepareJob) -> PrepareSlot {
    let prep_req = PrepareTransactReq {
        tx_id: job.tx_id,
        partition_id: job.partition_id,
        action: job.action,
    };
    let entry = PreparedEntry {
        tx_id: job.tx_id,
        partition_id: job.partition_id,
        port: Arc::clone(&job.port),
    };
    match catch_unwind(AssertUnwindSafe(|| {
        job.port.prepare_transact_item(&prep_req)
    })) {
        Ok(Ok(resp)) if resp.prepared => PrepareSlot::Prepared(entry),
        Ok(Ok(_)) => PrepareSlot::Failed {
            index: job.index,
            failure: PrepareFailure::Cancel(
                CancellationCode::ConditionalCheckFailed,
                "Transaction item prepare returned false".to_owned(),
            ),
            entry,
        },
        Ok(Err(err)) if is_partition_moved_error(&err) => PrepareSlot::PartitionMoved(job.table_id),
        Ok(Err(err)) => PrepareSlot::Failed {
            index: job.index,
            failure: PrepareFailure::from_error(err),
            entry,
        },
        Err(_) => PrepareSlot::Panicked,
    }
}

pub(super) fn prepare_parallel(
    base_tx: TransactId,
    req: &TransactWriteReq,
    resolved: &[ResolvedAction],
) -> std::result::Result<Vec<PreparedEntry>, ExecOutcome> {
    let slots: Vec<PrepareSlot> = if resolved.len() <= 1 {
        req.items
            .iter()
            .zip(resolved)
            .map(|(item, meta)| run_prepare_job(PrepareJob::new(base_tx, item, meta)))
            .collect()
    } else {
        let jobs: Vec<PrepareJob> = req
            .items
            .iter()
            .zip(resolved)
            .map(|(item, meta)| PrepareJob::new(base_tx, item, meta))
            .collect();
        model::exec::global_fanout_pool()
            .map(jobs, run_prepare_job)
            .unwrap_or_else(|_| vec![PrepareSlot::Panicked])
    };

    let mut prepared = Vec::with_capacity(resolved.len());
    let mut indeterminate = Vec::new();
    let mut moved_tables = BTreeSet::new();
    let mut cancel_failures: Vec<(usize, CancellationCode, String)> = Vec::new();
    let mut request_failure: Option<DynamoError> = None;
    let mut panicked = false;

    for slot in slots {
        match slot {
            PrepareSlot::Prepared(entry) => prepared.push(entry),
            PrepareSlot::Failed {
                index,
                failure,
                entry,
            } => match failure {
                PrepareFailure::Cancel(code, message) => {
                    cancel_failures.push((index, code, message))
                }
                PrepareFailure::Request(err) => {
                    request_failure.get_or_insert(err);
                }
                // The participant may hold the prepare (and its item lock): it
                // must be aborted like a prepared entry.
                PrepareFailure::Indeterminate(message) => {
                    cancel_failures.push((index, CancellationCode::TransactionConflict, message));
                    indeterminate.push(entry);
                }
            },
            PrepareSlot::PartitionMoved(tid) => {
                moved_tables.insert(tid);
            }
            PrepareSlot::Panicked => panicked = true,
        }
    }

    if !moved_tables.is_empty()
        || !cancel_failures.is_empty()
        || request_failure.is_some()
        || panicked
    {
        abort_prepared(&prepared);
        // An indeterminate prepare may have applied: abort it so its record and
        // item lock are released (abort without a record writes the done marker,
        // which also fences a late-arriving prepare). Only a confirmed abort lets
        // the cancellation be reported as definite.
        if !abort_all(&indeterminate) {
            return Err(ExecOutcome::Error(DynamoErrorMapper::from_model_error(
                model::Error::outcome_unknown(
                    "2PC prepare outcome unknown and its abort failed; item locks may persist",
                ),
            )));
        }
        if !moved_tables.is_empty() {
            return Err(ExecOutcome::PartitionMoved(
                moved_tables.into_iter().collect(),
            ));
        }
        if let Some(err) = request_failure {
            return Err(ExecOutcome::Error(err));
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
            .map_err(|err| ExecOutcome::Error(commit_failure(err)));
    }

    let jobs: Vec<CommitJob> = prepared
        .iter()
        .map(|entry| CommitJob {
            tx_id: entry.tx_id,
            partition_id: entry.partition_id,
            port: Arc::clone(&entry.port),
        })
        .collect();

    let outcomes = model::exec::global_fanout_pool()
        .map(jobs, |job| {
            job.port.commit_transact(&CommitTransactReq {
                tx_id: job.tx_id,
                partition_id: job.partition_id,
            })
        })
        .map_err(|_| {
            ExecOutcome::Error(DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "2PC commit worker panicked",
            ))
        })?;

    for outcome in outcomes {
        if let Err(err) = outcome {
            return Err(ExecOutcome::Error(commit_failure(err)));
        }
    }
    Ok(())
}

/// Best-effort abort of prepares that definitely applied.
pub(super) fn abort_prepared(prepared: &[PreparedEntry]) {
    let _ = abort_all(prepared);
}

/// Abort every entry in parallel; `true` only when every abort was confirmed.
fn abort_all(entries: &[PreparedEntry]) -> bool {
    let abort = |entry: &PreparedEntry| {
        entry
            .port
            .abort_transact(&AbortTransactReq {
                tx_id: entry.tx_id,
                partition_id: entry.partition_id,
            })
            .is_ok()
    };
    match entries {
        [] => true,
        [entry] => abort(entry),
        _ => {
            let jobs: Vec<AbortJob> = entries
                .iter()
                .map(|entry| AbortJob {
                    tx_id: entry.tx_id,
                    partition_id: entry.partition_id,
                    port: Arc::clone(&entry.port),
                })
                .collect();
            // `FanoutPool::map` waits for every abort job to finish even if one fails or panics.
            model::exec::global_fanout_pool()
                .map(jobs, |job| {
                    job.port
                        .abort_transact(&AbortTransactReq {
                            tx_id: job.tx_id,
                            partition_id: job.partition_id,
                        })
                        .is_ok()
                })
                .is_ok_and(|results| results.into_iter().all(|ok| ok))
        }
    }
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

/// Failure of one item's parallel 2PC prepare.
///
/// The coordinator never sends a commit after any prepare failed, so the transaction is
/// definitely canceled; the failure is reported per item unless the `TransactWriteItems` spec
/// makes it a request-level exception.
pub(super) enum PrepareFailure {
    /// Per-item `CancellationReasons[].Code` and detail.
    Cancel(CancellationCode, String),
    /// Request-level exception.
    Request(DynamoError),
    /// The participant could not say whether the prepare applied; the
    /// coordinator must abort it before the cancellation is definite.
    Indeterminate(String),
}

impl PrepareFailure {
    pub(super) fn from_error(err: model::Error) -> Self {
        match err {
            model::Error::Conflict(msg) => {
                match CancellationCode::for_conflict(TableConflictReason::classify(&msg)) {
                    Some(code) => Self::Cancel(code, msg.into_owned()),
                    None => Self::Request(DynamoErrorMapper::from_model_error(
                        model::Error::Conflict(msg),
                    )),
                }
            }
            model::Error::InvalidArgument(msg) => {
                Self::Cancel(CancellationCode::ValidationError, msg.into_owned())
            }
            model::Error::ResourceExhausted(msg) => Self::Cancel(
                CancellationCode::ProvisionedThroughputExceeded,
                msg.into_owned(),
            ),
            // The prepare's own outcome is unknown; no commit follows it, but a stray
            // prepare would hold its item lock forever, so the coordinator aborts it.
            err @ (model::Error::OutcomeUnknown(_)
            | model::Error::Io(_)
            | model::Error::Backend(_)) => {
                Self::Indeterminate(err.message().map_or_else(|| err.to_string(), str::to_owned))
            }
            err @ (model::Error::NotFound
            | model::Error::Unauthorized
            | model::Error::Corruption(_)) => {
                Self::Request(DynamoErrorMapper::from_model_error(err))
            }
        }
    }
}

/// Maps a failed commit of a prepared multi-partition transaction. Other participants may already
/// have committed, so the outcome is never reported as a definite cancellation or client error.
fn commit_failure(err: model::Error) -> DynamoError {
    DynamoErrorMapper::from_model_error(model::Error::outcome_unknown(format!(
        "2PC commit failed after prepare; transaction outcome unknown: {err}"
    )))
}

/// Maps a single-partition `TransactWriteItems` failure. The participant applies the whole
/// transaction atomically, so a `Conflict` is a definite cancellation.
///
/// `CancellationReasons` is index-aligned with `TransactItems`: only the item that caused the
/// cancellation carries a code, every other item carries `None`. The participant applies the
/// items in order and stops at the first failure without naming its index (the conflict text is
/// a byte-identical cross-version sentinel), so the failing item is derived from the request:
/// see [`failing_items`].
pub(super) fn map_single_tx_error(
    err: model::Error,
    items: &[contracts::table::TransactWriteAction],
) -> DynamoError {
    let cancel = match &err {
        model::Error::Conflict(msg) => {
            CancellationCode::for_conflict(TableConflictReason::classify(msg))
                .map(|code| (code, msg.to_string()))
        }
        _ => None,
    };
    match cancel {
        Some((code, msg)) => {
            let failures: Vec<_> = failing_items(&err, items)
                .into_iter()
                .map(|index| (index, code, msg.clone()))
                .collect();
            let mut error = build_multi_canceled_error(items.len(), &failures);
            error.message = format!("Transaction cancelled: {msg}");
            error
        }
        None => DynamoErrorMapper::from_model_error(err),
    }
}

/// Indices of the items that can have caused a single-partition cancellation.
///
/// A failed condition names the action kind it came from (`Put`, `Update`, `Delete` or
/// `ConditionCheck`), so it is attributed to the items of that kind that carry a condition:
/// exactly the failing item when only one such item exists. When several items share that kind
/// the participant does not say which one failed first, and all of them are reported (a
/// documented limitation). Any other conflict (item lock, store state) is attributed to the only
/// item, or to every item when the request has several.
pub(super) fn failing_items(
    err: &model::Error,
    items: &[contracts::table::TransactWriteAction],
) -> Vec<usize> {
    use contracts::table::{ConditionCheck, TableConflict, TransactWriteAction};
    let condition_kind = |action: &TransactWriteAction| match action {
        TransactWriteAction::ConditionCheck { .. } => Some(ConditionCheck::TxConditionCheck),
        TransactWriteAction::Put {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxPut),
        TransactWriteAction::Update {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxUpdate),
        TransactWriteAction::Delete {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxDelete),
        _ => None,
    };
    if let Some(TableConflict::Condition(kind)) = TableConflict::of(err) {
        let candidates: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, action)| condition_kind(action) == Some(kind))
            .map(|(index, _)| index)
            .collect();
        if !candidates.is_empty() {
            return candidates;
        }
    }
    (0..items.len()).collect()
}

fn build_multi_canceled_error(
    total_items: usize,
    failures: &[(usize, CancellationCode, String)],
) -> DynamoError {
    let mut reasons = vec![
        CancellationReason {
            code: CancellationCode::None.as_str().to_owned(),
            message: None,
        };
        total_items
    ];
    for (idx, code, msg) in failures {
        if let Some(slot) = reasons.get_mut(*idx) {
            *slot = CancellationReason {
                code: code.as_str().to_owned(),
                message: Some(msg.to_string()),
            };
        }
    }
    let (first_code, first_msg) = failures.first().map_or(
        (
            CancellationCode::TransactionConflict,
            "unknown cancellation",
        ),
        |(_, c, m)| (*c, m.as_str()),
    );
    DynamoError::transaction_canceled(
        format!(
            "Transaction cancelled, please refer cancellation reasons for specific reasons [{}: {first_msg}]",
            first_code.as_str()
        ),
        reasons,
    )
}

fn build_canceled_error(
    total_items: usize,
    failed_idx: usize,
    code: CancellationCode,
    msg: &str,
) -> DynamoError {
    build_multi_canceled_error(total_items, &[(failed_idx, code, msg.to_owned())])
}
