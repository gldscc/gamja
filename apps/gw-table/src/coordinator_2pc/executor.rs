//! Partition execution port and transaction action routing/key resolution.

use crate::error::DynamoError;
use contracts::table::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId, TableKey, TablePort,
    TableSchema, TransactWriteAction, TransactWriteReq,
};
use std::{collections::BTreeSet, sync::Arc};

/// Abstraction over live `PooledTableClient` / `AgentPool` and mock unit-test `TablePort`s.
pub trait PartitionExecutor: Send + Sync {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError>;
    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn branch_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        None
    }
}

pub(super) struct ResolvedAction {
    pub(super) index: usize,
    pub(super) table_id: TableId,
    pub(super) partition_id: PartitionId,
    pub(super) port: Arc<dyn TablePort>,
}

pub(super) fn resolve_actions(
    executor: &dyn PartitionExecutor,
    req: &TransactWriteReq,
) -> std::result::Result<Vec<ResolvedAction>, DynamoError> {
    let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
    let mut out = Vec::with_capacity(req.items.len());

    for (index, action) in req.items.iter().enumerate() {
        let table_id = action_table_id(action);
        let schema = executor.resolve_schema_by_id(table_id)?;
        let key = extract_action_key(action, &schema)?;
        let composite = key
            .encode_composite_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        if !seen_keys.insert((table_id, composite)) {
            return Err(DynamoError::validation(
                "Transaction request cannot include multiple operations on one item",
            ));
        }
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let range = executor.route_key(table_id, &pk_bytes)?;
        let port = executor.port_for_partition(table_id, range.id)?;
        out.push(ResolvedAction {
            index,
            table_id,
            partition_id: range.id,
            port,
        });
    }
    Ok(out)
}

fn action_table_id(action: &TransactWriteAction) -> TableId {
    match action {
        TransactWriteAction::ConditionCheck { table_id, .. }
        | TransactWriteAction::Put { table_id, .. }
        | TransactWriteAction::Update { table_id, .. }
        | TransactWriteAction::Delete { table_id, .. } => *table_id,
    }
}

fn extract_action_key(
    action: &TransactWriteAction,
    schema: &TableSchema,
) -> std::result::Result<TableKey, DynamoError> {
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_schema(key, schema)?;
            Ok(key.clone())
        }
        TransactWriteAction::Put { item, .. } => TableKey::from_item(item, &schema.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string())),
    }
}

fn validate_key_schema(
    key: &TableKey,
    schema: &TableSchema,
) -> std::result::Result<(), DynamoError> {
    if key.pk.kind() != schema.key_schema.partition_key.kind {
        return Err(DynamoError::validation("partition key type mismatch"));
    }
    match (&key.sk, &schema.key_schema.sort_key) {
        (Some(sk), Some(expected)) if sk.kind() == expected.kind => Ok(()),
        (None, None) => Ok(()),
        _ => Err(DynamoError::validation("sort key missing or type mismatch")),
    }
}
