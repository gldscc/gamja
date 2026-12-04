//! Partition primary client resolution, schema propagation, and table lookup helpers.

use crate::{
    admin_proxy::parse_agent_addr, consensus::ConsensusEngine, table_split::build_table_client,
};
use contracts::{
    replication::{ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use model::{Error, Result};
use std::collections::BTreeSet;
use transport::TableSplitPort;

fn resolve_primary_client_for_leader(
    consensus: &ConsensusEngine,
    leader_replica: ReplicaId,
) -> Result<transport::TableClient> {
    let agent = consensus
        .store()
        .find_agent_by_replica_id(leader_replica)?
        .ok_or(Error::NotFound)?;
    let addr = parse_agent_addr(&agent.rpc_addr)?;
    build_table_client(consensus, addr)
}

pub(super) fn resolve_group_primary_client(
    consensus: &ConsensusEngine,
    group_id: ReplicaGroupId,
) -> Result<(ReplicaId, transport::TableClient)> {
    let group = consensus
        .store()
        .find_replica_group(group_id)?
        .ok_or(Error::NotFound)?;
    let client = resolve_primary_client_for_leader(consensus, group.leader_replica)?;
    Ok((group.leader_replica, client))
}

pub(super) fn sync_schema_to_partition_primaries(
    consensus: &ConsensusEngine,
    directory: &PartitionDirectorySnapshot,
    schema: &TableSchema,
) -> Result<()> {
    let store = consensus.store();
    let mut seen_leaders = BTreeSet::new();
    for part in &directory.partitions {
        let group = store
            .find_replica_group(part.group_id)?
            .ok_or(Error::NotFound)?;
        if !seen_leaders.insert(group.leader_replica) {
            continue;
        }
        let client = resolve_primary_client_for_leader(consensus, group.leader_replica)?;
        client.sync_table_schema(schema)?;
    }
    Ok(())
}

pub(super) fn drop_schema_on_partition_primaries(
    consensus: &ConsensusEngine,
    directory: &PartitionDirectorySnapshot,
    table_id: TableId,
) {
    let store = consensus.store();
    let mut seen_leaders = BTreeSet::new();
    for part in &directory.partitions {
        let Ok(Some(group)) = store.find_replica_group(part.group_id) else {
            continue;
        };
        if !seen_leaders.insert(group.leader_replica) {
            continue;
        }
        if let Ok(client) = resolve_primary_client_for_leader(consensus, group.leader_replica) {
            let _ = client.drop_table_schema(table_id);
        }
    }
}

pub(super) fn resolve_table_schema(
    consensus: &ConsensusEngine,
    table_id: Option<TableId>,
    table_name: Option<&str>,
) -> Result<TableSchema> {
    let store = consensus.store();
    if let Some(id) = table_id {
        let by_id = store.get_table_by_id(id)?.ok_or(Error::NotFound)?;
        if let Some(name) = table_name
            && by_id.name != name
        {
            return Err(Error::InvalidArgument(
                "table_id and table_name refer to different tables".into(),
            ));
        }
        return Ok(by_id);
    }
    if let Some(name) = table_name {
        return store.get_table_by_name(name)?.ok_or(Error::NotFound);
    }
    Err(Error::InvalidArgument(
        "table request requires table_id or table_name".into(),
    ))
}
