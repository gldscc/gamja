//! Table lifecycle, directory lookup, and vector compaction endpoint handlers.

use super::rpc::{
    drop_schema_on_partition_primaries, resolve_group_primary_client, resolve_table_schema,
    sync_schema_to_partition_primaries,
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::ControllerCommand,
    table_split::assign_initial_partition_group,
};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionDirectorySnapshot, PartitionRange, TableSchema,
    VectorSearchPort, is_platform_table_name,
};
use model::Error;
use pki::{PeerPrincipal, PeerRole, now_ms};
use serde::Serialize;
use transport::{
    ControllerHttpResponse, CreateTableReply, DeleteTableReply, DescribeTableReply,
    DescribeTableRequest, ListTablesRequest, ListTablesScope, TableDirectoryRequest,
    authorize_platform_table_peer,
};

#[derive(Serialize)]
struct ListTablesReplyRef<'a> {
    tables: &'a [TableSchema],
    #[serde(skip_serializing_if = "Option::is_none")]
    last_evaluated_table_name: Option<&'a str>,
}

pub(super) fn create_and_sync_table(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    schema: TableSchema,
    initial_partitions: usize,
) -> std::result::Result<(TableSchema, PartitionDirectorySnapshot), ControllerHttpResponse> {
    let store = consensus.store();
    let now_ms = now_ms();
    let bounds = initial_partition_bounds(initial_partitions);
    let base_pid = store.allocate_partition_id().get();

    let mut partitions = Vec::with_capacity(bounds.len());
    let mut replica_groups = Vec::with_capacity(bounds.len());
    for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
        let pid = contracts::table::PartitionId(base_pid + idx as u64);
        let (group, newly_created) =
            assign_initial_partition_group(store, now_ms).map_err(error_response)?;
        partitions.push(PartitionRange {
            id: pid,
            table_id: schema.id,
            start_key,
            end_key,
            group_id: group.group_id,
            epoch: 1,
        });
        if newly_created {
            replica_groups.push(group);
        }
    }

    let directory = PartitionDirectorySnapshot {
        table_id: schema.id,
        epoch: 1,
        partitions,
    };
    directory.validate().map_err(error_response)?;

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "table_create".into(),
        target: schema.name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "table_id={} partitions={}",
            schema.id,
            directory.partitions.len()
        ),
    };

    let committed = consensus
        .propose(ControllerCommand::CreateTable {
            schema: Box::new(schema.clone()),
            directory: Box::new(directory.clone()),
            replica_groups,
            audit: Some(Box::new(audit)),
        })
        .map_err(propose_error_response)?;
    committed.into_result().map_err(error_response)?;

    sync_schema_to_partition_primaries(consensus, &directory, &schema).map_err(error_response)?;
    Ok((schema, directory))
}

pub(super) fn handle_create_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if req.schema.is_platform_managed() || is_platform_table_name(&req.schema.name) {
        return error_response(Error::Unauthorized);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }

    match create_and_sync_table(consensus, &peer, req.schema, req.initial_partitions) {
        Ok((schema, directory)) => ok_json(&CreateTableReply { schema, directory }),
        Err(resp) => resp,
    }
}

pub(super) fn handle_describe_table(
    consensus: &ConsensusEngine,
    peer_role: Option<PeerRole>,
    req: DescribeTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if let Some(service) = schema.platform_service()
        && let Some(role) = peer_role
        && let Err(err) = authorize_platform_table_peer(role, service, &schema.name, false)
    {
        return error_response(err);
    }
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&DescribeTableReply { schema, directory })
}

pub(super) fn handle_list_tables(
    consensus: &ConsensusEngine,
    peer_role: Option<PeerRole>,
    req: ListTablesRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let scope = match peer_role {
        Some(PeerRole::GatewayTable) => ListTablesScope::UserOnly,
        _ => req.scope,
    };
    let (page, has_more) = match consensus.store().list_tables_page(
        req.exclusive_start_table_name.as_deref(),
        req.limit,
        scope,
    ) {
        Ok(p) => p,
        Err(err) => return error_response(err),
    };
    let last_evaluated_table_name = if has_more {
        page.last().map(|t| t.name.as_str())
    } else {
        None
    };
    ok_json(&ListTablesReplyRef {
        tables: &page,
        last_evaluated_table_name,
    })
}

pub(super) fn handle_delete_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DeleteTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
        return error_response(Error::Unauthorized);
    }
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_delete".into(),
        target: schema.name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("table_id={}", schema.id),
    };
    let committed = match consensus.propose(ControllerCommand::DeleteTable {
        table_name: schema.name.clone(),
        audit: Some(Box::new(audit)),
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(dir) = directory {
        drop_schema_on_partition_primaries(consensus, &dir, schema.id);
    }
    ok_json(&DeleteTableReply {
        deleted: true,
        table_id: schema.id,
        table_name: schema.name,
    })
}

pub(super) fn handle_table_directory(
    consensus: &ConsensusEngine,
    peer_role: Option<PeerRole>,
    req: TableDirectoryRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if let Some(service) = schema.platform_service()
        && let Some(role) = peer_role
        && let Err(err) = authorize_platform_table_peer(role, service, &schema.name, false)
    {
        return error_response(err);
    }
    match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(dir)) => ok_json(&dir),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}

pub(super) fn handle_compact_vectors(
    consensus: &ConsensusEngine,
    req: CompactVectorsReq,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let store = consensus.store();
    let schema = match store.get_table_by_id(req.table_id) {
        Ok(Some(s)) => s,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    if !schema
        .vector_indexes
        .iter()
        .any(|idx| idx.name == req.index_name)
    {
        return error_response(Error::NotFound);
    }
    let dir = match store.get_partition_directory(req.table_id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    let targets: Vec<PartitionRange> = match req.partition_id {
        Some(pid) => match dir.partitions.into_iter().find(|p| p.id == pid) {
            Some(p) => vec![p],
            None => return error_response(Error::NotFound),
        },
        None => dir.partitions,
    };

    let mut part_req = CompactVectorsReq {
        table_id: req.table_id,
        index_name: req.index_name,
        partition_id: None,
    };
    let mut total_vectors = 0u64;
    let mut total_bytes = 0u64;
    for part in targets {
        let (_leader, client) = match resolve_group_primary_client(consensus, part.group_id) {
            Ok(c) => c,
            Err(err) => return error_response(err),
        };
        part_req.partition_id = Some(part.id);
        match client.compact_vectors(&part_req) {
            Ok(resp) => {
                total_vectors = total_vectors.saturating_add(resp.compacted_vectors);
                total_bytes = total_bytes.saturating_add(resp.segment_bytes);
            }
            Err(err) => return error_response(err),
        }
    }

    ok_json(&CompactVectorsResp {
        compacted_vectors: total_vectors,
        segment_bytes: total_bytes,
    })
}

fn initial_partition_bounds(count: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    if count <= 1 {
        return vec![(Vec::new(), None)];
    }
    let mut out = Vec::with_capacity(count);
    let mut prev = Vec::new();
    for i in 1..count {
        let split_val = ((i as u64 * 65_536) / (count as u64)) as u16;
        let bound = split_val.to_be_bytes().to_vec();
        out.push((prev, Some(bound.clone())));
        prev = bound;
    }
    out.push((prev, None));
    out
}
