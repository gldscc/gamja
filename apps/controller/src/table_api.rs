//! HTTP/1.1 JSON-over-mTLS `:7443` handlers for `/v1/ctrl/tables/{create,describe,list,delete,directory,split,compact}`.

use crate::{
    admin_proxy::parse_agent_addr,
    api::{error_json, error_response, ok_json, parse_json, propose_error_response, require_roles},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::ControllerCommand,
    table_split::{assign_initial_partition_group, build_table_client, execute_split_partition},
};
use contracts::{
    controller::{PeerRole, ReplicaGroupRecord},
    replication::ReplicaId,
    table::{
        CompactVectorsReq, CompactVectorsResp, PartitionDirectorySnapshot, PartitionRange, TableId,
        TableSchema, VectorSearchPort,
    },
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc};
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, CreateTableReply, CreateTableRequest,
    DeleteTableReply, DeleteTableRequest, DescribeTableReply, DescribeTableRequest,
    ListTablesReply, ListTablesRequest, SplitPartitionRequest, TableDirectoryRequest,
    TableSplitPort,
    pki::{PeerPrincipal, unix_now_ms},
};

const TABLE_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::CsiController,
    PeerRole::CsiNode,
];

const TABLE_MUTATE_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
];

const TABLE_ADMIN_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
];

pub(crate) async fn handle_request(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/tables/create" => {
            let peer = match require_roles(req.peer.as_ref(), TABLE_MUTATE_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: CreateTableRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_create_table(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table create worker failed"))
        }
        "/v1/ctrl/tables/describe" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), TABLE_READ_ROLES) {
                return resp;
            }
            let body: DescribeTableRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_describe_table(&consensus, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table describe worker failed"))
        }
        "/v1/ctrl/tables/list" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), TABLE_READ_ROLES) {
                return resp;
            }
            let body: ListTablesRequest = if req.body.is_empty() {
                ListTablesRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_list_tables(&consensus, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table list worker failed"))
        }
        "/v1/ctrl/tables/delete" => {
            let peer = match require_roles(req.peer.as_ref(), TABLE_MUTATE_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: DeleteTableRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_delete_table(&consensus, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table delete worker failed"))
        }
        "/v1/ctrl/tables/directory" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), TABLE_READ_ROLES) {
                return resp;
            }
            let body: TableDirectoryRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_table_directory(&consensus, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table directory worker failed"))
        }
        "/v1/ctrl/tables/split" => {
            let peer = match require_roles(req.peer.as_ref(), TABLE_ADMIN_ROLES) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: SplitPartitionRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || {
                match execute_split_partition(&consensus, &peer, body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                }
            })
            .await
            .unwrap_or_else(|_| error_json(500, "table split worker failed"))
        }
        "/v1/ctrl/tables/compact" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), TABLE_ADMIN_ROLES) {
                return resp;
            }
            let body: CompactVectorsReq = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = consensus.clone();
            tokio::task::spawn_blocking(move || handle_compact_vectors(&consensus, body))
                .await
                .unwrap_or_else(|_| error_json(500, "table compact worker failed"))
        }
        _ => error_json(404, "unknown controller table API path"),
    }
}

fn handle_create_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }

    let store = consensus.store();
    let now_ms = unix_now_ms();
    let bounds = initial_partition_bounds(req.initial_partitions);
    let base_pid = store.allocate_partition_id().get();

    let mut partitions = Vec::with_capacity(bounds.len());
    let mut replica_groups = Vec::with_capacity(bounds.len());
    for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
        let pid = contracts::table::PartitionId(base_pid + idx as u64);
        let (group, newly_created) = match assign_initial_partition_group(store, now_ms) {
            Ok(g) => g,
            Err(err) => return error_response(err),
        };
        partitions.push(PartitionRange {
            id: pid,
            table_id: req.schema.id,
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
        table_id: req.schema.id,
        epoch: 1,
        partitions,
    };
    if let Err(err) = directory.validate() {
        return error_response(err);
    }

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_create".into(),
        target: req.schema.name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "table_id={} partitions={}",
            req.schema.id,
            directory.partitions.len()
        ),
    };

    let schema = req.schema;
    let committed = match consensus.propose(ControllerCommand::CreateTable {
        schema: Box::new(schema.clone()),
        directory: directory.clone(),
        replica_groups,
        audit: Some(audit),
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    if let Err(err) = sync_schema_to_partition_primaries(consensus, &directory, &schema) {
        return error_response(err);
    }

    ok_json(&CreateTableReply { schema, directory })
}

fn handle_describe_table(
    consensus: &ConsensusEngine,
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
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&DescribeTableReply { schema, directory })
}

fn handle_list_tables(
    consensus: &ConsensusEngine,
    req: ListTablesRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let all_tables = match consensus.store().list_tables() {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    let filtered: Vec<TableSchema> = all_tables
        .into_iter()
        .filter(|t| {
            req.exclusive_start_table_name
                .as_ref()
                .is_none_or(|start| t.name.as_str() > start.as_str())
        })
        .collect();
    let has_more = filtered.len() > req.limit;
    let page: Vec<TableSchema> = filtered.into_iter().take(req.limit).collect();
    let last_evaluated_table_name = if has_more {
        page.last().map(|t| t.name.clone())
    } else {
        None
    };
    ok_json(&ListTablesReply {
        tables: page,
        last_evaluated_table_name,
    })
}

fn handle_delete_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: DeleteTableRequest,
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
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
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
        audit: Some(audit),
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

fn handle_table_directory(
    consensus: &ConsensusEngine,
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
    match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(dir)) => ok_json(&dir),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}

fn handle_compact_vectors(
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

    let mut total_vectors = 0u64;
    let mut total_bytes = 0u64;
    for part in targets {
        let (_leader, client) = match resolve_group_primary_client(consensus, part.group_id) {
            Ok(c) => c,
            Err(err) => return error_response(err),
        };
        let part_req = CompactVectorsReq {
            table_id: req.table_id,
            index_name: req.index_name.clone(),
            partition_id: Some(part.id),
        };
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

fn resolve_group_primary_client(
    consensus: &ConsensusEngine,
    group_id: contracts::replication::ReplicaGroupId,
) -> Result<(ReplicaId, transport::TableClient)> {
    let store = consensus.store();
    let group: ReplicaGroupRecord = store.find_replica_group(group_id)?.ok_or(Error::NotFound)?;
    let agent = store
        .find_agent_by_replica_id(group.leader_replica)?
        .ok_or(Error::NotFound)?;
    let addr = parse_agent_addr(&agent.rpc_addr)?;
    let client = build_table_client(consensus, addr)?;
    Ok((group.leader_replica, client))
}

fn sync_schema_to_partition_primaries(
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
        let (_leader, client) = resolve_group_primary_client(consensus, part.group_id)?;
        client.sync_table_schema(schema)?;
    }
    Ok(())
}

fn drop_schema_on_partition_primaries(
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
        if let Ok((_leader, client)) = resolve_group_primary_client(consensus, part.group_id) {
            let _ = client.drop_table_schema(table_id);
        }
    }
}

fn resolve_table_schema(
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
                "table_id and table_name refer to different tables",
            ));
        }
        return Ok(by_id);
    }
    if let Some(name) = table_name {
        return store.get_table_by_name(name)?.ok_or(Error::NotFound);
    }
    Err(Error::InvalidArgument(
        "table request requires table_id or table_name",
    ))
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
