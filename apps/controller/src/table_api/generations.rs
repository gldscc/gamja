//! Generation-owner-only HTTP/mTLS handlers for hidden generation table creation,
//! single-CAS active generation swap, and retired generation drop.
//!
//! Strictly restricted to `PeerRole::Agent` and `PeerRole::Controller` (never exposed as a
//! user rename API).

use super::{
    crud::{initial_partition_bounds, is_table_id_contention},
    platform_ids::MAX_ALLOCATION_ATTEMPTS,
    rpc::{drop_schema_on_partition_primaries, sync_schema_to_partition_primaries},
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::{ControllerCommand, CreateGenerationTableCmd},
    table_split::assign_initial_partition_group,
};
use contracts::{
    controller::PeerRole,
    table::{PartitionDirectorySnapshot, PartitionId, PartitionRange, TableSchema},
};
use model::Error;
use pki::{PeerPrincipal, now_ms};
use transport::{
    ControllerHttpResponse, CreateGenerationTableRequest, CreateTableReply,
    DropGenerationTableReply, DropGenerationTableRequest, SwapTableGenerationReply,
    SwapTableGenerationRequest,
};

/// Only the generation owner (`Agent` or `Controller`) may create/swap/drop hidden generations.
pub(super) const GENERATION_OWNER_ROLES: &[PeerRole] = &[PeerRole::Agent, PeerRole::Controller];

pub(super) fn handle_create_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let mut spec = req.spec;
    if spec.incarnation == 0 {
        spec.incarnation = contracts::table::allocate_table_incarnation();
    }
    for _ in 0..MAX_ALLOCATION_ATTEMPTS {
        let table_id = match consensus.store().allocate_user_table_id() {
            Ok(id) => id,
            Err(err) => return error_response(err),
        };
        let schema = spec.clone().into_schema(table_id);
        if let Err(err) = schema.validate() {
            return error_response(err);
        }
        let store = consensus.store();
        let ts = now_ms();
        let bounds = initial_partition_bounds(req.initial_partitions);
        let base_pid = store.allocate_partition_id().get();
        let mut partitions = Vec::with_capacity(bounds.len());
        let mut replica_groups = Vec::with_capacity(bounds.len());
        for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
            let pid = PartitionId(base_pid + idx as u64);
            let (group, newly_created) = match assign_initial_partition_group(store, ts) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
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
        let audit = AuditInput {
            timestamp_ms: ts,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "table_generation_create".into(),
            target: schema.name.clone(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("table_id={} gen={}", schema.id, req.generation.n),
        };
        let committed = match consensus.propose(ControllerCommand::CreateGenerationTable(Box::new(
            CreateGenerationTableCmd {
                schema: schema.clone(),
                generation: req.generation.clone(),
                directory: directory.clone(),
                replica_groups,
                audit: Some(audit),
            },
        ))) {
            Ok(outcome) => outcome,
            Err(err) => return propose_error_response(err),
        };
        match committed.into_result() {
            Ok(_) => {
                if let Err(err) = sync_schema_to_partition_primaries(consensus, &directory, &schema)
                {
                    return error_response(err);
                }
                return ok_json(&CreateTableReply { schema, directory });
            }
            Err(err) if is_table_id_contention(&err, table_id) => {}
            Err(err) => return error_response(err),
        }
    }
    error_response(Error::ResourceExhausted(
        "generation table id allocation remained contended".into(),
    ))
}

pub(super) fn handle_swap_table_generation(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: SwapTableGenerationRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_swap".into(),
        target: req.table_name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "old_id={} new_id={}",
            req.expected_old_table_id, req.new_table_id
        ),
    };
    let committed = match consensus.propose(ControllerCommand::SwapTableGeneration {
        table_name: req.table_name.clone(),
        expected_old_table_id: req.expected_old_table_id,
        new_table_id: req.new_table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    let schema: TableSchema = match consensus.store().get_table_by_name(&req.table_name) {
        Ok(Some(s)) => s,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&SwapTableGenerationReply {
        schema,
        directory,
        retired_table_id: req.expected_old_table_id,
    })
}

pub(super) fn handle_drop_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: DropGenerationTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let dir = match consensus.store().get_partition_directory(req.table_id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_drop".into(),
        target: req.table_id.to_string(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("table_id={}", req.table_id),
    };
    let committed = match consensus.propose(ControllerCommand::DropGenerationTable {
        table_id: req.table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(directory) = dir {
        drop_schema_on_partition_primaries(consensus, &directory, req.table_id);
    }
    ok_json(&DropGenerationTableReply {
        table_id: req.table_id,
        dropped: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ControllerCommand, ControllerStore};
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionRange,
            TableGeneration, TableId, TableSchema, TableSpec,
        },
    };

    fn test_schema(id: TableId, name: &str) -> TableSchema {
        let mut s = TableSpec {
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            stream_specification: None,
            throughput: Default::default(),
            created_at_ms: 1_000,
            incarnation: 1,
            ownership: Default::default(),
        }
        .into_schema(id);
        s.incarnation = 1;
        s
    }

    fn single_partition_dir(table_id: TableId, pid: u64) -> PartitionDirectorySnapshot {
        PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(pid),
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([1u8; 16]),
                epoch: 1,
            }],
        }
    }

    fn apply_cmd(store: &ControllerStore, cmd: &ControllerCommand) -> model::Result<()> {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd)?;
        let mut outcomes = store.apply_committed_up_to(batch.last_order())?;
        outcomes
            .pop()
            .expect("applied outcome")
            .1
            .into_result()
            .map(|_| ())
    }

    #[test]
    fn generation_owner_roles_reject_user_gateways() {
        assert!(GENERATION_OWNER_ROLES.contains(&PeerRole::Agent));
        assert!(GENERATION_OWNER_ROLES.contains(&PeerRole::Controller));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::GatewayTable));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::GatewayS3));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::Console));
    }

    #[test]
    fn controller_store_generation_create_cas_swap_and_drop() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store =
            ControllerStore::open(dir.path(), ReplicaGroupId([1u8; 16]), ReplicaId([1u8; 16]))?;
        let gen0_id = TableId(100);
        let gen1_id = TableId(101);
        let s0 = test_schema(gen0_id, "rag_docs");
        let s1 = test_schema(gen1_id, "rag_docs");

        let group = contracts::controller::ReplicaGroupRecord {
            group_id: ReplicaGroupId([1u8; 16]),
            leader_replica: ReplicaId([1u8; 16]),
            term: AuthorityTerm(1),
            members: vec![ReplicaId([1u8; 16])],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        };
        apply_cmd(
            &store,
            &ControllerCommand::CreateTable {
                schema: Box::new(s0),
                directory: Box::new(single_partition_dir(gen0_id, 1)),
                replica_groups: vec![group],
                audit: None,
            },
        )?;
        apply_cmd(
            &store,
            &ControllerCommand::CreateGenerationTable(Box::new(CreateGenerationTableCmd {
                schema: s1,
                generation: TableGeneration {
                    n: 1,
                    provider_fingerprint: "fp-gen-1".into(),
                    activated_at_ms: None,
                },
                directory: single_partition_dir(gen1_id, 2),
                replica_groups: Vec::new(),
                audit: None,
            })),
        )?;

        // Extra AC4: `list_tables()` MUST NOT include hidden generation table `gen1_id`.
        let listed = store.list_tables()?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, gen0_id);
        assert_eq!(store.get_table_by_id(gen1_id)?.unwrap().id, gen1_id);

        // Wrong expected_old_table_id fails closed with Conflict.
        let mismatch = apply_cmd(
            &store,
            &ControllerCommand::SwapTableGeneration {
                table_name: "rag_docs".into(),
                expected_old_table_id: TableId(999),
                new_table_id: gen1_id,
                audit: None,
            },
        );
        assert!(matches!(mismatch, Err(Error::Conflict(_))));
        assert_eq!(store.get_table_by_name("rag_docs")?.unwrap().id, gen0_id);

        // Matching CAS swaps active binding cleanly; old generation moves to hidden generation table.
        apply_cmd(
            &store,
            &ControllerCommand::SwapTableGeneration {
                table_name: "rag_docs".into(),
                expected_old_table_id: gen0_id,
                new_table_id: gen1_id,
                audit: None,
            },
        )?;
        let listed_after = store.list_tables()?;
        assert_eq!(listed_after.len(), 1);
        assert_eq!(listed_after[0].id, gen1_id);
        assert_eq!(store.get_table_by_id(gen0_id)?.unwrap().id, gen0_id);

        // Dropping active generation fails closed.
        let drop_active = apply_cmd(
            &store,
            &ControllerCommand::DropGenerationTable {
                table_id: gen1_id,
                audit: None,
            },
        );
        assert!(matches!(drop_active, Err(Error::Conflict(_))));

        // Dropping retired generation succeeds cleanly.
        apply_cmd(
            &store,
            &ControllerCommand::DropGenerationTable {
                table_id: gen0_id,
                audit: None,
            },
        )?;
        assert!(store.get_table_by_id(gen0_id)?.is_none());
        assert_eq!(store.list_tables()?.len(), 1);
        Ok(())
    }
}
