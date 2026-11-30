mod domain;
mod types;
mod validate;

pub use domain::{CommandDomain, ControllerCommand};
pub use types::{
    AgentRoleUpdate, ApplyOutcome, RaftMeta, RejectedKind, StoredExternalAuthConfig,
    StoredHookConfig,
};
pub(in crate::store) use validate::validate_autorag_id;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit::AuditInput, ca::CaRootRecord};
    use contracts::{
        agent::NodeState,
        auto_rag::CreateAutoRagPolicyReq,
        branch::{BranchId, BranchScope, CreateBranchReq},
        controller::{PeerRole, PlacementPolicyRecord},
        events::{CloudEvent, EventSeverity},
        replication::{ReplicaGroupId, ReplicaId},
        security_shield::ShieldPolicy,
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
            PartitionRange, ProvisionedThroughput, TableId, TableSchema,
        },
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
            ProjectionRbacScope, ProjectionSource,
        },
    };
    use std::collections::HashSet;
    use transport::control::ScrubIopsLimitRecord;

    fn test_audit(action: &str) -> AuditInput {
        AuditInput {
            timestamp_ms: 1_700_000_000_000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: action.into(),
            target: "target-1".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test audit".into(),
        }
    }

    fn representative_commands() -> Vec<(CommandDomain, &'static str, ControllerCommand)> {
        let tid = TableId(42);
        let dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([9; 16]),
                epoch: 1,
            }],
        };
        let schema = TableSchema {
            id: tid,
            name: "docs".into(),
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
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_000,
        };

        vec![
            (CommandDomain::Control, "noop", ControllerCommand::Noop),
            (
                CommandDomain::Control,
                "batch",
                ControllerCommand::Batch {
                    commands: vec![
                        ControllerCommand::Noop,
                        ControllerCommand::GcExpiredState { now_ms: 999 },
                    ],
                },
            ),
            (
                CommandDomain::Pki,
                "init_ca",
                ControllerCommand::InitCa {
                    root: CaRootRecord {
                        cluster_id: "c1".into(),
                        root_cert_pem: "pem".into(),
                        root_key_pkcs8_der: vec![1, 2, 3],
                        ski: [4; 20],
                        ca_sha256_pin: [5; 32],
                        next_serial: 1,
                    },
                },
            ),
            (
                CommandDomain::Pki,
                "gc_expired_state",
                ControllerCommand::GcExpiredState { now_ms: 5_000 },
            ),
            (
                CommandDomain::Topology,
                "set_agents_state",
                ControllerCommand::SetAgentsState {
                    updates: vec![(ReplicaId([1; 16]), NodeState::Maintenance)],
                    audit: Some(test_audit("set_agents_state")),
                },
            ),
            (
                CommandDomain::Topology,
                "upsert_placement_policy",
                ControllerCommand::UpsertPlacementPolicy {
                    policy: PlacementPolicyRecord {
                        policy_id: "default".into(),
                        ..PlacementPolicyRecord::default()
                    },
                    audit: test_audit("upsert_placement_policy"),
                },
            ),
            (
                CommandDomain::Tables,
                "create_table",
                ControllerCommand::CreateTable {
                    schema: Box::new(schema),
                    directory: dir,
                    replica_groups: Vec::new(),
                    audit: Some(test_audit("create_table")),
                },
            ),
            (
                CommandDomain::Tables,
                "delete_table",
                ControllerCommand::DeleteTable {
                    table_name: "docs".into(),
                    audit: None,
                },
            ),
            (
                CommandDomain::Ops,
                "record_outbox_event",
                ControllerCommand::RecordOutboxEvent {
                    event: CloudEvent::new(
                        "evt-1",
                        "gamja-controller/admin",
                        "io.gamja.ops.test",
                        1_700_000_000_000,
                        "subj",
                        EventSeverity::Info,
                        serde_json::json!({"ok": true}),
                    ),
                    created_at_ms: 1_700_000_000_000,
                },
            ),
            (
                CommandDomain::Ops,
                "set_scrub_iops",
                ControllerCommand::SetScrubIops {
                    config: ScrubIopsLimitRecord {
                        target_node_id: "node-1".into(),
                        iops_limit: 500,
                        updated_at_ms: 1_000,
                    },
                    audit: test_audit("set_scrub_iops"),
                },
            ),
            (
                CommandDomain::Branches,
                "create_branch",
                ControllerCommand::CreateBranch {
                    req: CreateBranchReq {
                        branch_id: BranchId::parse("exp/test").expect("branch id"),
                        parent_branch: None,
                        scope: BranchScope::Table("docs".into()),
                        as_of: None,
                    },
                    now_ms: 1_000,
                    audit: test_audit("create_branch"),
                },
            ),
            (
                CommandDomain::Projections,
                "create_projection",
                ControllerCommand::CreateProjection {
                    req: CreateProjectionReq::new(MountProjectionSpec {
                        projection_id: ProjectionId::parse("proj-1").expect("proj id"),
                        export_path: "/lake/test".into(),
                        source: ProjectionSource::S3Bucket {
                            bucket: "bucket-a".into(),
                            prefix: String::new(),
                        },
                        mode: ProjectionMode::ReadOnly,
                        rbac: ProjectionRbacScope {
                            owner_principal: "alice".into(),
                            allowed_principals: Vec::new(),
                            allow_read_roles: vec!["reader".into()],
                            allow_write_roles: Vec::new(),
                            read_only_for_non_owners: true,
                        },
                        entries: Vec::new(),
                    }),
                    now_ms: 1_000,
                    audit: test_audit("create_projection"),
                },
            ),
            (
                CommandDomain::AutoRag,
                "upsert_auto_rag_policy",
                ControllerCommand::UpsertAutoRagPolicy {
                    req: CreateAutoRagPolicyReq {
                        policy_id: "rag-docs".into(),
                        source_bucket: "bucket-a".into(),
                        prefix_filter: String::new(),
                        target_table: "docs_chunks".into(),
                        vector_index_name: None,
                        sparse_index_name: None,
                        chunk_tokens: 512,
                        chunk_overlap: 64,
                        sparse_bm25: true,
                        dense_embed: None,
                        max_object_bytes: 1_048_576,
                        enabled: true,
                    },
                    now_ms: 1_000,
                    audit: test_audit("upsert_auto_rag_policy"),
                },
            ),
            (
                CommandDomain::Shield,
                "upsert_shield_policy",
                ControllerCommand::UpsertShieldPolicy {
                    policy: Box::new(ShieldPolicy {
                        enabled: true,
                        ..ShieldPolicy::default()
                    }),
                    audit: test_audit("upsert_shield_policy"),
                },
            ),
        ]
    }

    #[test]
    fn serde_round_trip_and_domain_classification_cover_all_domains() {
        let samples = representative_commands();
        let mut seen_domains = HashSet::new();

        for (expected_domain, expected_tag, cmd) in samples {
            seen_domains.insert(expected_domain);
            assert_eq!(cmd.domain(), expected_domain);
            assert_eq!(cmd.cmd_name(), expected_tag);
            assert!(
                cmd.validate().is_ok(),
                "expected valid command {expected_tag}"
            );

            let bytes = serde_json::to_vec(&cmd).expect("serialize command");
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).expect("decode json value");
            assert_eq!(
                value.get("cmd").and_then(|v| v.as_str()),
                Some(expected_tag),
                "wire cmd tag mismatch for {expected_tag}"
            );

            let decoded: ControllerCommand =
                serde_json::from_slice(&bytes).expect("round-trip deserialize");
            assert_eq!(decoded, cmd, "round-trip mismatch for {expected_tag}");
        }

        for domain in CommandDomain::ALL {
            assert!(
                seen_domains.contains(&domain),
                "missing representative test command for domain {domain}"
            );
        }
    }

    #[test]
    fn raft_on_disk_wire_format_and_deny_unknown_fields_remain_strict() {
        let raw_noop = r#"{"cmd":"noop"}"#;
        let noop: ControllerCommand = serde_json::from_str(raw_noop).expect("decode noop");
        assert_eq!(noop, ControllerCommand::Noop);
        assert!(!noop.has_audit());

        let raw_gc = r#"{"cmd":"gc_expired_state","now_ms":12345}"#;
        let gc: ControllerCommand = serde_json::from_str(raw_gc).expect("decode gc");
        assert_eq!(gc, ControllerCommand::GcExpiredState { now_ms: 12345 });
        assert_eq!(gc.domain(), CommandDomain::Pki);

        let raw_delete_table = r#"{"cmd":"delete_table","table_name":"users"}"#;
        let del: ControllerCommand =
            serde_json::from_str(raw_delete_table).expect("decode legacy delete_table");
        assert_eq!(
            del,
            ControllerCommand::DeleteTable {
                table_name: "users".into(),
                audit: None,
            }
        );

        let unknown_field = r#"{"cmd":"gc_expired_state","now_ms":1,"unexpected":true}"#;
        assert!(serde_json::from_str::<ControllerCommand>(unknown_field).is_err());
    }

    #[test]
    fn per_domain_validation_rejects_invalid_payloads_including_nested_batch() {
        let bad_autorag = ControllerCommand::DeleteAutoRagPolicy {
            policy_id: "../escape".into(),
            audit: test_audit("delete_autorag"),
        };
        assert_eq!(bad_autorag.domain(), CommandDomain::AutoRag);
        assert!(matches!(
            bad_autorag.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));

        let bad_shield = ControllerCommand::UnquarantinePrincipal {
            principal_id: "   ".into(),
            now_ms: 10,
            audit: test_audit("unquarantine"),
        };
        assert_eq!(bad_shield.domain(), CommandDomain::Shield);
        assert!(matches!(
            bad_shield.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));

        let batch = ControllerCommand::Batch {
            commands: vec![ControllerCommand::Noop, bad_shield],
        };
        assert!(batch.has_audit());
        assert!(batch.validate().is_err());
    }
}
