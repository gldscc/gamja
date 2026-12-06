mod domain;
mod types;
mod validate;

pub use domain::{CommandDomain, ControllerCommand};
pub use types::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, ApplyOutcome, ClientDedupRecord, DeduplicatedCommand,
    RaftMeta, RecordPromotionAuditCmd, RejectedKind, ReplayAutoRagDlqCmd, RestoreWormSnapshotCmd,
    RotateScimTokenCmd, StoredExternalAuthConfig,
};
pub(in crate::store) use validate::validate_autorag_id;

#[cfg(test)]
mod tests {
    use super::{
        domain::{CommandAuditMode, CommandMetadata},
        *,
    };
    use crate::audit::AuditInput;
    use contracts::controller::PeerRole;
    use std::collections::HashSet;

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

    #[test]
    fn command_domains_serde_wire_format_and_validation() {
        let audit = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
        let samples = [
            (CommandDomain::Control, "noop", r#"{"cmd":"noop"}"#.to_owned()),
            (CommandDomain::Control, "batch", r#"{"cmd":"batch","commands":[{"cmd":"noop"},{"cmd":"gc_expired_state","now_ms":999}]}"#.into()),
            (CommandDomain::Pki, "init_ca", r#"{"cmd":"init_ca","root":{"cluster_id":"c1","root_cert_pem":"pem","root_key_pkcs8_der":[1,2,3],"ski":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],"ca_sha256_pin":[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],"next_serial":1}}"#.into()),
            (CommandDomain::Pki, "gc_expired_state", r#"{"cmd":"gc_expired_state","now_ms":5000}"#.into()),
            (CommandDomain::Topology, "set_agents_state", format!(r#"{{"cmd":"set_agents_state","updates":[["01010101010101010101010101010101","maintenance"]],"audit":{audit}}}"#)),
            (CommandDomain::Topology, "upsert_placement_policy", format!(r#"{{"cmd":"upsert_placement_policy","policy":{{"policy_id":"default","erasure_policy":"auto","tier1_replicas":null,"failure_domain":null,"required_zone":null,"preferred_media_class":null,"single_node_disk_ec":false,"updated_at_ms":0}},"audit":{audit}}}"#)),
            (CommandDomain::Tables, "create_table", format!(r#"{{"cmd":"create_table","schema":{{"id":42,"name":"docs","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000}},"directory":{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":null,"group_id":"09090909090909090909090909090909","epoch":1}}]}},"replica_groups":[],"audit":{audit}}}"#)),
            (CommandDomain::Tables, "delete_table", r#"{"cmd":"delete_table","table_name":"docs"}"#.into()),
            (CommandDomain::Ops, "record_outbox_event", r#"{"cmd":"record_outbox_event","event":{"specversion":"1.0","id":"e1","source":"ctrl/a","type":"io.gamja.ops.test","time_ms":1700000000000,"subject":"s","severity":"info","data":{"ok":true}},"created_at_ms":1700000000000}"#.into()),
            (CommandDomain::Ops, "set_scrub_iops", format!(r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"n1","iops_limit":500,"updated_at_ms":1000}},"audit":{audit}}}"#)),
            (CommandDomain::Branches, "create_branch", format!(r#"{{"cmd":"create_branch","req":{{"branch_id":"exp/t","parent_branch":null,"scope":{{"kind":"table","target":"docs"}},"as_of":null}},"now_ms":1000,"audit":{audit}}}"#)),
            (CommandDomain::Projections, "create_projection", format!(r#"{{"cmd":"create_projection","req":{{"spec":{{"projection_id":"p1","export_path":"/lake/t","source":{{"kind":"s3_bucket","bucket":"b","prefix":""}},"mode":{{"kind":"read_only"}},"rbac":{{"owner_principal":"a","allowed_principals":[],"allow_read_roles":["r"],"allow_write_roles":[],"read_only_for_non_owners":true}},"entries":[]}}}},"now_ms":1000,"audit":{audit}}}"#)),
            (CommandDomain::AutoRag, "upsert_auto_rag_policy", format!(r#"{{"cmd":"upsert_auto_rag_policy","req":{{"policy_id":"rag-docs","source_bucket":"bucket-a","prefix_filter":"","target_table":"docs_chunks","vector_index_name":null,"sparse_index_name":null,"chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":null,"max_object_bytes":1048576,"enabled":true}},"now_ms":1000,"audit":{audit}}}"#)),
            (CommandDomain::Shield, "upsert_shield_policy", format!(r#"{{"cmd":"upsert_shield_policy","policy":{{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":60,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":[],"exempt_buckets":[]}},"audit":{audit}}}"#)),
        ];

        let mut seen = HashSet::new();
        for (dom, tag, raw) in samples {
            seen.insert(dom);
            let cmd: ControllerCommand = serde_json::from_str(&raw).expect(tag);
            assert!(
                cmd.domain() == dom && cmd.cmd_name() == tag && cmd.validate().is_ok(),
                "{tag}"
            );
            let enc = serde_json::to_vec(&cmd).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&enc).unwrap();
            assert_eq!(v["cmd"].as_str(), Some(tag));
            assert_eq!(
                serde_json::from_slice::<ControllerCommand>(&enc).unwrap(),
                cmd
            );
        }
        assert!(CommandDomain::ALL.iter().all(|d| seen.contains(d)));

        let noop: ControllerCommand = serde_json::from_str(r#"{"cmd":"noop"}"#).unwrap();
        assert!(noop == ControllerCommand::Noop && !noop.has_audit());
        let del: ControllerCommand =
            serde_json::from_str(r#"{"cmd":"delete_table","table_name":"users"}"#).unwrap();
        assert_eq!(
            del,
            ControllerCommand::DeleteTable {
                table_name: "users".into(),
                audit: None
            }
        );
        assert!(
            serde_json::from_str::<ControllerCommand>(
                r#"{"cmd":"gc_expired_state","now_ms":1,"unexpected":true}"#
            )
            .is_err()
        );

        let bad_rag = ControllerCommand::DeleteAutoRagPolicy {
            policy_id: "../escape".into(),
            audit: Box::new(test_audit("del")),
        };
        let bad_sh = ControllerCommand::UnquarantinePrincipal {
            principal_id: "   ".into(),
            now_ms: 10,
            audit: Box::new(test_audit("uq")),
        };
        assert!(matches!(
            bad_rag.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));
        assert!(matches!(
            bad_sh.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));
        let batch = ControllerCommand::Batch {
            commands: vec![ControllerCommand::Noop, bad_sh],
        };
        assert!(batch.has_audit() && batch.validate().is_err());
    }

    #[test]
    fn metadata_registry_exhaustively_covers_all_50_variants_and_wire_tags() {
        let audit = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
        let id16 = "01010101010101010101010101010101";
        let arr16 = "[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]";
        let arr20 = "[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]";
        let arr32 = "[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5]";
        let grp = format!(
            r#"{{"group_id":"{id16}","leader_replica":"{id16}","term":1,"members":["{id16}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}"#
        );
        let cert = format!(
            r#"{{"serial":1,"fingerprint":{arr16},"role":"agent","node_id":"n1","dns_names":[],"ip_addrs":[],"issued_at_ms":1,"expires_at_ms":2,"revoked":false}}"#
        );
        let schema = r#"{"id":42,"name":"docs","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1000}"#;
        let dir = format!(
            r#"{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":null,"group_id":"{id16}","epoch":1}}]}}"#
        );
        let cloud_evt = r#"{"specversion":"1.0","id":"e1","source":"ctrl/a","type":"io.gamja.ops.test","time_ms":1700000000000,"subject":"s","severity":"info","data":{"ok":true}}"#;
        let owner = format!(
            r#"{{"pool":{arr16},"address":"127.0.0.1:7001","epoch":1,"dataset":1,"start":"a","end":null}}"#
        );
        let gw_pool = "[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2]";

        let all_raw_commands: Vec<String> = vec![
            // Control (3)
            r#"{"cmd":"noop"}"#.into(),
            r#"{"cmd":"deduplicated","request_id":"req-1","command":{"cmd":"noop"}}"#.into(),
            r#"{"cmd":"batch","commands":[]}"#.into(),
            // Pki (6)
            format!(
                r#"{{"cmd":"init_ca","root":{{"cluster_id":"c1","root_cert_pem":"pem","root_key_pkcs8_der":[1,2,3],"ski":{arr20},"ca_sha256_pin":{arr32},"next_serial":1}}}}"#
            ),
            format!(
                r#"{{"cmd":"issue_join_token","record":{{"token_id":"{id16}","secret_hash":{arr32},"role":"agent","node_hint":"n1","created_by":"admin","created_at_ms":1,"expires_at_ms":2,"max_uses":1,"used_count":0,"revoked":false}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"revoke_join_token","token_id":{arr16},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"enroll_cert","token_id":{arr16},"now_ms":1,"cert_record":{cert},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"renew_cert","cert_record":{cert},"audit":{audit}}}"#),
            r#"{"cmd":"gc_expired_state","now_ms":1000}"#.into(),
            // Topology (10)
            format!(
                r#"{{"cmd":"upsert_agent","record":{{"replica_id":"{id16}","pool_id":"p1","node_id":"n1","rack":"r1","rpc_addr":"127.0.0.1:7001","role":"standalone","node_state":"active","last_heartbeat_ms":1,"last_status":null}}}}"#
            ),
            format!(r#"{{"cmd":"upsert_replica_group","record":{grp}}}"#),
            format!(r#"{{"cmd":"register_owner","owner":{owner},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"create_placement","placement":{{"gateway_pool":{gw_pool},"shard":0,"owner":{owner}}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"admin_audit_and_state","audit":{audit}}}"#),
            r#"{"cmd":"commit_failover_update"}"#.into(),
            format!(
                r#"{{"cmd":"advance_cluster_epoch","failed_agents":[],"reason":"test","now_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"record_promotion_audit","epoch":1,"promotions":[],"reported_at_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_placement_policy","policy":{{"policy_id":"default","erasure_policy":"auto","tier1_replicas":null,"failure_domain":null,"required_zone":null,"preferred_media_class":null,"single_node_disk_ec":false,"updated_at_ms":0}},"audit":{audit}}}"#
            ),
            r#"{"cmd":"set_agents_state","updates":[]}"#.into(),
            // Tables (3)
            format!(r#"{{"cmd":"create_table","schema":{schema},"directory":{dir}}}"#),
            r#"{"cmd":"delete_table","table_name":"docs"}"#.into(),
            format!(
                r#"{{"cmd":"flip_partition_directory","table_id":42,"expected_epoch":1,"directory":{dir}}}"#
            ),
            // Ops (14)
            format!(r#"{{"cmd":"record_outbox_event","event":{cloud_evt},"created_at_ms":1}}"#),
            r#"{"cmd":"set_outbox_dispatch_cursor","seq":1}"#.into(),
            format!(
                r#"{{"cmd":"upsert_hook","hook":{{"id":"h1","name":"n","url":"https://example.com/hook"}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"delete_hook","hook_id":"h1","audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"upsert_hook_dlq","entry":{{"entry_id":"d1","hook_id":"h1","event":{cloud_evt},"attempts":1,"last_error":"err","last_http_status":500,"failed_at_ms":1}}}}"#
            ),
            r#"{"cmd":"remove_hook_dlq","entry_id":"d1"}"#.into(),
            format!(
                r#"{{"cmd":"upsert_tenant_quota","quota":{{"tenant_id":"t1","soft_bytes":512,"hard_bytes":1024,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_ilm_policy","policy":{{"policy_id":"ilm1","dataset":"b1","rules":[],"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_snapshot_schedule","schedule":{{"schedule_id":"s1","dataset":"b1","interval_secs":3600,"keep_last":7,"max_age_secs":86400,"enabled":true,"last_run_ms":null}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"update_feature_gate","gate":{{"min_node_version":"1.0.0","supported_features":[],"active_features":[]}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"upsert_external_auth","config":{{}},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"rotate_scim_token","token_hash":"h","token_masked":"m","updated_at_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"n1","iops_limit":500,"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"set_rebalance_throttle","config":{{"target":"cluster","mbps":100,"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            // Branches (3)
            format!(
                r#"{{"cmd":"create_branch","req":{{"branch_id":"exp/a","parent_branch":null,"scope":{{"kind":"table","target":"docs"}},"as_of":null}},"now_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"merge_branch","req":{{"source_branch":"exp/a","target_branch":"main","strategy":"fail_on_conflict"}},"now_ms":1,"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"delete_branch","req":{{"branch_id":"exp/a"}},"audit":{audit}}}"#),
            // Projections (2)
            format!(
                r#"{{"cmd":"create_projection","req":{{"spec":{{"projection_id":"p1","export_path":"/lake/t","source":{{"kind":"s3_bucket","bucket":"b","prefix":""}},"mode":{{"kind":"read_only"}},"rbac":{{"owner_principal":"a","allowed_principals":[],"allow_read_roles":["r"],"allow_write_roles":[],"read_only_for_non_owners":true}},"entries":[]}}}},"now_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"delete_projection","req":{{"projection_id":"p1"}},"audit":{audit}}}"#
            ),
            // AutoRag (4)
            format!(
                r#"{{"cmd":"upsert_auto_rag_policy","req":{{"policy_id":"rag1","source_bucket":"b1","prefix_filter":"","target_table":"t1","vector_index_name":null,"sparse_index_name":null,"chunk_tokens":256,"chunk_overlap":32,"sparse_bm25":true,"dense_embed":null,"max_object_bytes":65536,"enabled":true}},"now_ms":1,"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"delete_auto_rag_policy","policy_id":"rag1","audit":{audit}}}"#),
            r#"{"cmd":"record_auto_rag_status"}"#.into(),
            format!(r#"{{"cmd":"replay_auto_rag_dlq","limit":10,"now_ms":1,"audit":{audit}}}"#),
            // Shield (6)
            format!(
                r#"{{"cmd":"upsert_shield_policy","policy":{{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":60,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":[],"exempt_buckets":[]}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"seal_worm_snapshot","lock":{{"lock_id":"w1","scope":"bucket:b","snapshot_id":"s1","base_generation":1,"sealed_at_ms":1,"retain_until_ms":2,"sealed_by":"admin","principal_id":"u1","reason":"r"}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"delete_worm_snapshot","lock_id":"w1","now_ms":2,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"restore_worm_snapshot","lock_id":"w1","target_scope":"bucket:b","target_generation":1,"reason":"r","now_ms":2,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"quarantine_principal","record":{{"principal_id":"u1","reason":"r","incident_id":"i1","worm_lock_id":null,"quarantined_at_ms":1,"quarantined_by":"admin"}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"unquarantine_principal","principal_id":"u1","now_ms":2,"audit":{audit}}}"#
            ),
        ];

        assert_eq!(ControllerCommand::METADATA.len(), 51);
        assert_eq!(all_raw_commands.len(), ControllerCommand::METADATA.len());

        let mut seen_names = HashSet::new();
        let mut seen_domains = HashSet::new();
        for raw in &all_raw_commands {
            let cmd: ControllerCommand =
                serde_json::from_str(raw).unwrap_or_else(|e| panic!("failed to parse {raw}: {e}"));
            let meta: CommandMetadata = cmd.metadata();
            assert!(
                seen_names.insert(meta.cmd_name),
                "duplicate cmd_name {}",
                meta.cmd_name
            );
            seen_domains.insert(meta.domain);
            assert_eq!(cmd.cmd_name(), meta.cmd_name);
            assert_eq!(cmd.domain(), meta.domain);
            assert_eq!(
                ControllerCommand::metadata_by_name(meta.cmd_name),
                Some(meta)
            );

            let value = serde_json::to_value(&cmd).unwrap();
            assert_eq!(
                value["cmd"].as_str(),
                Some(meta.cmd_name),
                "serde wire tag mismatch for {}",
                meta.cmd_name
            );
            assert_eq!(
                serde_json::from_value::<ControllerCommand>(value).unwrap(),
                cmd
            );

            match meta.audit_mode {
                CommandAuditMode::None | CommandAuditMode::Optional | CommandAuditMode::Batch => {
                    assert!(!cmd.has_audit(), "expected no audit for {}", meta.cmd_name);
                }
                CommandAuditMode::Required => {
                    assert!(cmd.has_audit(), "expected audit for {}", meta.cmd_name);
                }
            }
        }

        // Verify exact 1-to-1 match between METADATA table and our 51 parsed variants.
        let metadata_names: HashSet<&str> = ControllerCommand::METADATA
            .iter()
            .map(|m| m.cmd_name)
            .collect();
        assert_eq!(metadata_names.len(), 51);
        assert_eq!(seen_names, metadata_names);
        assert!(CommandDomain::ALL.iter().all(|d| seen_domains.contains(d)));
        assert_eq!(ControllerCommand::metadata_by_name("unknown_cmd"), None);

        // Verify optional-audit variants flip `has_audit()` to true when `audit: Some(...)`.
        let optional_with_audit = [
            ControllerCommand::CommitFailoverUpdate {
                group_update: None,
                agent_updates: Vec::new(),
                audit: Some(Box::new(test_audit("failover"))),
            },
            ControllerCommand::SetAgentsState {
                updates: Vec::new(),
                audit: Some(Box::new(test_audit("state"))),
            },
            ControllerCommand::DeleteTable {
                table_name: "docs".into(),
                audit: Some(Box::new(test_audit("del"))),
            },
            ControllerCommand::RecordAutoRagStatus {
                stats: None,
                upsert_dlq: Vec::new(),
                audit: Some(Box::new(test_audit("rag"))),
            },
        ];
        for cmd in optional_with_audit {
            assert_eq!(cmd.metadata().audit_mode, CommandAuditMode::Optional);
            assert!(cmd.has_audit());
        }
        let audited_batch = ControllerCommand::Batch {
            commands: vec![
                ControllerCommand::Noop,
                ControllerCommand::DeleteHook {
                    hook_id: "h1".into(),
                    audit: Box::new(test_audit("del_hook")),
                },
            ],
        };
        assert_eq!(audited_batch.metadata().audit_mode, CommandAuditMode::Batch);
        assert!(audited_batch.has_audit());
    }

    #[test]
    fn controller_command_stack_footprint_and_boxed_wire_compat() {
        // Pre-box footprint was 480 bytes; keep it within a single 64-byte cache line.
        assert!(
            std::mem::size_of::<ControllerCommand>() <= 64,
            "ControllerCommand grew to {} bytes (budget <= 64 bytes)",
            std::mem::size_of::<ControllerCommand>()
        );

        let audit_json = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","outcome":"ok","detail":"d"}"#;
        let boxed_golden_cases = [
            format!(
                r#"{{"cmd":"advance_cluster_epoch","failed_agents":[],"reason":"timeout","now_ms":10,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"record_promotion_audit","epoch":2,"promotions":[],"reported_at_ms":20,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"rotate_scim_token","token_hash":"abcd","token_masked":"****abcd","updated_at_ms":30,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"replay_auto_rag_dlq","limit":16,"now_ms":40,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"replay_auto_rag_dlq","policy_id":"rag1","entry_id":"e1","limit":4,"now_ms":41,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"restore_worm_snapshot","lock_id":"w1","target_scope":"bucket:b","target_generation":9,"reason":"approved","now_ms":50,"audit":{audit_json}}}"#
            ),
        ];

        for raw in boxed_golden_cases {
            let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let parsed: ControllerCommand = serde_json::from_str(&raw).unwrap();
            let reencoded = serde_json::to_value(&parsed).unwrap();
            assert_eq!(reencoded, expected, "wire JSON drift for {raw}");

            // Every boxed payload struct must still enforce `deny_unknown_fields`.
            let mut with_extra = expected.clone();
            with_extra
                .as_object_mut()
                .unwrap()
                .insert("unexpected_field".into(), serde_json::json!(true));
            assert!(
                serde_json::from_value::<ControllerCommand>(with_extra).is_err(),
                "expected deny_unknown_fields rejection for {raw}"
            );
        }

        // Verify unified StoredExternalAuthConfig + HookUpsertRequest preserve secret persistence & Debug redaction.
        let hook_cmd: ControllerCommand = serde_json::from_str(&format!(
            r#"{{"cmd":"upsert_hook","hook":{{"id":"h1","name":"n","url":"https://example.com/hook","secret":"whsec_super_secret_1234"}},"audit":{audit_json}}}"#
        ))
        .unwrap();
        assert!(!format!("{hook_cmd:?}").contains("whsec_super_secret_1234"));
        let hook_wire = serde_json::to_string(&hook_cmd).unwrap();
        assert!(hook_wire.contains("whsec_super_secret_1234"));
        assert_eq!(
            serde_json::from_str::<ControllerCommand>(&hook_wire).unwrap(),
            hook_cmd
        );

        let auth_cmd: ControllerCommand = serde_json::from_str(&format!(
            r#"{{"cmd":"upsert_external_auth","config":{{"oidc":{{"enabled":true,"issuer_url":"https://idp.example.com","client_id":"cid","client_secret":"oidc_super_secret_9876"}}}},"audit":{audit_json}}}"#
        ))
        .unwrap();
        assert!(!format!("{auth_cmd:?}").contains("oidc_super_secret_9876"));
        let auth_wire = serde_json::to_string(&auth_cmd).unwrap();
        assert!(auth_wire.contains("oidc_super_secret_9876"));
        assert_eq!(
            serde_json::from_str::<ControllerCommand>(&auth_wire).unwrap(),
            auth_cmd
        );
    }
}
