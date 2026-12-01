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
            audit: test_audit("del"),
        };
        let bad_sh = ControllerCommand::UnquarantinePrincipal {
            principal_id: "   ".into(),
            now_ms: 10,
            audit: test_audit("uq"),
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
}
