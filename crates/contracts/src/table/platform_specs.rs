//! Canonical `EnsurePlatformTableSpec` definitions for all `_gamja.<service>.<table>` tables.

use super::schema::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    PlatformService, Projection, TtlSpec,
};

fn key_attr(name: &str, kind: AttributeType) -> KeyAttribute {
    KeyAttribute {
        name: name.to_owned(),
        kind,
    }
}

mod function;

pub use function::{
    ESM_BY_POLL_STATE_INDEX, function_aliases_spec, function_event_invoke_configs_spec,
    function_event_source_mapping_claims_spec, function_event_source_mappings_spec,
    function_functions_spec, function_platform_table_specs, function_policies_spec,
    function_versions_spec,
};

fn spec(
    service: PlatformService,
    name: &str,
    pk: (&str, AttributeType),
    sk: Option<(&str, AttributeType)>,
    gsis: Vec<GlobalSecondaryIndex>,
    ttl_attr: Option<&str>,
) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.to_owned(),
        service,
        key_schema: KeySchema {
            partition_key: key_attr(pk.0, pk.1),
            sort_key: sk.map(|(n, k)| key_attr(n, k)),
        },
        lsis: Vec::new(),
        gsis,
        ttl: ttl_attr.map(|attr| TtlSpec {
            attr_name: attr.to_owned(),
            enabled: true,
        }),
    }
}

fn epoch_gsi() -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: "by_epoch".to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr("epoch_bucket", AttributeType::String),
            sort_key: Some(key_attr("epoch", AttributeType::Number)),
        },
        projection: Projection::All,
    }
}

fn key_gsi() -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: "by_key".to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr("key_bucket", AttributeType::String),
            sort_key: Some(key_attr("full_key", AttributeType::String)),
        },
        projection: Projection::All,
    }
}

pub fn auth_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        None,
    )
}

pub fn auth_resource_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.resource_policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        None,
    )
}

pub fn auth_sessions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.sessions",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        Some("ttl_secs"),
    )
}

/// Canonical S3 bucket metadata table (`_gamja.s3.buckets`), storing typed bucket records
/// (including optional bucket website configuration fields; never multipart operational state).
pub fn s3_buckets_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.buckets",
        ("bucket", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Dedicated S3 multipart operational table (`_gamja.s3.multipart`) storing 64-way striped
/// quota counters, part staging intents, GC tasks, web-upload completion jobs, and TTL markers
/// with composite `(pk, sk)` keys and native `ttl_secs`.
pub fn s3_multipart_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.multipart",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn s3_uploads_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.uploads",
        ("upload_id", AttributeType::String),
        None,
        vec![GlobalSecondaryIndex {
            name: "by_dataset".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("dataset_key", AttributeType::String),
                sort_key: Some(key_attr("object_sort", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        Some("ttl_secs"),
    )
}

pub fn s3_parts_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.parts",
        ("upload_id", AttributeType::String),
        Some(("part_number", AttributeType::Number)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn registry_manifests_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.manifests",
        ("repo", AttributeType::String),
        Some(("digest", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_kind".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("kind", AttributeType::String),
                sort_key: Some(key_attr("repo_digest", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn registry_tags_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.tags",
        ("repo", AttributeType::String),
        Some(("tag", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_digest".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("digest", AttributeType::String),
                sort_key: Some(key_attr("repo_tag", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn registry_uploads_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.uploads",
        ("record_kind", AttributeType::String),
        Some(("item_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

/// Dedicated OCI registry repository catalog table (`_gamja.registry.repos`).
pub fn registry_repos_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.repos",
        ("catalog", AttributeType::String),
        Some(("repo", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Dedicated OCI registry manifest GC queue table (`_gamja.registry.gc`).
pub fn registry_gc_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.gc",
        ("gc_kind", AttributeType::String),
        Some(("task_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn webdav_locks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Webdav,
        "_gamja.webdav.locks",
        ("scope_key", AttributeType::String),
        Some(("path_token", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_token".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("token_id", AttributeType::String),
                sort_key: None,
            },
            projection: Projection::All,
        }],
        Some("ttl_secs"),
    )
}

pub fn nfs_leases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Nfs,
        "_gamja.nfs.leases",
        ("partition_key", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn autorag_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.policies",
        ("policy_id", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autorag_outbox_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.outbox",
        ("policy_id", AttributeType::String),
        Some(("event_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn autorag_dlq_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.dlq",
        ("policy_id", AttributeType::String),
        Some(("entry_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn shield_quarantine_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Shield,
        "_gamja.shield.quarantine",
        ("scope", AttributeType::String),
        Some(("principal_id", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn shield_events_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Shield,
        "_gamja.shield.events",
        ("scope", AttributeType::String),
        Some(("event_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn rdb_clusters_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.clusters",
        ("cluster_id", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn rdb_databases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.databases",
        ("cluster_id", AttributeType::String),
        Some(("db_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_schemas_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.schemas",
        ("db_id", AttributeType::String),
        Some(("schema_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_tables_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.tables",
        ("db_id", AttributeType::String),
        Some(("table_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_indexes_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.indexes",
        ("db_id", AttributeType::String),
        Some(("index_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_roles_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.roles",
        ("cluster_id", AttributeType::String),
        Some(("role_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_snapshots_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.snapshots",
        ("db_id", AttributeType::String),
        Some(("snapshot_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.rdb.*` catalog platform table specifications.
pub fn rdb_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        rdb_clusters_spec(),
        rdb_databases_spec(),
        rdb_schemas_spec(),
        rdb_tables_spec(),
        rdb_indexes_spec(),
        rdb_roles_spec(),
        rdb_snapshots_spec(),
    ]
}

pub fn csi_volumes_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Csi,
        "_gamja.csi.volumes",
        ("cluster_id", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn csi_snapshots_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Csi,
        "_gamja.csi.snapshots",
        ("cluster_id", AttributeType::String),
        Some(("snapshot_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.csi.*` platform table specifications.
pub fn csi_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![csi_volumes_spec(), csi_snapshots_spec()]
}

pub fn autopilot_leases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.leases",
        ("lease_key", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autopilot_state_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.state",
        ("state_key", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autopilot_audit_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.audit",
        ("stream_key", AttributeType::String),
        Some(("seq", AttributeType::Number)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.autopilot.*` platform table specifications.
pub fn autopilot_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        autopilot_leases_spec(),
        autopilot_state_spec(),
        autopilot_audit_spec(),
    ]
}

fn idp_gsi(name: &str, pk_name: &str, sk_name: &str) -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr(pk_name, AttributeType::String),
            sort_key: Some(key_attr(sk_name, AttributeType::String)),
        },
        projection: Projection::All,
    }
}

/// Canonical unified Identity & SCIM 2.0 Directory table (`_gamja.idp.directory`).
pub fn idp_directory_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        "_gamja.idp.directory",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![
            idp_gsi("gsi_email", "gsi_email_pk", "sk"),
            idp_gsi("gsi_client_id", "gsi_client_id_pk", "sk"),
            idp_gsi("gsi_tenant_group", "gsi_tenant_group_pk", "sk"),
            idp_gsi("gsi_kind", "entity_kind", "entity_sk"),
        ],
        Some("expires_at_sec"),
    )
}

/// Canonical federated Workload OIDC issuer registry table (`_gamja.idp.oidc`).
pub fn idp_oidc_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        "_gamja.idp.oidc",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Canonical IdP OAuth/OIDC token family table (`_gamja.idp.tokens`).
pub fn idp_tokens_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        "_gamja.idp.tokens",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![idp_gsi("gsi_family_id", "gsi_family_id_pk", "sk")],
        Some("expires_at_sec"),
    )
}

/// Canonical Vault secrets table (`_gamja.vault.secrets`).
pub fn vault_secrets_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Vault,
        "_gamja.vault.secrets",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![idp_gsi(
            "gsi_tenant_group",
            "gsi_tenant_group_pk",
            "gsi_tenant_group_sk",
        )],
        Some("expires_at_sec"),
    )
}

/// Canonical Vault KMS audit table (`_gamja.vault.kms_audit`).
pub fn vault_kms_audit_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Vault,
        "_gamja.vault.kms_audit",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Canonical Console User Space resource ownership metadata table (`_gamja.console.owners`).
pub fn console_owners_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Console,
        "_gamja.console.owners",
        ("resource_kind", AttributeType::String),
        Some(("resource_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Canonical SQS queue catalog table (`_gamja.sqs.queues`) keyed by `(namespace, queue_name)`
/// so `ListQueues` executes as a tenant-scoped `O(log N + K)` `QueryReq`.
pub fn sqs_queues_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Sqs,
        "_gamja.sqs.queues",
        ("namespace", AttributeType::String),
        Some(("queue_name", AttributeType::String)),
        vec![
            GlobalSecondaryIndex {
                name: "by_arn".to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr("queue_arn", AttributeType::String),
                    sort_key: None,
                },
                projection: Projection::All,
            },
            GlobalSecondaryIndex {
                name: "by_dlq_target".to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr("dlq_target_arn", AttributeType::String),
                    sort_key: Some(key_attr("pk", AttributeType::String)),
                },
                projection: Projection::All,
            },
        ],
        None,
    )
}

/// Canonical SQS DLQ message move tasks table (`_gamja.sqs.move_tasks`) keyed by
/// `(source_arn, task_handle)`.
pub fn sqs_move_tasks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Sqs,
        "_gamja.sqs.move_tasks",
        ("source_arn", AttributeType::String),
        Some(("task_handle", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_handle".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("task_handle", AttributeType::String),
                sort_key: None,
            },
            projection: Projection::All,
        }],
        None,
    )
}

/// Complete ordered set of `_gamja.sqs.*` platform table specifications.
pub fn sqs_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![sqs_queues_spec(), sqs_move_tasks_spec()]
}
