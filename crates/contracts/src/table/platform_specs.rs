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

pub fn auth_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi()],
        None,
    )
}

pub fn auth_resource_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.resource_policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi()],
        None,
    )
}

pub fn auth_sessions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.sessions",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi()],
        Some("ttl_secs"),
    )
}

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
        ("upload_key", AttributeType::String),
        None,
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn webdav_locks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Webdav,
        "_gamja.webdav.locks",
        ("scope_key", AttributeType::String),
        Some(("token", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_token".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("token", AttributeType::String),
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
        ("principal_id", AttributeType::String),
        None,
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

pub fn lambda_functions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.functions",
        ("namespace", AttributeType::String),
        Some(("function_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn lambda_versions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.versions",
        ("function_key", AttributeType::String),
        Some(("version", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn lambda_aliases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.aliases",
        ("function_key", AttributeType::String),
        Some(("alias_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.lambda.*` platform table specifications.
pub fn lambda_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        lambda_functions_spec(),
        lambda_versions_spec(),
        lambda_aliases_spec(),
    ]
}
