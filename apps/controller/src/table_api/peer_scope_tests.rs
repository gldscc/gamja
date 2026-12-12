//! Per-`PeerRole` isolation of `/v1/ctrl/tables/{list,compact}` (#797).

use super::handle_request;
use crate::{
    config::{ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES},
    consensus::ConsensusEngine,
    election_timing::{DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS},
    store::ControllerStore,
};
use contracts::{
    controller::PeerRole,
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        AttributeType, KeyAttribute, KeySchema, PlatformService, ProvisionedThroughput, TableId,
        TableOwnership, TableSchema,
    },
};
use pki::PeerPrincipal;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{ControllerHttpRequest, ControllerHttpResponse};
use zeroize::Zeroizing;

fn schema(id: u64, name: &str, service: Option<PlatformService>) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
        ownership: service.map_or(TableOwnership::User, |service| {
            TableOwnership::PlatformManaged { service }
        }),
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
        created_at_ms: 0,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

const ORDERS: u64 = 101;
const SQS_QUEUES: u64 = 102;
const AUTH_SESSIONS: u64 = 103;
const FUNCTIONS: u64 = 104;
const IDP_USERS: u64 = 105;

fn leader(dir: &std::path::Path) -> Arc<ConsensusEngine> {
    let store =
        Arc::new(ControllerStore::open(dir, ReplicaGroupId([7; 16]), ReplicaId([7; 16])).unwrap());
    let cfg = ControllerConfig {
        node_id: "ctrl-1".into(),
        cluster_id: "peer-scope-test".into(),
        group_id: ReplicaGroupId([7; 16]),
        replica_id: ReplicaId([7; 16]),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: 0,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: 1_000,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let consensus =
        ConsensusEngine::new(cfg, store.clone(), vec![], vec![], Zeroizing::new(vec![])).unwrap();
    consensus.ephemeral().on_become_leader(1);
    store.seed_catalog_tables_for_test(vec![
        schema(ORDERS, "orders", None),
        schema(SQS_QUEUES, "_gamja.sqs.queues", Some(PlatformService::Sqs)),
        schema(
            AUTH_SESSIONS,
            "_gamja.auth.sessions",
            Some(PlatformService::Auth),
        ),
        schema(
            FUNCTIONS,
            "_gamja.function.functions",
            Some(PlatformService::Function),
        ),
        schema(IDP_USERS, "_gamja.idp.users", Some(PlatformService::Idp)),
    ]);
    consensus
}

async fn call(
    consensus: &Arc<ConsensusEngine>,
    role: PeerRole,
    path: &str,
    body: serde_json::Value,
) -> ControllerHttpResponse {
    handle_request(
        consensus,
        ControllerHttpRequest {
            path: path.into(),
            content_type: "application/json".into(),
            body: serde_json::to_vec(&body).unwrap(),
            peer: Some(PeerPrincipal {
                fingerprint: [9; 16],
                role,
                node_id: format!("{}-1", role.as_str()),
            }),
            fingerprint: Some([9; 16]),
            remote_addr: None,
        },
    )
    .await
}

async fn listed(consensus: &Arc<ConsensusEngine>, role: PeerRole, limit: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let body = serde_json::json!({
            "limit": limit,
            "scope": "all",
            "exclusive_start_table_name": cursor,
        });
        let resp = call(consensus, role, "/v1/ctrl/tables/list", body).await;
        assert_eq!(resp.status, 200, "{role:?} list");
        let reply: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        for table in reply["tables"].as_array().unwrap() {
            names.push(table["name"].as_str().unwrap().to_owned());
        }
        match reply["last_evaluated_table_name"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return names,
        }
    }
}

#[tokio::test]
async fn list_tables_hides_platform_tables_owned_by_other_services() {
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());

    // Page size 1 proves the filter runs inside pagination (no empty or leaking pages).
    let sqs = listed(&consensus, PeerRole::GatewaySqs, 1).await;
    assert_eq!(sqs, ["_gamja.auth.sessions", "_gamja.sqs.queues", "orders"]);

    let function = listed(&consensus, PeerRole::GatewayFunction, 10).await;
    assert_eq!(
        function,
        [
            "_gamja.auth.sessions",
            "_gamja.function.functions",
            "orders"
        ]
    );

    let csi = listed(&consensus, PeerRole::CsiNode, 10).await;
    assert_eq!(csi, ["orders"]);

    let controller = listed(&consensus, PeerRole::Controller, 2).await;
    assert_eq!(
        controller.len(),
        5,
        "controller sees the whole catalog: {controller:?}"
    );
}

#[tokio::test]
async fn compact_vectors_rejects_non_owning_roles_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());
    let compact = |table: u64| serde_json::json!({ "table_id": table, "index_name": "embedding", "partition_id": null });

    for (role, table) in [
        (PeerRole::GatewayTable, AUTH_SESSIONS),
        (PeerRole::GatewayTable, IDP_USERS),
        (PeerRole::GatewayS3, SQS_QUEUES),
        (PeerRole::CliAdmin, FUNCTIONS),
    ] {
        let resp = call(&consensus, role, "/v1/ctrl/tables/compact", compact(table)).await;
        assert_eq!(resp.status, 403, "{role:?} compact table {table}");
    }

    // Authorized callers pass the ownership gate and reach the index lookup (no such index).
    for (role, table) in [
        (PeerRole::GatewayTable, ORDERS),
        (PeerRole::Controller, SQS_QUEUES),
    ] {
        let resp = call(&consensus, role, "/v1/ctrl/tables/compact", compact(table)).await;
        assert_eq!(resp.status, 404, "{role:?} compact table {table}");
    }
}
