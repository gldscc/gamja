use super::common::build_single_node_cluster;
use contracts::{
    auto_rag::{
        AutoRagDlqEntry, AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq,
        EmbedEndpointConfig,
    },
    controller::PeerRole,
};
use gamja_controller::{ControllerNode, api, autorag_ctrl::ControllerAutoRagService};
use model::{Error, Result};
use transport::{ControllerHttpRequest, pki::PeerPrincipal};

#[test]
fn controller_autorag_catalog_secret_masking_reopen_dlq_replay_and_ops_rbac() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, _init) = build_single_node_cluster(dir.path(), "autorag-ctrl-cluster")?;
    let mut node = ControllerNode::start(cfg.clone())?;

    let svc = ControllerAutoRagService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);

    // SSRF embed endpoint must be rejected.
    let ssrf_err = svc.upsert_policy(&CreateAutoRagPolicyReq {
        policy_id: "bad-ssrf".into(),
        source_bucket: "docs".into(),
        prefix_filter: String::new(),
        target_table: "rag_tbl".into(),
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens: 512,
        chunk_overlap: 64,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: "http://169.254.169.254/latest/meta-data/".into(),
            model: "m".into(),
            api_key: None,
            dimensions: 1536,
            allow_local_loopback: true,
        }),
        max_object_bytes: 16 * 1024 * 1024,
        enabled: true,
    });
    assert!(matches!(ssrf_err, Err(Error::InvalidArgument(_))));

    let secret_key = "sk-ctrl-super-secret-8877";
    let created = svc.upsert_policy(&CreateAutoRagPolicyReq {
        policy_id: "docs-hybrid".into(),
        source_bucket: "ml-docs".into(),
        prefix_filter: "guides/".into(),
        target_table: "ml_rag_chunks".into(),
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens: 512,
        chunk_overlap: 64,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: "https://api.example.com/v1/embeddings".into(),
            model: "text-embedding-3-small".into(),
            api_key: Some(secret_key.into()),
            dimensions: 1536,
            allow_local_loopback: false,
        }),
        max_object_bytes: 16 * 1024 * 1024,
        enabled: true,
    })?;
    assert_eq!(created.policy.policy_id, "docs-hybrid");
    assert_eq!(
        created
            .policy
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_deref()),
        Some("****8877")
    );

    // Record cumulative stats and a pending DLQ entry.
    svc.record_status(
        Some(AutoRagStats {
            policy_id: "docs-hybrid".into(),
            indexed_objects: 12,
            indexed_chunks: 60,
            skipped_unchanged_chunks: 14,
            deleted_objects: 2,
            failed_events: 1,
            dlq_count: 1,
            last_sync_ms: 1_700_000_001_000,
            last_error: Some("embed 502".into()),
        }),
        vec![AutoRagDlqEntry {
            entry_id: "dlq-1".into(),
            policy_id: "docs-hybrid".into(),
            event_type: "object.put".into(),
            bucket: "ml-docs".into(),
            object_key: "guides/intro.md".into(),
            error: "embed 502".into(),
            retry_count: 1,
            failed_at_ms: 1_700_000_001_000,
        }],
    )?;

    // Restart controller and confirm policy, masked secret, stats, and DLQ survive reopen cleanly.
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;

    let restarted =
        ControllerAutoRagService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let listed = restarted.list_statuses(None, None)?;
    assert_eq!(listed.len(), 1);
    let serialized = serde_json::to_string(&listed).unwrap();
    assert!(
        !serialized.contains(secret_key),
        "plaintext api_key leaked!"
    );
    assert_eq!(
        listed[0]
            .policy
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_deref()),
        Some("****8877")
    );
    assert_eq!(listed[0].stats.indexed_chunks, 60);
    assert_eq!(listed[0].stats.skipped_unchanged_chunks, 14);
    assert_eq!(listed[0].dlq_entries.len(), 1);

    // HTTP-over-mTLS handler routes + PeerRole RBAC enforcement.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let handler = api::build_handler(node.consensus().clone());
    let agent_peer = PeerPrincipal {
        fingerprint: [1u8; 16],
        node_id: "agent-1".into(),
        role: PeerRole::Agent,
    };
    let console_peer = PeerPrincipal {
        fingerprint: [2u8; 16],
        node_id: "console-1".into(),
        role: PeerRole::Console,
    };

    // Agent cannot upsert, delete, or replay Auto-RAG policies (403), but can list (masked).
    let forbidden_upsert = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/autorag/upsert".into(),
        body: serde_json::to_vec(&CreateAutoRagPolicyReq {
            policy_id: "agent-should-fail".into(),
            source_bucket: "b1".into(),
            prefix_filter: String::new(),
            target_table: "t1".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 512,
            chunk_overlap: 64,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 16 * 1024 * 1024,
            enabled: true,
        })
        .unwrap(),
        peer: Some(agent_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(forbidden_upsert.status, 403);

    let agent_list = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/autorag/list".into(),
        body: Vec::new(),
        peer: Some(agent_peer),
        fingerprint: None,
    }));
    assert_eq!(agent_list.status, 200);
    let agent_list_txt = String::from_utf8(agent_list.body.clone()).unwrap();
    assert!(!agent_list_txt.contains(secret_key));
    let agent_items: Vec<AutoRagStatusReply> = serde_json::from_slice(&agent_list.body).unwrap();
    assert_eq!(agent_items.len(), 1);

    // Console admin lists DLQ, replays DLQ, creates a BM25 policy, and deletes both.
    let dlq_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/autorag/dlq".into(),
        body: serde_json::to_vec(&serde_json::json!({ "policy_id": "docs-hybrid" })).unwrap(),
        peer: Some(console_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(dlq_resp.status, 200);
    let dlq_entries: Vec<AutoRagDlqEntry> = serde_json::from_slice(&dlq_resp.body).unwrap();
    assert_eq!(dlq_entries.len(), 1);

    let replay_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/autorag/replay".into(),
        body: serde_json::to_vec(&serde_json::json!({ "policy_id": "docs-hybrid" })).unwrap(),
        peer: Some(console_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(replay_resp.status, 200);
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_resp.body).unwrap();
    assert_eq!(replay_json["recovered"], 1);
    assert_eq!(restarted.list_dlq(Some("docs-hybrid"))?.len(), 0);
    assert_eq!(restarted.get_status("docs-hybrid")?.stats.dlq_count, 0);

    let bm25_upsert = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/autorag/upsert".into(),
        body: serde_json::to_vec(&CreateAutoRagPolicyReq {
            policy_id: "docs-bm25".into(),
            source_bucket: "ml-docs".into(),
            prefix_filter: String::new(),
            target_table: "ml_bm25".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 512,
            chunk_overlap: 64,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 16 * 1024 * 1024,
            enabled: true,
        })
        .unwrap(),
        peer: Some(console_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(bm25_upsert.status, 200);

    for pid in ["docs-hybrid", "docs-bm25"] {
        let del = rt.block_on(handler(ControllerHttpRequest {
            path: "/v1/ctrl/ops/autorag/delete".into(),
            body: serde_json::to_vec(&serde_json::json!({ "policy_id": pid })).unwrap(),
            peer: Some(console_peer.clone()),
            fingerprint: None,
        }));
        assert_eq!(del.status, 200);
    }

    assert!(restarted.list_statuses(None, None)?.is_empty());
    node.shutdown()?;
    Ok(())
}
