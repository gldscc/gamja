use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn cli_rag_help_local_store_secret_masking_and_console_http_modes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("rag-pool.img");
    let cfg = dir.path().join("storage.toml");

    let run_cli = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "gamja {args:?} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // 1. Clean help text.
    let help = run_cli(&["rag", "--help"]);
    assert!(help.contains("gamja rag create"));
    assert!(help.contains("--chunk-tokens 512"));
    assert!(help.contains("--overlap 64"));

    // 2. Local offline volume::Store mode via --image & --config.
    run_cli(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "134217728",
    ]);
    std::fs::write(&cfg, format!("devices = [{:?}]\n", img.to_str().unwrap())).unwrap();

    let bm25_out = run_cli(&[
        "rag",
        "create",
        "--id",
        "docs-bm25",
        "--bucket",
        "knowledge-base",
        "--table",
        "rag_chunks",
        "--prefix",
        "docs/",
        "--chunk-tokens",
        "512",
        "--overlap",
        "64",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]);
    let bm25_json: serde_json::Value = serde_json::from_str(&bm25_out).unwrap();
    assert_eq!(bm25_json["policy"]["policy_id"], "docs-bm25");
    assert_eq!(bm25_json["policy"]["source_bucket"], "knowledge-base");
    assert_eq!(bm25_json["policy"]["target_table"], "rag_chunks");
    assert_eq!(bm25_json["policy"]["prefix_filter"], "docs/");
    assert_eq!(bm25_json["policy"]["sparse_bm25"], true);
    assert!(bm25_json["policy"]["dense_embed"].is_null());

    let hybrid_out = run_cli(&[
        "rag",
        "create",
        "--id",
        "docs-hybrid",
        "--bucket",
        "knowledge-base",
        "--table",
        "rag_hybrid",
        "--embed-url",
        "https://api.example.com/v1/embeddings",
        "--embed-model",
        "text-embedding-3-small",
        "--embed-dims",
        "1536",
        "--embed-key",
        "sk-super-secret-9876",
        "--config",
        cfg.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !hybrid_out.contains("sk-super-secret-9876"),
        "API key leaked in CLI output!"
    );
    let hybrid_json: serde_json::Value = serde_json::from_str(&hybrid_out).unwrap();
    assert_eq!(hybrid_json["policy"]["policy_id"], "docs-hybrid");
    assert_eq!(hybrid_json["policy"]["dense_embed"]["api_key"], "****9876");

    let list_out = run_cli(&["rag", "list", "--config", cfg.to_str().unwrap(), "--json"]);
    assert!(!list_out.contains("sk-super-secret-9876"));
    let list_json: serde_json::Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(list_json["policies"].as_array().unwrap().len(), 2);

    let status_out = run_cli(&[
        "rag",
        "status",
        "docs-hybrid",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]);
    assert!(!status_out.contains("sk-super-secret-9876"));
    let status_json: serde_json::Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(status_json["policy"]["policy_id"], "docs-hybrid");
    assert_eq!(status_json["stats"]["policy_id"], "docs-hybrid");
    assert_eq!(status_json["dlq_entries"].as_array().unwrap().len(), 0);

    let del_json: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "delete",
        "docs-bm25",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["policy_id"], "docs-bm25");

    let list_after: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "list",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(list_after["policies"].as_array().unwrap().len(), 1);

    // 3. Remote Console HTTP API mode (--console + --user-space + --cookie + --csrf).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let sample_status = serde_json::json!({
            "policy": {
                "policy_id": "remote-rag",
                "source_bucket": "bucket-a",
                "prefix_filter": "kb/",
                "target_table": "team_a_rag",
                "vector_index_name": null,
                "sparse_index_name": "rag_bm25_idx",
                "chunk_tokens": 512,
                "chunk_overlap": 64,
                "sparse_bm25": true,
                "dense_embed": null,
                "max_object_bytes": 16777216,
                "enabled": true,
                "created_at_ms": 1700000000000u64,
                "updated_at_ms": 1700000000000u64
            },
            "stats": {
                "policy_id": "remote-rag",
                "indexed_objects": 4,
                "indexed_chunks": 20,
                "skipped_unchanged_chunks": 3,
                "deleted_objects": 0,
                "failed_events": 0,
                "dlq_count": 0,
                "last_sync_ms": 1700000001000u64,
                "last_error": null
            },
            "dlq_entries": []
        });
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("POST /console/api/user/autorag/create")
                || req.contains("GET /console/api/user/autorag/remote-rag")
            {
                sample_status.to_string()
            } else if req.contains("GET /console/api/user/autorag") {
                serde_json::json!({ "policies": [sample_status] }).to_string()
            } else {
                serde_json::json!({ "deleted": true, "policy_id": "remote-rag" }).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let remote_created: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "create",
        "--id",
        "remote-rag",
        "--bucket",
        "bucket-a",
        "--table",
        "team_a_rag",
        "--prefix",
        "kb/",
        "--user-space",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--csrf",
        "csrf1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_created["policy"]["policy_id"], "remote-rag");

    let remote_list: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "list",
        "--user-space",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(
        remote_list["policies"][0]["policy"]["policy_id"],
        "remote-rag"
    );

    let remote_status: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "status",
        "remote-rag",
        "--user-space",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_status["stats"]["indexed_chunks"], 20);
    assert_eq!(remote_status["stats"]["skipped_unchanged_chunks"], 3);

    let remote_del: serde_json::Value = serde_json::from_str(&run_cli(&[
        "rag",
        "delete",
        "remote-rag",
        "--user-space",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--csrf",
        "csrf1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_del["deleted"], true);
    server.join().unwrap();
}
