use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn cli_branch_help_local_pool_and_console_http_modes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("branch-pool.img");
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
    let help = run_cli(&["branch", "--help"]);
    assert!(help.contains("gamja branch create"));
    assert!(help.contains("--strategy fast-forward|source-wins|fail-on-conflict"));
    assert!(help.contains("--as-of"));

    // 2. Local offline pool::BranchStore mode via --image & --config.
    run_cli(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "134217728",
    ]);
    std::fs::write(&cfg, format!("devices = [{:?}]\n", img.to_str().unwrap())).unwrap();

    let created: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "create",
        "exp/local-1",
        "--scope",
        "table:orders",
        "--as-of",
        "gen:0",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(created["branch_id"], "exp/local-1");
    assert_eq!(created["scope"]["kind"], "table");
    assert_eq!(created["scope"]["target"], "orders");

    let listed: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "list",
        "--scope",
        "table:orders",
        "--config",
        cfg.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(listed["branches"].as_array().unwrap().len(), 1);

    let diffed: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "diff",
        "--source",
        "exp/local-1",
        "--target",
        "main",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(diffed["source_branch"], "exp/local-1");
    assert_eq!(diffed["target_branch"], "main");
    assert!(diffed["entries"].is_array());

    let merged: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "merge",
        "--source",
        "exp/local-1",
        "--target",
        "main",
        "--strategy",
        "source-wins",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(merged["strategy"], "source_wins");
    assert_eq!(merged["source_branch"], "exp/local-1");

    let deleted: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "delete",
        "exp/local-1",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(deleted["deleted"], true);

    // 3. Remote Console HTTP API mode (--console + --cookie + --csrf).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("GET /console/api/admin/branches") {
                serde_json::json!({
                    "branches": [{
                        "branch_id": "remote-exp",
                        "scope": { "kind": "bucket", "target": "ml-data" },
                        "base_generation": 4,
                        "base_timestamp_ms": 1700000000000u64,
                        "created_at_ms": 1700000000000u64,
                        "overlay_key_count": 2,
                        "status": "active"
                    }]
                })
                .to_string()
            } else {
                serde_json::json!({
                    "source_branch": "remote-exp",
                    "target_branch": "main",
                    "strategy": "fast_forward",
                    "merged_keys": 2,
                    "deleted_keys": 0,
                    "overwritten_keys": 0,
                    "conflicts": [],
                    "committed_generation": 5,
                    "merged_at_ms": 1700000001000u64
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let remote_list: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "list",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_list["branches"][0]["branch_id"], "remote-exp");

    let remote_merge: serde_json::Value = serde_json::from_str(&run_cli(&[
        "branch",
        "merge",
        "--source",
        "remote-exp",
        "--strategy",
        "fast-forward",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--csrf",
        "csrf1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_merge["strategy"], "fast_forward");
    server.join().unwrap();
}
