use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn cli_mount_help_local_pool_and_console_http_modes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("mount-pool.img");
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
    let help = run_cli(&["mount", "--help"]);
    assert!(help.contains("gamja mount create"));
    assert!(help.contains("--source <s3://bucket[/prefix]|oci://repo:tag>"));
    assert!(help.contains("--mode ro|cow"));

    // 2. Local offline pool::ProjectionStore mode via --image & --config.
    run_cli(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "134217728",
    ]);
    std::fs::write(&cfg, format!("devices = [{:?}]\n", img.to_str().unwrap())).unwrap();

    let created_s3: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "create",
        "--id",
        "s3-lake",
        "--source",
        "s3://ml-data/parquet/",
        "--export",
        "/lake/parquet",
        "--mode",
        "ro",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(created_s3["projection_id"], "s3-lake");
    assert_eq!(created_s3["export_path"], "/lake/parquet");
    assert_eq!(created_s3["source"]["kind"], "s3_bucket");
    assert_eq!(created_s3["source"]["bucket"], "ml-data");
    assert_eq!(created_s3["source"]["prefix"], "parquet/");
    assert_eq!(created_s3["mode"]["kind"], "read_only");
    assert_eq!(created_s3["copied_bytes"], 0);

    let created_oci: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "create",
        "--id",
        "oci-model",
        "--source",
        "oci://team-a/llama3:latest",
        "--export",
        "/models/llama3",
        "--mode",
        "cow",
        "--branch",
        "exp/llama-overlay",
        "--config",
        cfg.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(created_oci["projection_id"], "oci-model");
    assert_eq!(created_oci["source"]["kind"], "oci_repository_tag");
    assert_eq!(created_oci["source"]["repository"], "team-a/llama3");
    assert_eq!(created_oci["source"]["reference"], "latest");
    assert_eq!(created_oci["mode"]["kind"], "cow_branch_overlay");
    assert_eq!(created_oci["mode"]["branch_id"], "exp/llama-overlay");

    let listed: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "list",
        "--config",
        cfg.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(listed["projections"].as_array().unwrap().len(), 2);

    let deleted: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "delete",
        "s3-lake",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["projection_id"], "s3-lake");

    let listed_after: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "list",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(listed_after["projections"].as_array().unwrap().len(), 1);

    // 3. Remote Console HTTP API mode (--console + --user-space + --cookie + --csrf).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("POST /console/api/user/projections/create") {
                serde_json::json!({
                    "projection_id": "remote-s3",
                    "export_path": "/s3/remote",
                    "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "" },
                    "mode": { "kind": "read_only" },
                    "rbac": {
                        "owner_principal": "alice",
                        "allowed_principals": [],
                        "allow_read_roles": [],
                        "allow_write_roles": [],
                        "read_only_for_non_owners": true
                    },
                    "file_count": 0,
                    "dir_count": 1,
                    "total_bytes": 0,
                    "copied_bytes": 0,
                    "created_at_ms": 1700000000000u64
                })
                .to_string()
            } else if req.contains("GET /console/api/user/projections") {
                serde_json::json!({
                    "projections": [{
                        "projection_id": "remote-s3",
                        "export_path": "/s3/remote",
                        "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "" },
                        "mode": { "kind": "read_only" },
                        "rbac": {
                            "owner_principal": "alice",
                            "allowed_principals": [],
                            "allow_read_roles": [],
                            "allow_write_roles": [],
                            "read_only_for_non_owners": true
                        },
                        "file_count": 0,
                        "dir_count": 1,
                        "total_bytes": 0,
                        "copied_bytes": 0,
                        "created_at_ms": 1700000000000u64
                    }]
                })
                .to_string()
            } else {
                serde_json::json!({
                    "deleted": true,
                    "projection_id": "remote-s3"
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

    let remote_created: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "create",
        "--id",
        "remote-s3",
        "--source",
        "s3://bucket-a",
        "--export",
        "/s3/remote",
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
    assert_eq!(remote_created["projection_id"], "remote-s3");

    let remote_list: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "list",
        "--user-space",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=sess1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_list["projections"][0]["projection_id"], "remote-s3");

    let remote_del: serde_json::Value = serde_json::from_str(&run_cli(&[
        "mount",
        "delete",
        "remote-s3",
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
