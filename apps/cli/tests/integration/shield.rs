use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn cli_shield_help_local_worm_and_console_http_modes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("shield-pool.img");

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

    let help = run_cli(&["shield", "--help"]);
    assert!(help.contains("gamja shield status"));
    assert!(help.contains("gamja shield policy"));
    assert!(help.contains("gamja shield quarantine"));
    assert!(help.contains("gamja shield worm-seal"));
    assert!(help.contains("gamja shield worm-restore"));

    // Local offline WormLockStore + quarantine state via --image.
    run_cli(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "134217728",
    ]);

    let sealed: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "worm-seal",
        "--lock-id",
        "worm-cli-1",
        "--scope",
        "bucket:finance",
        "--snapshot-id",
        "snap-pre-attack",
        "--generation",
        "42",
        "--retain-secs",
        "3600",
        "--principal",
        "user:mallory",
        "--reason",
        "ransomware burst",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(sealed["lock_id"], "worm-cli-1");
    assert_eq!(sealed["base_generation"], 42);

    let worms: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "worm-list",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(worms["active_worm_locks"].as_array().unwrap().len(), 1);

    let quar: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "quarantine",
        "--principal",
        "user:mallory",
        "--reason",
        "high-entropy burst",
        "--incident",
        "inc-cli-1",
        "--worm-lock-id",
        "worm-cli-1",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(quar["principal_id"], "user:mallory");

    let updated_policy: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "policy",
        "--add-exempt-principal",
        "svc:backup",
        "--add-exempt-bucket",
        "cold-archive",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(
        updated_policy["exempt_principals"],
        serde_json::json!(["svc:backup"])
    );
    assert_eq!(
        updated_policy["exempt_buckets"],
        serde_json::json!(["cold-archive"])
    );

    let status_text = run_cli(&["shield", "status", "--image", img.to_str().unwrap()]);
    assert!(status_text.contains("exempt_principals"));
    assert!(status_text.contains("svc:backup"));
    assert!(status_text.contains("exempt_buckets"));
    assert!(status_text.contains("cold-archive"));

    let updated_policy_2: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "policy",
        "--add-exempt-principal",
        "user:etl",
        "--remove-exempt-principal",
        "svc:backup",
        "--exempt-buckets",
        "staging,archive-2",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(
        updated_policy_2["exempt_principals"],
        serde_json::json!(["user:etl"])
    );
    assert_eq!(
        updated_policy_2["exempt_buckets"],
        serde_json::json!(["staging", "archive-2"])
    );

    let policy_text = run_cli(&["shield", "policy", "--image", img.to_str().unwrap()]);
    assert!(policy_text.contains("exempt_principals"));
    assert!(policy_text.contains("user:etl"));
    assert!(policy_text.contains("exempt_buckets"));
    assert!(policy_text.contains("staging, archive-2"));

    let status: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "status",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(status["active_worm_locks"].as_array().unwrap().len(), 1);
    assert_eq!(
        status["quarantined_principals"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        status["policy"]["exempt_principals"],
        serde_json::json!(["user:etl"])
    );
    assert_eq!(
        status["policy"]["exempt_buckets"],
        serde_json::json!(["staging", "archive-2"])
    );

    let restored: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "worm-restore",
        "worm-cli-1",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(restored["restored"], true);
    assert_eq!(restored["lock"]["lock_id"], "worm-cli-1");

    let unquar: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "unquarantine",
        "user:mallory",
        "--image",
        img.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(unquar["unquarantined"], true);

    // Console HTTP mode (--console + --cookie + --csrf).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF reading request");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]);
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| val.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_len {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF reading body");
                raw.extend_from_slice(&buf[..n]);
            }
            let req = String::from_utf8_lossy(&raw);
            let req_body = String::from_utf8_lossy(&raw[header_end..header_end + content_len]);
            let body = if req.contains("GET /console/api/admin/shield/status") {
                serde_json::json!({
                    "policy": {
                        "enabled": true,
                        "compression_ratio_floor": 0.96,
                        "min_burst_ops": 32,
                        "min_burst_bytes": 1048576,
                        "window_secs": 30,
                        "auto_worm_freeze": true,
                        "auto_quarantine_principal": true,
                        "worm_retain_secs": 86400,
                        "exempt_principals": ["svc:backup"],
                        "exempt_buckets": ["cold-archive"]
                    },
                    "active_worm_locks": [],
                    "quarantined_principals": [],
                    "suspected_alerts_total": 2
                })
                .to_string()
            } else if req.contains("POST /console/api/admin/shield/policy") {
                req_body.into_owned()
            } else if req.contains("POST /console/api/admin/shield/quarantine") {
                serde_json::json!({
                    "principal_id": "user:mallory",
                    "reason": "remote quarantine",
                    "incident_id": "inc-remote-1",
                    "quarantined_at_ms": 1700000000000u64,
                    "quarantined_by": "admin"
                })
                .to_string()
            } else {
                serde_json::json!({
                    "unquarantined": true,
                    "principal": {
                        "principal_id": "user:mallory",
                        "reason": "remote quarantine",
                        "incident_id": "inc-remote-1",
                        "quarantined_at_ms": 1700000000000u64,
                        "quarantined_by": "admin"
                    }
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

    let remote_status: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "status",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=admin_sess",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_status["suspected_alerts_total"], 2);

    let remote_status_text = run_cli(&[
        "shield",
        "status",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=admin_sess",
    ]);
    assert!(remote_status_text.contains("exempt_principals"));
    assert!(remote_status_text.contains("svc:backup"));
    assert!(remote_status_text.contains("exempt_buckets"));
    assert!(remote_status_text.contains("cold-archive"));

    let remote_policy: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "policy",
        "--exempt-principals",
        "svc:backup,svc:etl",
        "--add-exempt-bucket",
        "staging-tmp",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=admin_sess",
        "--csrf",
        "csrf_admin",
        "--json",
    ]))
    .unwrap();
    assert_eq!(
        remote_policy["exempt_principals"],
        serde_json::json!(["svc:backup", "svc:etl"])
    );
    assert_eq!(
        remote_policy["exempt_buckets"],
        serde_json::json!(["cold-archive", "staging-tmp"])
    );

    let remote_quar: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "quarantine",
        "--principal",
        "user:mallory",
        "--reason",
        "remote quarantine",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=admin_sess",
        "--csrf",
        "csrf_admin",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_quar["principal_id"], "user:mallory");

    let remote_unquar: serde_json::Value = serde_json::from_str(&run_cli(&[
        "shield",
        "unquarantine",
        "user:mallory",
        "--console",
        &format!("http://{addr}"),
        "--cookie",
        "gamja_session=admin_sess",
        "--csrf",
        "csrf_admin",
        "--json",
    ]))
    .unwrap();
    assert_eq!(remote_unquar["unquarantined"], true);

    server.join().unwrap();
}
