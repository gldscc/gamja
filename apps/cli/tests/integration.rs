#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! Slim `gamja` operator CLI & Full Multi-Process MSA E2E test binary (single integration target).

#[path = "integration/branches.rs"]
mod branches;
#[path = "integration/chaos_nemesis.rs"]
mod chaos_nemesis;
#[path = "integration/mount.rs"]
mod mount;
#[path = "integration/msa_e2e.rs"]
mod msa_e2e;
#[path = "integration/rag.rs"]
mod rag;
#[path = "integration/shield.rs"]
mod shield;
#[path = "integration/table_vector_e2e.rs"]
mod table_vector_e2e;

use std::process::Command;

#[test]
fn native_subcommand_returns_standard_usage_error() {
    for args in [
        &["native"][..],
        &["native", "serve"][..],
        &["native", "block", "serve", "nonexistent.toml"][..],
        &["native", "check-config"][..],
        &["native", "info"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "gamja {args:?} unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Usage:") && stderr.contains("gamja storage"),
            "unexpected stderr for {args:?}: {stderr}"
        );
    }
}

#[test]
fn slim_cli_offline_storage_and_topology_commands_work() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let img2 = dir.path().join("pool2.img");
    let cfg = dir.path().join("storage.toml");

    let run = |args: &[&str]| {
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

    run(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "268435456",
    ]);
    std::fs::write(&cfg, format!("devices = [{:?}]\n", img.to_str().unwrap())).unwrap();

    let info = run(&["storage", "info", cfg.to_str().unwrap()]);
    assert!(info.contains("kernel_backing_devices="));

    let dev_json: serde_json::Value =
        serde_json::from_str(&run(&["storage", "inspect-devices", cfg.to_str().unwrap()])).unwrap();
    assert!(dev_json["pool_id"].is_string());
    assert_eq!(dev_json["candidates"][0]["state"], "matching_member");

    let stripes_json: serde_json::Value =
        serde_json::from_str(&run(&["storage", "inspect-stripes", cfg.to_str().unwrap()])).unwrap();
    assert_eq!(stripes_json["stripe_count"], 0);

    run(&["storage", "gc-offline", cfg.to_str().unwrap()]);
    run(&["storage", "gc-physical", cfg.to_str().unwrap()]);
    let joined = run(&[
        "storage",
        "join-image",
        cfg.to_str().unwrap(),
        img2.to_str().unwrap(),
        "33554432",
    ]);
    assert!(joined.contains("device="));
}

#[test]
fn cli_dx_context_output_completions_diag_backup_ask_and_sse() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let ctx_file = dir.path().join("contexts.toml");
    let bundle_path = dir.path().join("diag/bundle.tar.zst");

    let run_cli = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .env("GAMJA_CONTEXTS_FILE", &ctx_file)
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

    // 1. Multi-context CRUD + secret masking + --output json/yaml/table.
    run_cli(&[
        "context",
        "set",
        "lab",
        "--controller",
        "https://127.0.0.1:7443",
        "--token",
        "tok-secret-value-4321",
        "--operator",
        "sre-1",
        "--use",
    ]);
    let ctx_json: serde_json::Value =
        serde_json::from_str(&run_cli(&["--output", "json", "context", "list"])).unwrap();
    assert_eq!(ctx_json["current_context"], "lab");
    let ctx_str = ctx_json.to_string();
    assert!(!ctx_str.contains("tok-secret-value-4321"));
    assert!(ctx_str.contains("****4321"));

    let ctx_yaml = run_cli(&["--output", "yaml", "context", "list"]);
    assert!(ctx_yaml.contains("current_context: lab"));
    let ctx_table = run_cli(&["--output", "table", "context", "list"]);
    assert!(ctx_table.contains("lab"));

    // 2. Completions for bash, zsh, fish.
    for shell in ["bash", "zsh", "fish"] {
        let script = run_cli(&["completions", shell]);
        assert!(script.contains("gamja"));
        assert!(script.contains("preflight"));
    }

    // 3. Preflight, doctor, and diag --out <bundle.tar.zst> (verify valid zstd + ustar).
    let preflight: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "preflight",
        "--state-dir",
        dir.path().to_str().unwrap(),
    ]))
    .unwrap();
    assert!(preflight["limits"]["worker_threads"].as_u64().unwrap() >= 1);

    let doctor: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "doctor",
        "--state-dir",
        dir.path().to_str().unwrap(),
    ]))
    .unwrap();
    assert!(doctor["passed"].as_u64().unwrap() >= 1);

    run_cli(&[
        "--output",
        "json",
        "diag",
        "--state-dir",
        dir.path().to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
    ]);
    let compressed = std::fs::File::open(&bundle_path).unwrap();
    let mut dec = zstd::stream::read::Decoder::new(compressed).unwrap();
    let mut tar_bytes = Vec::new();
    dec.read_to_end(&mut tar_bytes).unwrap();
    assert!(tar_bytes.len().is_multiple_of(512));
    assert_eq!(&tar_bytes[257..263], b"ustar\0");
    let tar_text = String::from_utf8_lossy(&tar_bytes);
    assert!(!tar_text.contains("tok-secret-value-4321"));

    // 4. Local backup run / verify / restore.
    let src_dir = dir.path().join("src");
    let bkp_dir = dir.path().join("bkp");
    let rst_dir = dir.path().join("rst");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("data.txt"), b"chaos-backup-data").unwrap();
    run_cli(&[
        "backup",
        "run",
        "--backup-dir",
        bkp_dir.to_str().unwrap(),
        "--snapshot-id",
        "s1",
        "--input",
        src_dir.to_str().unwrap(),
    ]);
    let ver: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "backup",
        "verify",
        "--backup-dir",
        bkp_dir.to_str().unwrap(),
        "s1",
    ]))
    .unwrap();
    assert_eq!(ver["valid"], true);
    run_cli(&[
        "backup",
        "restore",
        "--backup-dir",
        bkp_dir.to_str().unwrap(),
        "--snapshot-id",
        "s1",
        "--out",
        rst_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        std::fs::read(rst_dir.join("data.txt")).unwrap(),
        b"chaos-backup-data"
    );

    // 5. Mock HTTP Console `/console/api/autopilot/ask`, direct `/v1/autopilot/ask`, & SSE `/v1/events/stream`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            if req_text.contains("POST /v1/autopilot/ask") {
                assert!(req_text.contains("Authorization: Bearer ap-tok-1"));
                let body = serde_json::json!({
                    "configured": true,
                    "mode": "enabled",
                    "model_used": "google/gemini-2.5-flash",
                    "escalated_to_deep": false,
                    "steps_taken": 1,
                    "answer": "Direct gamja-autopilot verified.",
                    "blocked_cards": []
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            } else if req_text.contains("POST /console/api/autopilot/ask") {
                let body = serde_json::json!({
                    "model_used": "gemini-2.5-flash",
                    "escalated_to_deep": false,
                    "steps_taken": 2,
                    "answer": "NVMe-02 latency spike detected; cascading brake capped isolation at 1.",
                    "blocked_cards": [{
                        "card_id": "card-1",
                        "action": "drain_node",
                        "target": "agent-2",
                        "status": "pending"
                    }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            } else {
                let evt = serde_json::json!({
                    "specversion": "1.0",
                    "id": "evt-99",
                    "source": "gamja-controller/ctrl-1",
                    "type": "io.gamja.scrub.repaired",
                    "time_ms": 1700000000123u64,
                    "subject": "shard-0",
                    "severity": "warning",
                    "data": {"repaired": true}
                })
                .to_string();
                let body = format!("id: 99\nevent: cloudevent\ndata: {evt}\n\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{}",
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        }
    });

    let ask_out: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "ask",
        "why is nvme slow?",
        "--console",
        &format!("http://{addr}"),
    ]))
    .unwrap();
    assert_eq!(ask_out["model_used"], "gemini-2.5-flash");
    assert_eq!(ask_out["blocked_cards"][0]["card_id"], "card-1");

    let direct_ask_out: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "ask",
        "check direct autopilot",
        "--autopilot-url",
        &format!("http://{addr}"),
        "--token",
        "ap-tok-1",
    ]))
    .unwrap();
    assert_eq!(direct_ask_out["answer"], "Direct gamja-autopilot verified.");

    run_cli(&[
        "context",
        "set",
        "lab",
        "--autopilot-url",
        &format!("http://{addr}"),
        "--token",
        "ap-tok-1",
    ]);
    let ctx_ask_out: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "ask",
        "check context autopilot_url",
    ]))
    .unwrap();
    assert_eq!(ctx_ask_out["mode"], "enabled");

    let sse_out: serde_json::Value = serde_json::from_str(&run_cli(&[
        "--output",
        "json",
        "events",
        "watch",
        "--sse",
        &format!("http://{addr}/v1/events/stream"),
        "--severity",
        "warning",
        "--once",
    ]))
    .unwrap();
    assert_eq!(sse_out.as_array().unwrap().len(), 1);
    assert_eq!(sse_out[0]["id"], "evt-99");

    server.join().unwrap();
}
