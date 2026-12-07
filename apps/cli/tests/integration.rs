#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! Slim `gamja` operator CLI & Full Multi-Process MSA E2E test binary.

#[path = "integration/chaos_nemesis.rs"]
mod chaos_nemesis;
#[path = "integration/msa_e2e.rs"]
mod msa_e2e;
#[path = "integration/table_vector_e2e.rs"]
mod table_vector_e2e;

use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
    process::Command,
    thread,
};

fn cli(line: &str, env: Option<(&str, &Path)>) -> String {
    let args: Vec<&str> = line.split_whitespace().collect();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    let out = cmd.args(&args).output().unwrap();
    assert!(
        out.status.success(),
        "gamja {args:?}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn clij(line: &str, env: Option<(&str, &Path)>) -> Value {
    serde_json::from_str(&cli(line, env)).unwrap()
}

fn mock_http<F>(n: usize, mut f: F) -> (SocketAddr, thread::JoinHandle<()>)
where
    F: FnMut(&str, &str) -> (&'static str, String) + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        for _ in 0..n {
            let (mut s, _) = l.accept().unwrap();
            let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
            let end = loop {
                let k = s.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..k]);
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let clen = String::from_utf8_lossy(&raw[..end])
                .lines()
                .find_map(|ln| {
                    let (k, v) = ln.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < end + clen {
                let k = s.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..k]);
            }
            let (ct, body) = f(
                &String::from_utf8_lossy(&raw),
                &String::from_utf8_lossy(&raw[end..end + clen]),
            );
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, h)
}

#[test]
fn native_subcommand_returns_standard_usage_error() {
    for line in [
        "native",
        "native serve",
        "native block serve x.toml",
        "native check-config",
        "native info",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(line.split_whitespace())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("Usage:") && err.contains("gamja storage"));
    }
}

#[test]
fn slim_cli_offline_storage_and_topology_commands_work() {
    let dir = tempfile::tempdir().unwrap();
    let (img, img2, cfg) = (
        dir.path().join("p.img"),
        dir.path().join("p2.img"),
        dir.path().join("s.toml"),
    );
    let (is, i2, cs) = (
        img.to_str().unwrap(),
        img2.to_str().unwrap(),
        cfg.to_str().unwrap(),
    );
    cli(&format!("storage create-image {is} 268435456"), None);
    std::fs::write(&cfg, format!("devices = [{is:?}]\n")).unwrap();
    assert!(cli(&format!("storage info {cs}"), None).contains("kernel_backing_devices="));
    let dev = clij(&format!("storage inspect-devices {cs}"), None);
    assert!(dev["pool_id"].is_string() && dev["candidates"][0]["state"] == "matching_member");
    let stripes = clij(&format!("storage inspect-stripes {cs}"), None);
    assert_eq!(stripes["local_shards"], 0);
    assert_eq!(stripes["local_shard_bytes"], 0);
    cli(&format!("storage gc-offline {cs}"), None);
    cli(&format!("storage gc-physical {cs}"), None);
    assert!(cli(&format!("storage join-image {cs} {i2} 33554432"), None).contains("device="));
}

#[test]
fn cli_dx_context_output_completions_diag_backup_ask_and_sse() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = dir.path().join("contexts.toml");
    let env = Some(("GAMJA_CONTEXTS_FILE", ctx.as_path()));
    let ds = dir.path().to_str().unwrap();

    cli(
        "context set lab --controller https://127.0.0.1:7443 --token tok-secret-value-4321 --operator sre-1 --use",
        env,
    );
    let cj = clij("--output json context list", env);
    let cstr = cj.to_string();
    assert!(
        cj["current_context"] == "lab"
            && !cstr.contains("tok-secret-value-4321")
            && cstr.contains("****4321")
    );
    assert!(cli("--output yaml context list", env).contains("current_context: lab"));
    assert!(cli("--output table context list", env).contains("lab"));
    for sh in ["bash", "zsh", "fish"] {
        let s = cli(&format!("completions {sh}"), env);
        assert!(s.contains("gamja") && s.contains("preflight"));
    }

    let bdl = dir.path().join("diag/bundle.tar.zst");
    assert!(
        clij(&format!("--output json preflight --state-dir {ds}"), env)["limits"]["worker_threads"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        clij(&format!("--output json doctor --state-dir {ds}"), env)["passed"]
            .as_u64()
            .unwrap()
            >= 1
    );
    cli(
        &format!(
            "--output json diag --state-dir {ds} --out {}",
            bdl.display()
        ),
        env,
    );
    let mut tar = Vec::new();
    zstd::stream::read::Decoder::new(std::fs::File::open(&bdl).unwrap())
        .unwrap()
        .read_to_end(&mut tar)
        .unwrap();
    assert!(
        tar.len().is_multiple_of(512)
            && &tar[257..263] == b"ustar\0"
            && !String::from_utf8_lossy(&tar).contains("tok-secret-value-4321")
    );

    let (src, bkp, rst) = (
        dir.path().join("src"),
        dir.path().join("bkp"),
        dir.path().join("rst"),
    );
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("data.txt"), b"chaos-backup-data").unwrap();
    let (ss, ks, rs) = (
        src.to_str().unwrap(),
        bkp.to_str().unwrap(),
        rst.to_str().unwrap(),
    );
    cli(
        &format!("backup run --backup-dir {ks} --snapshot-id s1 --input {ss}"),
        env,
    );
    assert_eq!(
        clij(
            &format!("--output json backup verify --backup-dir {ks} s1"),
            env
        )["valid"],
        true
    );
    cli(
        &format!("backup restore --backup-dir {ks} --snapshot-id s1 --out {rs}"),
        env,
    );
    #[allow(clippy::disallowed_methods)]
    let restored = std::fs::read(rst.join("data.txt")).unwrap();
    assert_eq!(restored, b"chaos-backup-data");

    let (addr, srv) = mock_http(4, |req, _| {
        if req.contains("POST /v1/autopilot/ask") {
            assert!(
                req.to_ascii_lowercase().contains("authorization:")
                    && req.contains("Bearer ap-tok-1")
            );
            ("application/json", r#"{"configured":true,"mode":"enabled","model_used":"google/gemini-2.5-flash","escalated_to_deep":false,"steps_taken":1,"answer":"Direct gamja-autopilot verified.","blocked_cards":[]}"#.into())
        } else if req.contains("POST /console/api/autopilot/ask") {
            ("application/json", r#"{"model_used":"gemini-2.5-flash","escalated_to_deep":false,"steps_taken":2,"answer":"NVMe-02 spike.","blocked_cards":[{"card_id":"card-1","action":"drain_node","target":"agent-2","status":"pending"}]}"#.into())
        } else {
            ("text/event-stream", "id: 99\nevent: cloudevent\ndata: {\"specversion\":\"1.0\",\"id\":\"evt-99\",\"source\":\"ctrl\",\"type\":\"io.gamja.scrub.repaired\",\"time_ms\":1700000000123,\"subject\":\"s0\",\"severity\":\"warning\",\"data\":{\"repaired\":true}}\n\n".into())
        }
    });
    let u = format!("http://{addr}");
    let ask = clij(&format!("--output json ask why? --console {u}"), env);
    assert!(
        ask["model_used"] == "gemini-2.5-flash" && ask["blocked_cards"][0]["card_id"] == "card-1"
    );
    assert_eq!(
        clij(
            &format!("--output json ask direct --autopilot-url {u} --token ap-tok-1"),
            env
        )["answer"],
        "Direct gamja-autopilot verified."
    );
    cli(
        &format!("context set lab --autopilot-url {u} --token ap-tok-1"),
        env,
    );
    assert_eq!(clij("--output json ask ctx", env)["mode"], "enabled");
    let sse = clij(
        &format!("--output json events watch --sse {u}/v1/events/stream --severity warning --once"),
        env,
    );
    assert!(sse.as_array().unwrap().len() == 1 && sse[0]["id"] == "evt-99");
    srv.join().unwrap();
}

#[test]
fn cli_branch_mount_rag_and_shield_local_and_console_modes() {
    let dir = tempfile::tempdir().unwrap();
    let (img, cfg) = (dir.path().join("ops.img"), dir.path().join("storage.toml"));
    let (is, cs) = (img.to_str().unwrap(), cfg.to_str().unwrap());
    cli(&format!("storage create-image {is} 134217728"), None);
    std::fs::write(&cfg, format!("devices = [{is:?}]\n")).unwrap();

    for (sub, need) in [
        (
            "branch",
            "gamja branch create|--strategy fast-forward|source-wins|fail-on-conflict|--as-of",
        ),
        (
            "mount",
            "gamja mount create|--source <s3://bucket[/prefix]|oci://repo:tag>|--mode ro|cow",
        ),
        ("rag", "gamja rag create|--chunk-tokens 512|--overlap 64"),
        (
            "shield",
            "gamja shield status|gamja shield policy|gamja shield quarantine|gamja shield worm-seal|gamja shield worm-restore",
        ),
    ] {
        let h = cli(&format!("{sub} --help"), None);
        assert!(need.split('|').all(|k| h.contains(k)));
    }

    // Local CRUD across branch, mount, rag (+ secret redaction), and shield.
    let local_cases: [(&str, &str, Value); 14] = [
        (
            &format!("branch create exp/l1 --scope table:orders --as-of gen:0 --image {is} --json"),
            "/branch_id",
            json!("exp/l1"),
        ),
        (
            &format!("branch list --scope table:orders --config {cs} --json"),
            "/branches/0/scope/target",
            json!("orders"),
        ),
        (
            &format!("branch diff --source exp/l1 --target main --image {is} --json"),
            "/entries",
            json!([]),
        ),
        (
            &format!(
                "branch merge --source exp/l1 --target main --strategy source-wins --image {is} --json"
            ),
            "/strategy",
            json!("source_wins"),
        ),
        (
            &format!("branch delete exp/l1 --image {is} --json"),
            "/deleted",
            json!(true),
        ),
        (
            &format!(
                "mount create --id s3-lake --source s3://ml-data/parquet/ --export /lake/parquet --mode ro --image {is} --json"
            ),
            "/source/bucket",
            json!("ml-data"),
        ),
        (
            &format!(
                "mount create --id oci-m --source oci://team-a/llama3:latest --export /models/l3 --mode cow --branch exp/l --config {cs} --json"
            ),
            "/mode/branch_id",
            json!("exp/l"),
        ),
        (
            &format!("mount delete s3-lake --image {is} --json"),
            "/deleted",
            json!(true),
        ),
        (
            &format!(
                "rag create --id docs-bm25 --bucket kb --table rag_c --prefix docs/ --chunk-tokens 512 --overlap 64 --image {is} --json"
            ),
            "/policy/sparse_bm25",
            json!(true),
        ),
        (
            &format!("rag delete docs-bm25 --image {is} --json"),
            "/deleted",
            json!(true),
        ),
        (
            &format!(
                "shield worm-seal --lock-id worm-1 --scope bucket:finance --snapshot-id snap-1 --generation 42 --retain-secs 3600 --principal user:mallory --reason burst --image {is} --json"
            ),
            "/base_generation",
            json!(42),
        ),
        (
            &format!(
                "shield quarantine --principal user:mallory --reason burst --incident inc-1 --worm-lock-id worm-1 --image {is} --json"
            ),
            "/principal_id",
            json!("user:mallory"),
        ),
        (
            &format!("shield worm-restore worm-1 --image {is} --json"),
            "/restored",
            json!(true),
        ),
        (
            &format!("shield unquarantine user:mallory --image {is} --json"),
            "/unquarantined",
            json!(true),
        ),
    ];
    for (cmd, ptr, exp) in local_cases {
        assert_eq!(clij(cmd, None).pointer(ptr), Some(&exp), "cmd: {cmd}");
    }
    let r2 = cli(
        &format!(
            "rag create --id docs-hyb --bucket kb --table rag_h --embed-url https://api.example.com/v1/embeddings --embed-model text-embedding-3-small --embed-dims 1536 --embed-key sk-super-secret-9876 --config {cs} --json"
        ),
        None,
    );
    let rl = cli(&format!("rag list --config {cs} --json"), None);
    let rs = cli(&format!("rag status docs-hyb --image {is} --json"), None);
    assert!(
        !r2.contains("sk-super-secret-9876")
            && !rl.contains("sk-super-secret-9876")
            && !rs.contains("sk-super-secret-9876")
    );
    assert_eq!(
        serde_json::from_str::<Value>(&r2)
            .unwrap()
            .pointer("/policy/dense_embed/api_key"),
        Some(&json!("****9876"))
    );

    let p1 = clij(
        &format!(
            "shield policy --add-exempt-principal svc:backup --add-exempt-bucket cold-archive --image {is} --json"
        ),
        None,
    );
    assert!(
        p1["exempt_principals"] == json!(["svc:backup"])
            && p1["exempt_buckets"] == json!(["cold-archive"])
    );
    assert!(cli(&format!("shield status --image {is}"), None).contains("svc:backup"));
    let p2 = clij(
        &format!(
            "shield policy --add-exempt-principal user:etl --remove-exempt-principal svc:backup --exempt-buckets staging,archive-2 --image {is} --json"
        ),
        None,
    );
    assert!(
        p2["exempt_principals"] == json!(["user:etl"])
            && p2["exempt_buckets"] == json!(["staging", "archive-2"])
    );
    assert!(cli(&format!("shield policy --image {is}"), None).contains("staging, archive-2"));

    // Remote Console HTTP API modes across branch / mount / rag / shield.
    let (addr, srv) = mock_http(14, |req, body| {
        let proj = r#"{"projection_id":"remote-s3","export_path":"/s3/remote","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""},"mode":{"kind":"read_only"},"rbac":{"owner_principal":"alice","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true},"file_count":0,"dir_count":1,"total_bytes":0,"copied_bytes":0,"created_at_ms":1700000000000}"#;
        let rag = r#"{"policy":{"policy_id":"remote-rag","source_bucket":"bucket-a","prefix_filter":"kb/","target_table":"t_rag","vector_index_name":null,"sparse_index_name":"rag_bm25_idx","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":null,"max_object_bytes":16777216,"enabled":true,"created_at_ms":1700000000000,"updated_at_ms":1700000000000},"stats":{"policy_id":"remote-rag","indexed_objects":4,"indexed_chunks":20,"skipped_unchanged_chunks":3,"deleted_objects":0,"failed_events":0,"dlq_count":0,"last_sync_ms":1700000001000,"last_error":null},"dlq_entries":[]}"#;
        let r = if req.contains("GET /console/api/admin/branches") {
            r#"{"branches":[{"branch_id":"remote-exp","scope":{"kind":"bucket","target":"ml"},"base_generation":4,"base_timestamp_ms":1700000000000,"created_at_ms":1700000000000,"overlay_key_count":2,"status":"active"}]}"#.into()
        } else if req.contains("/console/api/admin/branches") {
            r#"{"source_branch":"remote-exp","target_branch":"main","strategy":"fast_forward","merged_keys":2,"deleted_keys":0,"overwritten_keys":0,"conflicts":[],"committed_generation":5,"merged_at_ms":1700000001000}"#.into()
        } else if req.contains("POST /console/api/user/projections/create") {
            proj.into()
        } else if req.contains("GET /console/api/user/projections") {
            format!(r#"{{"projections":[{proj}]}}"#)
        } else if req.contains("/console/api/user/projections") {
            r#"{"deleted":true,"projection_id":"remote-s3"}"#.into()
        } else if req.contains("POST /console/api/user/autorag/create")
            || req.contains("GET /console/api/user/autorag/remote-rag")
        {
            rag.into()
        } else if req.contains("GET /console/api/user/autorag") {
            format!(r#"{{"policies":[{rag}]}}"#)
        } else if req.contains("/console/api/user/autorag") {
            r#"{"deleted":true,"policy_id":"remote-rag"}"#.into()
        } else if req.contains("GET /console/api/admin/shield/status") {
            r#"{"policy":{"enabled":true,"compression_ratio_floor":0.96,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":30,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":["svc:backup"],"exempt_buckets":["cold-archive"]},"active_worm_locks":[],"quarantined_principals":[],"suspected_alerts_total":2}"#.into()
        } else if req.contains("POST /console/api/admin/shield/policy") {
            body.to_owned()
        } else if req.contains("POST /console/api/admin/shield/quarantine") {
            r#"{"principal_id":"user:mallory","reason":"remote","incident_id":"inc-1","quarantined_at_ms":1700000000000,"quarantined_by":"admin"}"#.into()
        } else {
            r#"{"unquarantined":true,"principal":{"principal_id":"user:mallory","reason":"remote","incident_id":"inc-1","quarantined_at_ms":1700000000000,"quarantined_by":"admin"}}"#.into()
        };
        ("application/json", r)
    });
    let f_ro = format!("--console http://{addr} --cookie gamja_session=s1");
    let f_rw = format!("{f_ro} --csrf c1");
    let remote_cases: [(&str, &str, Value); 13] = [
        (
            &format!("branch list {f_ro} --json"),
            "/branches/0/branch_id",
            json!("remote-exp"),
        ),
        (
            &format!("branch merge --source remote-exp --strategy fast-forward {f_rw} --json"),
            "/strategy",
            json!("fast_forward"),
        ),
        (
            &format!(
                "mount create --id remote-s3 --source s3://bucket-a --export /s3/remote --user-space {f_rw} --json"
            ),
            "/projection_id",
            json!("remote-s3"),
        ),
        (
            &format!("mount list --user-space {f_ro} --json"),
            "/projections/0/projection_id",
            json!("remote-s3"),
        ),
        (
            &format!("mount delete remote-s3 --user-space {f_rw} --json"),
            "/deleted",
            json!(true),
        ),
        (
            &format!(
                "rag create --id remote-rag --bucket bucket-a --table t_rag --prefix kb/ --user-space {f_rw} --json"
            ),
            "/policy/policy_id",
            json!("remote-rag"),
        ),
        (
            &format!("rag list --user-space {f_ro} --json"),
            "/policies/0/policy/policy_id",
            json!("remote-rag"),
        ),
        (
            &format!("rag status remote-rag --user-space {f_ro} --json"),
            "/stats/indexed_chunks",
            json!(20),
        ),
        (
            &format!("rag delete remote-rag --user-space {f_rw} --json"),
            "/deleted",
            json!(true),
        ),
        (
            &format!("shield status {f_ro} --json"),
            "/suspected_alerts_total",
            json!(2),
        ),
        (
            &format!(
                "shield policy --exempt-principals svc:backup,svc:etl --add-exempt-bucket staging-tmp {f_rw} --json"
            ),
            "/exempt_buckets",
            json!(["cold-archive", "staging-tmp"]),
        ),
        (
            &format!("shield quarantine --principal user:mallory --reason remote {f_rw} --json"),
            "/principal_id",
            json!("user:mallory"),
        ),
        (
            &format!("shield unquarantine user:mallory {f_rw} --json"),
            "/unquarantined",
            json!(true),
        ),
    ];
    for (cmd, ptr, exp) in remote_cases {
        assert_eq!(clij(cmd, None).pointer(ptr), Some(&exp), "cmd: {cmd}");
    }
    srv.join().unwrap();
}
