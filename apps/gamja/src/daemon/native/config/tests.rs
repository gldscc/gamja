use super::*;
use serde_json::Value;
use std::ffi::OsString;

fn pairs(values: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    values
        .iter()
        .map(|(key, value)| (OsString::from(key), OsString::from(value)))
        .collect()
}

fn required() -> Vec<(OsString, OsString)> {
    pairs(&[
        ("GAMJA_CONFIG__DEVICES", r#"["/unformatted/gamja.img"]"#),
        (
            "GAMJA_CONFIG__CONTROL_SOCKET",
            "/tmp/gamja-config-test/sock",
        ),
        ("GAMJA_CONFIG__AUTH__BIND", "127.0.0.1:0"),
        (
            "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN",
            "https://storage.example.test",
        ),
    ])
}

#[test]
fn env_only_typed_overrides_cover_every_current_settings_field() {
    let mut env = required();
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__S3",
            r#"{"bind":"127.0.0.1:0","buckets":{"shared":7},"work_directory":"/tmp/gamja-spool"}"#,
        ),
        ("GAMJA_CONFIG__NFS", r#"{"bind":"127.0.0.1:0","dataset":7}"#),
        ("GAMJA_CONFIG__BLOCK", r#"{"bind":"127.0.0.1:0","shard":0,"security":{"mode":"loopback","writer":"0123456789abcdef0123456789abcdef"},"token_file":"/tmp/block-token","pool":{"devices":["/unformatted/block.img"],"memory_bytes":8388608}}"#),
        ("GAMJA_CONFIG__LIMITS__MEMORY_BYTES", "33554432"),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__HEALTH__BIND", "127.0.0.1:9090"),
        (
            "GAMJA_CONFIG__AUTH__OIDC",
            r#"{"issuer":"https://idp.example.test","client_id":"12345"}"#,
        ),
        (
            "GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS",
            r#"["10.0.0.0/8"]"#,
        ),
    ]));
    let settings = Settings::check_env_with(env).unwrap();
    let total = settings.limits().unwrap();
    let plan = settings.pool_plan(&total).unwrap();
    let files = plan.files;
    let block = plan.block.unwrap();
    assert_eq!(block.devices, &[PathBuf::from("/unformatted/block.img")]);
    let block = block.limits;
    assert_eq!(files.memory_bytes + block.memory_bytes, total.memory_bytes);
    assert_eq!(files.cache_bytes + block.cache_bytes, total.cache_bytes);
    assert_eq!(
        files.max_read_views + block.max_read_views,
        total.max_read_views
    );
    assert_eq!(
        files.max_write_waiters + block.max_write_waiters,
        total.max_write_waiters
    );
    assert_eq!(
        files.max_result_bytes + block.max_result_bytes,
        total.max_result_bytes
    );
    let value = serde_json::to_value(&settings).unwrap();
    fn leaves(value: &Value, path: Vec<String>, out: &mut Vec<(OsString, OsString)>) {
        if let Some(object) = value.as_object()
            && path != ["s3", "buckets"]
        {
            for (key, value) in object {
                let mut path = path.clone();
                path.push(key.clone());
                leaves(value, path, out);
            }
            return;
        }
        assert!(
            environment::kind(&path).is_some(),
            "missing env schema for {}",
            path.join(".")
        );
        out.push((
            format!("GAMJA_CONFIG__{}", path.join("__").to_ascii_uppercase()).into(),
            value.to_string().into(),
        ));
    }
    let mut all = Vec::new();
    leaves(&value, Vec::new(), &mut all);
    assert!(all.len() > 60);
    let loaded = Settings::check_env_with(all).unwrap();
    assert_eq!(serde_json::to_value(loaded).unwrap(), value);
    assert_eq!(settings.auth.max_sessions, 4096);
    assert_eq!(settings.auth.max_credentials, 4096);
    assert_eq!(settings.auth.max_flows, 1024);
    assert!(settings.console.enabled);
    assert!(settings.storage.coordinated_io);
    assert_eq!(settings.console.interval_seconds, 5);
    assert_eq!(settings.console.history_samples, 120);
}

#[test]
fn listener_ports_spools_proxy_trust_and_mounted_secrets_are_validated() {
    // 1. Conflicting listener ports fail before device open; ephemeral :0 ports succeed.
    let s3 = r#"{"bind":"0.0.0.0:9500","buckets":{"files":1},"work_directory":"/tmp/spool"}"#;
    for bind in ["0.0.0.0:9500", "127.0.0.1:9500", "[::]:9500"] {
        let mut env = required();
        env.extend(pairs(&[
            ("GAMJA_CONFIG__S3", s3),
            ("GAMJA_CONFIG__HEALTH__BIND", bind),
        ]));
        assert!(Settings::check_env_with(env).is_err());
    }
    let mut env = required();
    env.extend(pairs(&[
        ("GAMJA_CONFIG__S3", s3),
        ("GAMJA_CONFIG__HEALTH__BIND", "127.0.0.1:9501"),
    ]));
    assert!(Settings::check_env_with(env.clone()).is_ok());
    env.extend(pairs(&[(
        "GAMJA_CONFIG__NFS",
        r#"{"bind":"127.0.0.1:9500","dataset":1}"#,
    )]));
    assert!(Settings::check_env_with(env).is_err());

    // 2. Non-loopback auth bind requires trusted proxy CIDRs and redacts invalid CIDRs.
    let mut proxy = required();
    proxy
        .iter_mut()
        .find(|(name, _)| name == "GAMJA_CONFIG__AUTH__BIND")
        .unwrap()
        .1 = "0.0.0.0:9400".into();
    assert!(Settings::check_env_with(proxy.clone()).is_err());
    proxy.extend(pairs(&[(
        "GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS",
        r#"["10.42.0.0/16"]"#,
    )]));
    assert!(Settings::check_env_with(proxy.clone()).is_ok());
    proxy.last_mut().unwrap().1 = r#"["private-secret-invalid-cidr"]"#.into();
    let error = Settings::check_env_with(proxy).err().unwrap();
    assert!(!error.to_string().contains("private-secret-invalid-cidr"));

    // 3. Unknown/bad env overrides and unknown TOML fields never echo values.
    for extra in [
        vec![("GAMJA_CONFIG__AUTH__TYPO", "do-not-echo-secret")],
        vec![("GAMJA_CONFIG__MAX_BLOCKING_WORKERS", "do-not-echo-secret")],
        vec![(
            "GAMJA_CONFIG__HEALTH",
            r#"{"bind":"127.0.0.1:0","secret":"do-not-echo-secret"}"#,
        )],
    ] {
        let mut env = required();
        env.extend(pairs(&extra));
        let error = Settings::check_env_with(env).err().unwrap();
        assert!(!error.to_string().contains("do-not-echo-secret"));
    }

    // 4. S3 and Registry spools reject equal or nested resolved paths without creating dirs.
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("owner.toml");
    for (s3_dir, reg_dir, valid) in [
        ("spool/s3", "spool/registry", true),
        ("spool/shared", "spool/shared", false),
        ("spool/shared", "spool/uncreated/../shared", false),
        ("spool/shared", "spool/shared/registry", false),
        ("spool/shared/s3", "spool/shared", false),
    ] {
        let source = serde_json::json!({
            "devices":["not-created.img"], "control_socket":"run/owner.sock",
            "auth":{"bind":"127.0.0.1:0","public_origin":"https://auth.example.test","oidc":{"issuer":"https://idp.example.test","client_id":"gamja"}},
            "s3":{"bind":"127.0.0.1:0","buckets":{"files":1},"work_directory":s3_dir},
            "registry":{"bind":"127.0.0.1:0","public_origin":"https://registry.example.test","work_directory":reg_dir}
        });
        let toml: toml::Value = serde_json::from_value(source).unwrap();
        std::fs::write(&config, toml::to_string(&toml).unwrap()).unwrap();
        let result = Settings::check_with_env(&config, Vec::<(OsString, OsString)>::new());
        assert_eq!(result.is_ok(), valid, "s3={s3_dir}, registry={reg_dir}");
        assert!(!root.path().join("spool").exists());
        assert!(!root.path().join("not-created.img").exists());
    }

    // 5. Block administration requires mTLS (loopback + admin_identity rejected).
    let mut loopback_admin = required();
    loopback_admin.extend(pairs(&[(
        "GAMJA_CONFIG__BLOCK",
        r#"{"bind":"127.0.0.1:19080","shard":2,"security":{"mode":"loopback","writer":"1234567890abcdef1234567890abcdef"},"token_file":"block.token","admin_identity":"0123456789abcdef0123456789abcdef"}"#,
    )]));
    assert!(Settings::check_env_with(loopback_admin).is_err());

    // 6. Mounted secrets are exclusive, bounded UTF-8, strip one line ending, and redact errors.
    fn load(env: &[(&str, &str)], file: &[u8]) -> Result<zeroize::Zeroizing<String>> {
        secrets::load(
            "PASSWORD",
            |key| {
                env.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| OsString::from(value))
            },
            |path, limit| {
                assert_eq!(path, Path::new("/mounted/secret"));
                assert_eq!(limit, 1027);
                Ok(file.to_vec())
            },
        )
    }
    assert_eq!(
        &*load(&[("PASSWORD", "literal\n")], &[]).unwrap(),
        "literal\n"
    );
    for (file, expected) in [
        (b"value\n".as_slice(), "value"),
        (b"value\r\n", "value"),
        (b"value\n\n", "value\n"),
    ] {
        assert_eq!(
            &*load(&[("PASSWORD_FILE", "/mounted/secret")], file).unwrap(),
            expected
        );
    }
    assert!(
        load(
            &[("PASSWORD", "secret"), ("PASSWORD_FILE", "/mounted/secret")],
            b"other"
        )
        .is_err()
    );
    assert!(load(&[("PASSWORD_FILE", "/mounted/secret")], &[255]).is_err());
    assert!(load(&[("PASSWORD_FILE", "/mounted/secret")], &vec![b'x'; 1025]).is_err());
    let error = secrets::load(
        "PASSWORD",
        |name| {
            name.ends_with("_FILE")
                .then(|| "sensitive-file-name".into())
        },
        |_, _| Err(std::io::Error::other("secret-material")),
    )
    .err()
    .unwrap();
    assert!(!error.to_string().contains("secret-material"));
    assert!(!error.to_string().contains("sensitive-file-name"));
}

#[test]
fn replication_config_validates_mtls_directories_ports_and_env_overlays() {
    let mut env = required();
    assert!(
        Settings::check_env_with(env.clone())
            .unwrap()
            .replication
            .is_none()
    );

    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__REPLICATION__REPLICA_ID",
            "00000000000000000000000000000001",
        ),
        (
            "GAMJA_CONFIG__REPLICATION__GROUP_ID",
            "000000000000000000000000000000aa",
        ),
        ("GAMJA_CONFIG__REPLICATION__NODE", "node-a"),
        ("GAMJA_CONFIG__REPLICATION__RACK", "rack-1"),
        ("GAMJA_CONFIG__REPLICATION__ROLE", "primary"),
        ("GAMJA_CONFIG__REPLICATION__TERM", "3"),
        ("GAMJA_CONFIG__REPLICATION__BIND", "127.0.0.1:19501"),
        ("GAMJA_CONFIG__REPLICATION__TOKEN_FILE", "repl.token"),
        ("GAMJA_CONFIG__REPLICATION__SHARD_DIRECTORY", "shards"),
        ("GAMJA_CONFIG__REPLICATION__CATCHUP_DIRECTORY", "catchup"),
        ("GAMJA_CONFIG__REPLICATION__RPC_TIMEOUT_MS", "2500"),
        ("GAMJA_CONFIG__REPLICATION__ERASURE__KIND", "rs"),
        ("GAMJA_CONFIG__REPLICATION__ERASURE__DATA_SHARDS", "2"),
        ("GAMJA_CONFIG__REPLICATION__ERASURE__PARITY_SHARDS", "1"),
        ("GAMJA_CONFIG__REPLICATION__RECONCILE__GRACE_WINDOW_SECS", "120"),
        (
            "GAMJA_CONFIG__REPLICATION__RECONCILE__VERIFY_CHECKSUMS_ON_SCRUB",
            "true",
        ),
        (
            "GAMJA_CONFIG__REPLICATION__PEERS",
            r#"[{"replica_id":"00000000000000000000000000000002","node":"node-b","rack":"rack-2","address":"127.0.0.1:19502"}]"#,
        ),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    let repl = settings.replication.as_ref().unwrap();
    assert_eq!(repl.role, ReplicationRole::Primary);
    assert_eq!(repl.term, 3);
    assert_eq!(repl.rpc_timeout_ms, 2500);
    assert_eq!(repl.reconcile.grace_window_secs, 120);
    assert_eq!(repl.peers.len(), 1);
    assert!(repl.shard_directory.is_absolute());
    assert!(repl.catchup_directory.is_absolute());

    // Non-loopback bind without mTLS fails closed; mTLS allows it.
    let mut remote_bind = env.clone();
    remote_bind.retain(|(k, _)| k != "GAMJA_CONFIG__REPLICATION__BIND");
    remote_bind.extend(pairs(&[(
        "GAMJA_CONFIG__REPLICATION__BIND",
        "192.0.2.10:19501",
    )]));
    assert!(Settings::check_env_with(remote_bind.clone()).is_err());
    remote_bind.extend(pairs(&[
        ("GAMJA_CONFIG__REPLICATION__TLS__CA_FILE", "ca.crt"),
        (
            "GAMJA_CONFIG__REPLICATION__TLS__CERTIFICATE_FILE",
            "node.crt",
        ),
        ("GAMJA_CONFIG__REPLICATION__TLS__KEY_FILE", "node.key"),
    ]));
    assert!(Settings::check_env_with(remote_bind).is_ok());

    // Overlapping shard_directory and catchup_directory fails closed.
    let mut overlap = env.clone();
    overlap.retain(|(k, _)| k != "GAMJA_CONFIG__REPLICATION__CATCHUP_DIRECTORY");
    overlap.extend(pairs(&[(
        "GAMJA_CONFIG__REPLICATION__CATCHUP_DIRECTORY",
        "shards/catchup",
    )]));
    assert!(Settings::check_env_with(overlap).is_err());

    // Sharing listener port with health listener fails closed.
    let mut port_clash = env.clone();
    port_clash.extend(pairs(&[("GAMJA_CONFIG__HEALTH__BIND", "127.0.0.1:19501")]));
    assert!(Settings::check_env_with(port_clash).is_err());

    // Primary with term 0 fails closed.
    let mut zero_term = env.clone();
    zero_term.retain(|(k, _)| k != "GAMJA_CONFIG__REPLICATION__TERM");
    zero_term.extend(pairs(&[("GAMJA_CONFIG__REPLICATION__TERM", "0")]));
    assert!(Settings::check_env_with(zero_term).is_err());

    // Explicit approval_directory accepted via env and rejected under /dev or overlapping repl dirs.
    let mut with_approval = env.clone();
    with_approval.extend(pairs(&[(
        "GAMJA_CONFIG__APPROVAL_DIRECTORY",
        "/var/lib/gamja/approval",
    )]));
    assert_eq!(
        Settings::check_env_with(with_approval)
            .unwrap()
            .approval_directory
            .as_deref(),
        Some(Path::new("/var/lib/gamja/approval"))
    );
    for bad in [
        "/dev",
        "/dev/gamja-approval",
        "shards",
        "shards/sub",
        "catchup",
    ] {
        let mut clash = env.clone();
        clash.extend(pairs(&[("GAMJA_CONFIG__APPROVAL_DIRECTORY", bad)]));
        assert!(
            Settings::check_env_with(clash).is_err(),
            "expected approval_directory={bad} to be rejected"
        );
    }
}

#[test]
fn memory_limits_omitted_uses_system_auto_sizing_and_allows_field_overrides() {
    let before = volume::Limits::from_system();
    let settings = Settings::check_env_with(required()).unwrap();
    let auto = settings.limits().unwrap();
    let after = volume::Limits::from_system();
    assert!(auto.memory_bytes >= volume::Limits::min_memory_bytes());
    assert_eq!(
        auto,
        volume::Limits::for_memory_budget(auto.memory_bytes).unwrap()
    );
    if before == after {
        assert_eq!(auto, before);
    }

    let mut overridden = required();
    overridden.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__CACHE_BYTES", "1048576"),
        ("GAMJA_CONFIG__LIMITS__MAX_READ_VIEWS", "6"),
    ]));
    let limits = Settings::check_env_with(overridden)
        .unwrap()
        .limits()
        .unwrap();
    let base = volume::Limits::for_memory_budget(limits.memory_bytes).unwrap();
    assert_eq!(limits.cache_bytes, 1_048_576);
    assert_eq!(limits.max_read_views, 6);
    assert_eq!(limits.max_write_waiters, base.max_write_waiters);
    assert_eq!(limits.max_write_operations, base.max_write_operations);
    assert_eq!(limits.max_write_bytes, base.max_write_bytes);
    assert_eq!(limits.max_result_bytes, base.max_result_bytes);
    assert_eq!(limits.max_transfer_bytes, base.max_transfer_bytes);

    // Explicit 20 MiB auto-floor scales proportionally and respects field overrides.
    let floor = volume::MIN_AUTO_MEMORY_BYTES;
    assert_eq!(floor, 20 * 1024 * 1024);
    let mut floor_env = required();
    floor_env.push((
        "GAMJA_CONFIG__LIMITS__MEMORY_BYTES".into(),
        floor.to_string().into(),
    ));
    let scaled = Settings::check_env_with(floor_env.clone())
        .unwrap()
        .limits()
        .unwrap();
    assert_eq!(scaled, volume::Limits::for_memory_budget(floor).unwrap());
    assert_eq!(scaled.cache_bytes, 12 * 1024 * 1024);

    // Per-field override exceeding budget must fail validate().
    let mut invalid = required();
    invalid.push((
        "GAMJA_CONFIG__LIMITS__CACHE_BYTES".into(),
        (auto.memory_bytes.saturating_add(16 * 1024 * 1024))
            .to_string()
            .into(),
    ));
    assert!(Settings::check_env_with(invalid).is_err());
}

#[test]
fn memory_limits_rejects_below_min_memory_bytes_and_accepts_exact_minimum() {
    let min = volume::Limits::min_memory_bytes();
    for below in [0usize, 1, 1024 * 1024, min - 1] {
        let mut env = required();
        env.push((
            "GAMJA_CONFIG__LIMITS__MEMORY_BYTES".into(),
            below.to_string().into(),
        ));
        assert!(
            Settings::check_env_with(env).is_err(),
            "memory_bytes={below} below min_memory_bytes={min} must be rejected"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let toml_path = dir.path().join("below-min.toml");
    std::fs::write(
        &toml_path,
        format!(
            "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[limits]\nmemory_bytes={}\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"https://storage.example.test\"\n",
            min - 1
        ),
    )
    .unwrap();
    assert!(Settings::check_with_env(&toml_path, Vec::<(OsString, OsString)>::new()).is_err());

    let mut exact = required();
    exact.push((
        "GAMJA_CONFIG__LIMITS__MEMORY_BYTES".into(),
        min.to_string().into(),
    ));
    let settings = Settings::check_env_with(exact).unwrap();
    assert_eq!(
        settings.limits().unwrap(),
        volume::Limits::for_memory_budget(min).unwrap()
    );

    // Block share carving preserves >= 1 read view on large budgets and rejects oversized shares.
    let block_json = r#"{"bind":"127.0.0.1:0","shard":0,"security":{"mode":"loopback","writer":"0123456789abcdef0123456789abcdef"},"token_file":"/tmp/block-token","pool":{"devices":["/unformatted/block.img"],"memory_bytes":8388608}}"#;
    let mut large = required();
    large.extend(pairs(&[
        (
            "GAMJA_CONFIG__LIMITS__MEMORY_BYTES",
            &(16usize * 1024 * 1024 * 1024).to_string(),
        ),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__BLOCK", block_json),
    ]));
    let settings = Settings::check_env_with(large).unwrap();
    let total = settings.limits().unwrap();
    let plan = settings.pool_plan(&total).unwrap();
    assert_eq!(plan.block.unwrap().limits.max_read_views, 1);

    let mut oversized = required();
    oversized.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__MEMORY_BYTES", "8388608"),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__BLOCK", block_json),
    ]));
    assert!(Settings::check_env_with(oversized).is_err());
}
