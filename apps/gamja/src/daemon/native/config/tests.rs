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
fn native_block_can_authenticate_csi_without_a_separate_pool() {
    let mut env = required();
    env.extend(pairs(&[
        ("GAMJA_CONFIG__BLOCK__BIND", "10.1.2.3:19080"),
        ("GAMJA_CONFIG__BLOCK__SHARD", "2"),
        ("GAMJA_CONFIG__BLOCK__TOKEN_FILE", "block.token"),
        (
            "GAMJA_CONFIG__BLOCK__ADMIN_IDENTITY",
            "0123456789abcdef0123456789abcdef",
        ),
        ("GAMJA_CONFIG__BLOCK__SECURITY__MODE", "mtls"),
        (
            "GAMJA_CONFIG__BLOCK__SECURITY__CERTIFICATE_FILE",
            "owner.pem",
        ),
        ("GAMJA_CONFIG__BLOCK__SECURITY__KEY_FILE", "owner.key"),
        (
            "GAMJA_CONFIG__BLOCK__SECURITY__CLIENT_CA_FILE",
            "worker-ca.pem",
        ),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    let plan = settings.pool_plan(&settings.limits().unwrap()).unwrap();
    assert!(plan.block.is_none());
    let crate::block_rpc::Security::Mtls {
        certificate_file, ..
    } = settings.block.unwrap().security
    else {
        panic!("expected mTLS security");
    };
    assert_eq!(
        certificate_file,
        std::env::current_dir().unwrap().join("owner.pem")
    );
    env.push((
        "GAMJA_CONFIG__BLOCK__WRITER".into(),
        "1234567890abcdef1234567890abcdef".into(),
    ));
    assert!(
        Settings::check_env_with(env).is_err(),
        "removed top-level block.writer override must be rejected"
    );

    let mut bare_writer = required();
    bare_writer.extend(pairs(&[(
        "GAMJA_CONFIG__BLOCK",
        r#"{"bind":"127.0.0.1:19080","shard":2,"writer":"1234567890abcdef1234567890abcdef","token_file":"block.token"}"#,
    )]));
    assert!(
        Settings::check_env_with(bare_writer).is_err(),
        "top-level block.writer without block.security must be rejected"
    );

    let mut loopback_admin = required();
    loopback_admin.extend(pairs(&[(
        "GAMJA_CONFIG__BLOCK",
        r#"{"bind":"127.0.0.1:19080","shard":2,"security":{"mode":"loopback","writer":"1234567890abcdef1234567890abcdef"},"token_file":"block.token","admin_identity":"0123456789abcdef0123456789abcdef"}"#,
    )]));
    assert!(
        Settings::check_env_with(loopback_admin).is_err(),
        "Block administration requires mTLS"
    );
}

#[test]
fn embedded_relocation_configuration_uses_the_shared_pool_and_requires_mtls_workers() {
    let mut env = required();
    env.extend(pairs(&[
        ("GAMJA_CONFIG__BLOCK__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__BLOCK__SHARD", "2"),
        ("GAMJA_CONFIG__BLOCK__TOKEN_FILE", "block.token"),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__ADDRESS",
            "127.0.0.1:19801",
        ),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__POOL",
            "05050505050505050505050505050505",
        ),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__TOKEN_FILE",
            "new-target.token",
        ),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__CA_FILE",
            "target-ca.pem",
        ),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__CERTIFICATE_FILE",
            "mover.pem",
        ),
        (
            "GAMJA_CONFIG__BLOCK__RELOCATION_TARGET__KEY_FILE",
            "mover.key",
        ),
        ("GAMJA_CONFIG__BLOCK__SECURITY__MODE", "mtls"),
        (
            "GAMJA_CONFIG__BLOCK__SECURITY__CERTIFICATE_FILE",
            "owner.pem",
        ),
        ("GAMJA_CONFIG__BLOCK__SECURITY__KEY_FILE", "owner.key"),
        (
            "GAMJA_CONFIG__BLOCK__SECURITY__CLIENT_CA_FILE",
            "worker-ca.pem",
        ),
    ]));
    assert!(Settings::check_env_with(env.clone()).is_err());
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__BLOCK__ADMIN_IDENTITY",
            "07070707070707070707070707070707",
        ),
        ("GAMJA_CONFIG__MAX_BLOCKING_WORKERS", "2"),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    assert!(settings.block.as_ref().unwrap().pool.is_none());
    let json = serde_json::to_value(settings.block.unwrap()).unwrap();
    assert_eq!(
        json["relocation_target"]["token_file"],
        std::env::current_dir()
            .unwrap()
            .join("new-target.token")
            .to_str()
            .unwrap(),
    );
    env.last_mut().unwrap().1 = "1".into();
    assert!(Settings::check_env_with(env).is_err());
}

#[test]
fn independent_nfs_pool_reuses_the_node_partition_and_rejects_aliases() {
    let mut env = required();
    env.extend(pairs(&[
        ("GAMJA_CONFIG__NFS__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__NFS__DATASET", "7"),
        ("GAMJA_CONFIG__NFS__POOL__DEVICES", r#"["files-owner.img"]"#),
        ("GAMJA_CONFIG__NFS__POOL__MEMORY_BYTES", "25165824"),
    ]));
    assert!(Settings::check_env_with(env.clone()).is_err());
    env.extend(pairs(&[("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true")]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    let total = settings.limits().unwrap();
    let plan = settings.pool_plan(&total).unwrap();
    let owner = plan.nfs.unwrap();
    assert_eq!(
        owner.devices,
        [std::env::current_dir().unwrap().join("files-owner.img")]
    );
    assert_eq!(owner.limits.memory_bytes, 24 << 20);
    assert_eq!(
        plan.files.memory_bytes + owner.limits.memory_bytes,
        total.memory_bytes
    );
    assert_eq!(
        plan.files.cache_bytes + owner.limits.cache_bytes,
        total.cache_bytes
    );
    assert_eq!(
        plan.files.max_read_views + owner.limits.max_read_views,
        total.max_read_views
    );
    assert_eq!(
        plan.files.max_write_waiters + owner.limits.max_write_waiters,
        total.max_write_waiters
    );
    assert_eq!(
        plan.files.max_result_bytes + owner.limits.max_result_bytes,
        total.max_result_bytes
    );
    assert_eq!(owner.limits.max_transfer_bytes, total.max_transfer_bytes);

    let alias = env
        .iter_mut()
        .find(|(key, _)| key == "GAMJA_CONFIG__NFS__POOL__DEVICES")
        .unwrap();
    alias.1 = r#"["/unformatted/gamja.img"]"#.into();
    assert!(Settings::check_env_with(env).is_err());
}

#[test]
fn every_listener_pair_rejects_conflicting_ports_before_device_open() {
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
    let mut env = required();
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__S3",
            r#"{"bind":"127.0.0.1:0","buckets":{"files":1},"work_directory":"/tmp/spool"}"#,
        ),
        ("GAMJA_CONFIG__HEALTH__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__NFS", r#"{"bind":"127.0.0.1:0","dataset":1}"#),
    ]));
    assert!(Settings::check_env_with(env).is_ok());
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
fn file_overrides_resolve_against_file_directory_and_env_only_against_cwd() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("native.toml");
    std::fs::write(&file,"devices=[\"image\"]\ncontrol_socket=\"c/s\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"https://storage.example.test\"\n").unwrap();
    let settings = Settings::check_with_env(
        &file,
        pairs(&[
            ("GAMJA_CONFIG__DEVICES", r#"["replacement.img"]"#),
            ("GAMJA_CONFIG__MAX_BLOCKING_WORKERS", "2"),
            ("GAMJA_CONFIG__CONSOLE__ENABLED", "false"),
        ]),
    )
    .unwrap();
    assert_eq!(
        settings.devices,
        [directory
            .path()
            .join("replacement.img")
            .canonicalize()
            .unwrap_or_else(|_| directory
                .path()
                .canonicalize()
                .unwrap()
                .join("replacement.img"))]
    );
    assert_eq!(settings.max_blocking_workers, 2);
    assert!(!settings.console.enabled);
    assert!(!settings.devices[0].exists());
    assert!(Settings::read_with_env(&file, Vec::new()).is_err());
    let mut env = required();
    env.retain(|(name, _)| name != "GAMJA_CONFIG__DEVICES");
    env.extend(pairs(&[("GAMJA_CONFIG__DEVICES", r#"["image"]"#)]));
    let loaded = Settings::check_env_with(env).unwrap();
    assert_eq!(
        loaded.devices[0],
        std::env::current_dir().unwrap().join("image")
    );
}
#[test]
fn ambiguous_unknown_nonutf8_and_bad_types_fail_without_values() {
    for extra in [
        vec![(
            "GAMJA_CONFIG__AUTH",
            r#"{"bind":"127.0.0.1:0","public_origin":"https://secret.example"}"#,
        )],
        vec![("GAMJA_CONFIG__AUTH__TYPO", "do-not-echo-secret")],
        vec![("GAMJA_CONFIG__", "do-not-echo-secret")],
        vec![("GAMJA_CONFIG__MAX_BLOCKING_WORKERS", "do-not-echo-secret")],
        vec![("GAMJA_CONFIG__DEVICES__0", "do-not-echo-secret")],
        vec![(
            "GAMJA_CONFIG__HEALTH",
            r#"{"bind":"127.0.0.1:0","secret":"do-not-echo-secret"}"#,
        )],
        vec![("GAMJA_CONFIG__CONSOLE__HISTORY_SAMPLES", "121")],
    ] {
        let mut env = required();
        env.extend(pairs(&extra));
        let error = Settings::check_env_with(env).err().unwrap();
        assert!(!error.to_string().contains("do-not-echo-secret"));
        assert!(!error.to_string().contains("secret.example"));
    }
    let mut duplicate = required();
    duplicate.push(("GAMJA_CONFIG__auth__bind".into(), "127.0.0.1:0".into()));
    assert!(Settings::check_env_with(duplicate).is_err());
    let mut overlapping = required();
    overlapping.extend(pairs(&[
        (
            "GAMJA_CONFIG__AUTH__OIDC",
            r#"{"issuer":"https://idp.test","client_id":"test"}"#,
        ),
        ("GAMJA_CONFIG__AUTH__OIDC__CLIENT_ID", "test"),
    ]));
    for env in [overlapping.clone(), overlapping.into_iter().rev().collect()] {
        assert!(Settings::check_env_with(env).is_err());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        for (name, value) in [
            (
                OsString::from_vec(b"GAMJA_CONFIG__AUTH__\xff".to_vec()),
                "secret".into(),
            ),
            (
                "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN".into(),
                OsString::from_vec(vec![255]),
            ),
        ] {
            let mut env = required();
            env.push((name, value));
            assert!(Settings::check_env_with(env).is_err());
        }
    }
}
#[test]
fn aggregate_limits_are_checked_before_output_or_parsing_values() {
    let mut env = required();
    env.extend(pairs(&[(
        "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN",
        &"x".repeat(environment::MAX_BYTES),
    )]));
    assert!(Settings::check_env_with(env).is_err());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("config.toml");
    std::fs::write(&file,format!("#{}\ndevices=[\"image\"]\ncontrol_socket=\"/tmp/sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"https://storage.test\"\n","x".repeat(environment::MAX_BYTES-200))).unwrap();
    assert!(
        Settings::check_with_env(
            &file,
            pairs(&[(
                "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN",
                &format!("https://{}.test", "a".repeat(300))
            )])
        )
        .is_err()
    );
}
#[test]
fn numeric_string_leaves_plain_strings_and_null_removal_are_typed() {
    let mut env = required();
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__AUTH__OIDC__ISSUER",
            "https://idp.example.test",
        ),
        ("GAMJA_CONFIG__AUTH__OIDC__CLIENT_ID", "12345"),
        ("GAMJA_CONFIG__HEALTH", "null"),
        ("GAMJA_CONFIG__AUTH__MAX_SESSIONS", "3"),
        ("GAMJA_CONFIG__AUTH__MAX_CREDENTIALS", "4"),
        ("GAMJA_CONFIG__AUTH__MAX_FLOWS", "5"),
        ("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", "not-a-config-override"),
        ("GAMJA_OIDC_CLIENT_SECRET", "also-not-config"),
    ]));
    let settings = Settings::check_env_with(env).unwrap();
    assert_eq!(settings.auth.oidc.unwrap().client_id, "12345");
    assert!(settings.health.is_none());
    assert_eq!(
        (
            settings.auth.max_sessions,
            settings.auth.max_credentials,
            settings.auth.max_flows
        ),
        (3, 4, 5)
    );
}
#[test]
fn mounted_secrets_are_exclusive_bounded_utf8_and_remove_only_one_line_ending() {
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
        (b"value\r", "value\r"),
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
    assert!(load(&[], b"").is_err());
    assert!(load(&[("PASSWORD_FILE", "/mounted/secret")], &[255]).is_err());
    assert!(load(&[("PASSWORD_FILE", "/mounted/secret")], &vec![b'x'; 1027]).is_err());
    assert!(load(&[("PASSWORD_FILE", "/mounted/secret")], &vec![b'x'; 1025]).is_err());
    let mut max = vec![b'x'; 1024];
    max.extend(b"\r\n");
    assert_eq!(
        load(&[("PASSWORD_FILE", "/mounted/secret")], &max)
            .unwrap()
            .len(),
        1024
    );
    let error = secrets::load(
        "PASSWORD",
        |name| {
            if name.ends_with("_FILE") {
                Some("sensitive-file-name".into())
            } else {
                None
            }
        },
        |_, _| Err(std::io::Error::other("secret-material")),
    )
    .err()
    .unwrap();
    assert!(!error.to_string().contains("secret-material"));
    assert!(!error.to_string().contains("sensitive-file-name"));
}

#[test]
fn deploy_check_rejects_missing_proxy_trust_and_redacts_invalid_cidrs() {
    let mut env = required();
    env.iter_mut()
        .find(|(name, _)| name == "GAMJA_CONFIG__AUTH__BIND")
        .unwrap()
        .1 = "0.0.0.0:9400".into();
    assert!(Settings::check_env_with(env.clone()).is_err());
    env.extend(pairs(&[(
        "GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS",
        r#"["10.42.0.0/16"]"#,
    )]));
    assert!(Settings::check_env_with(env.clone()).is_ok());
    env.last_mut().unwrap().1 = r#"["private-secret-invalid-cidr"]"#.into();
    let error = Settings::check_env_with(env).err().unwrap();
    assert!(!error.to_string().contains("private-secret-invalid-cidr"));
}

#[test]
fn unknown_toml_fields_cannot_be_hidden_by_replacing_their_parent() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("native.toml");
    std::fs::write(&file,"devices=[\"image\"]\ncontrol_socket=\"/tmp/check.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"https://storage.test\"\nunknown_secret=\"do-not-echo-this-value\"\n").unwrap();
    let error = Settings::check_with_env(
        &file,
        pairs(&[(
            "GAMJA_CONFIG__AUTH",
            r#"{"bind":"127.0.0.1:0","public_origin":"https://replacement.test"}"#,
        )]),
    )
    .err()
    .unwrap();
    assert!(!error.to_string().contains("do-not-echo-this-value"));
}

#[test]
fn small_object_threshold_and_worker_budgets_are_validated_env_controls() {
    let base = required();
    let defaults = Settings::check_env_with(base.clone()).unwrap();
    assert_eq!(
        defaults.storage.small_object_threshold_bytes,
        pool::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES
    );
    for threshold in [0, 65536, pool::blob::MAX_SMALL_BYTES] {
        let mut env = base.clone();
        env.push((
            "GAMJA_CONFIG__STORAGE__SMALL_OBJECT_THRESHOLD_BYTES".into(),
            threshold.to_string().into(),
        ));
        assert_eq!(
            Settings::check_env_with(env)
                .unwrap()
                .storage
                .small_object_threshold_bytes,
            threshold
        );
    }
    let mut invalid = base.clone();
    invalid.push((
        "GAMJA_CONFIG__STORAGE__SMALL_OBJECT_THRESHOLD_BYTES".into(),
        (pool::blob::MAX_SMALL_BYTES + 1).to_string().into(),
    ));
    assert!(Settings::check_env_with(invalid).is_err());
    let mut env = base;
    env.extend(pairs(&[
        ("GAMJA_CONFIG__S3__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__S3__BUCKETS", r#"{"files":1}"#),
        ("GAMJA_CONFIG__S3__WORK_DIRECTORY", "/tmp/spool"),
        ("GAMJA_CONFIG__S3__STORAGE_WORKERS", "3"),
        ("GAMJA_CONFIG__S3__READ_WORKERS", "1"),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    assert!(!settings.staged_s3_credits());
    let s3 = settings.s3.unwrap();
    assert_eq!((s3.storage_workers, s3.read_workers), (3, 1));
    assert_eq!(s3.staged_credits, None);
    let mut staged = env.clone();
    staged.extend(pairs(&[("GAMJA_CONFIG__S3__STAGED_CREDITS", "true")]));
    assert!(Settings::check_env_with(staged.clone()).is_err());
    staged.extend(pairs(&[("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true")]));
    assert!(
        Settings::check_env_with(staged)
            .unwrap()
            .staged_s3_credits()
    );
    let mut mixed = env.clone();
    mixed.extend(pairs(&[("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true")]));
    assert!(
        !Settings::check_env_with(mixed.clone())
            .unwrap()
            .staged_s3_credits()
    );
    mixed.extend(pairs(&[
        ("GAMJA_CONFIG__NFS__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__NFS__DATASET", "1"),
    ]));
    assert!(
        Settings::check_env_with(mixed.clone())
            .unwrap()
            .staged_s3_credits()
    );
    mixed.extend(pairs(&[("GAMJA_CONFIG__S3__STAGED_CREDITS", "false")]));
    assert!(!Settings::check_env_with(mixed).unwrap().staged_s3_credits());
    for value in ["0", "5"] {
        let mut invalid = env.clone();
        invalid
            .iter_mut()
            .find(|(key, _)| key == "GAMJA_CONFIG__S3__STORAGE_WORKERS")
            .unwrap()
            .1 = value.into();
        assert!(Settings::check_env_with(invalid).is_err());
    }
}

#[test]
fn registry_environment_is_opt_in_typed_and_default_deny() {
    let mut env = required();
    assert!(
        Settings::check_env_with(env.clone())
            .unwrap()
            .registry
            .is_none()
    );
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__AUTH__OIDC",
            r#"{"issuer":"https://idp.example.test","client_id":"gamja"}"#,
        ),
        ("GAMJA_CONFIG__REGISTRY__BIND", "0.0.0.0:5000"),
        (
            "GAMJA_CONFIG__REGISTRY__PUBLIC_ORIGIN",
            "https://registry.example.test",
        ),
        ("GAMJA_CONFIG__REGISTRY__WORK_DIRECTORY", "/tmp/registry"),
        (
            "GAMJA_CONFIG__REGISTRY__TRUSTED_PROXY_CIDRS",
            r#"["10.2.1.0/24"]"#,
        ),
        ("GAMJA_CONFIG__REGISTRY__STORAGE_WORKERS", "1"),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    let registry = settings.registry.unwrap();
    assert!(registry.roles.is_empty());
    assert_eq!(registry.storage_workers, 1);
    let mut bad = env.clone();
    bad.push((
        "GAMJA_CONFIG__REGISTRY__ROLES".into(),
        r#"[{"name":"arn:bad","enabled":true}]"#.into(),
    ));
    assert!(Settings::check_env_with(bad).is_err());
    let mut bad = env.clone();
    bad.push((
        "GAMJA_CONFIG__REGISTRY__ALLOW_INSECURE_LOOPBACK".into(),
        "true".into(),
    ));
    bad.retain(|(k, _)| k != "GAMJA_CONFIG__REGISTRY__PUBLIC_ORIGIN");
    bad.push((
        "GAMJA_CONFIG__REGISTRY__PUBLIC_ORIGIN".into(),
        "http://registry.example.test".into(),
    ));
    assert!(Settings::check_env_with(bad).is_err());
    let mut bad = env.clone();
    bad.retain(|(k, _)| k != "GAMJA_CONFIG__AUTH__OIDC");
    assert!(Settings::check_env_with(bad).is_err());
    let mut bad = env;
    bad.push(("GAMJA_CONFIG__REGISTRY__MAX_CONNECTIONS".into(), "0".into()));
    assert!(Settings::check_env_with(bad).is_err());
}

#[test]
fn registry_and_s3_spools_reject_equal_or_nested_resolved_paths_without_creation() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("owner.toml");
    for (s3, registry, valid) in [
        ("spool/s3", "spool/registry", true),
        ("spool/s3", "spool/s3-extra", true),
        ("spool/shared", "spool/shared", false),
        ("spool/shared", "spool/./shared", false),
        ("spool/shared", "spool/uncreated/../shared", false),
        ("spool/shared", "spool/shared/registry", false),
        ("spool/shared/s3", "spool/shared", false),
    ] {
        let source = serde_json::json!({
            "devices":["not-created.img"], "control_socket":"run/owner.sock",
            "auth":{"bind":"127.0.0.1:0","public_origin":"https://auth.example.test", "oidc":{"issuer":"https://idp.example.test","client_id":"gamja"}},
            "s3":{"bind":"127.0.0.1:0","buckets":{"files":1},"work_directory":s3},
            "registry":{"bind":"127.0.0.1:0","public_origin":"https://registry.example.test","work_directory":registry}
        });
        let toml: toml::Value = serde_json::from_value(source).unwrap();
        std::fs::write(&config, toml::to_string(&toml).unwrap()).unwrap();
        let result = Settings::check_with_env(&config, Vec::<(OsString, OsString)>::new());
        assert_eq!(result.is_ok(), valid, "s3={s3}, registry={registry}");
        assert!(!root.path().join("spool").exists());
        assert!(!root.path().join("not-created.img").exists());
    }
}

fn streaming_settings_environment() -> Vec<(OsString, OsString)> {
    let mut env = required();
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__AUTH__OIDC",
            r#"{"issuer":"https://idp.example.test","client_id":"gamja"}"#,
        ),
        ("GAMJA_CONFIG__S3__BIND", "127.0.0.1:0"),
        ("GAMJA_CONFIG__S3__BUCKETS", r#"{"files":1}"#),
        (
            "GAMJA_CONFIG__S3__WORK_DIRECTORY",
            "/tmp/gamja-stream-config/s3",
        ),
        ("GAMJA_CONFIG__REGISTRY__BIND", "127.0.0.1:0"),
        (
            "GAMJA_CONFIG__REGISTRY__PUBLIC_ORIGIN",
            "https://registry.example.test",
        ),
        (
            "GAMJA_CONFIG__REGISTRY__WORK_DIRECTORY",
            "/tmp/gamja-stream-config/registry",
        ),
    ]));
    env
}

#[test]
fn payload_stream_buffer_controls_are_typed_bounded_and_default_to_64k_times_two() {
    let settings = Settings::check_env_with(streaming_settings_environment()).unwrap();
    let s3 = settings.s3.unwrap();
    let registry = settings.registry.unwrap();
    assert_eq!((s3.stream_buffer_bytes, s3.stream_buffer_count), (65536, 2));
    assert_eq!(
        (registry.stream_buffer_bytes, registry.stream_buffer_count),
        (65536, 2)
    );
    for protocol in ["S3", "REGISTRY"] {
        for (bytes, count) in [("4096", "1"), ("262144", "8")] {
            let mut env = streaming_settings_environment();
            env.push((
                format!("GAMJA_CONFIG__{protocol}__STREAM_BUFFER_BYTES").into(),
                bytes.into(),
            ));
            env.push((
                format!("GAMJA_CONFIG__{protocol}__STREAM_BUFFER_COUNT").into(),
                count.into(),
            ));
            let settings = Settings::check_env_with(env).unwrap();
            let actual = if protocol == "S3" {
                let s3 = settings.s3.unwrap();
                (s3.stream_buffer_bytes, s3.stream_buffer_count)
            } else {
                let registry = settings.registry.unwrap();
                (registry.stream_buffer_bytes, registry.stream_buffer_count)
            };
            assert_eq!(actual, (bytes.parse().unwrap(), count.parse().unwrap()));
        }
        for (field, value) in [
            ("BYTES", "0"),
            ("BYTES", "4095"),
            ("BYTES", "262145"),
            ("COUNT", "0"),
            ("COUNT", "9"),
            ("COUNT", "[2]"),
            ("BYTES", "\"65536\""),
        ] {
            let mut env = streaming_settings_environment();
            env.push((
                format!("GAMJA_CONFIG__{protocol}__STREAM_BUFFER_{field}").into(),
                value.into(),
            ));
            assert!(Settings::check_env_with(env).is_err(), "{protocol} {field}");
        }
    }
}

#[test]
fn native_payload_reservations_share_raw_budget_and_release_on_drop() {
    struct Deny;
    #[async_trait::async_trait]
    impl s3::CredentialProvider for Deny {
        async fn lookup(&self, _: &str) -> Result<Option<s3::SigningCredential>> {
            Ok(None)
        }
        async fn authorize(&self, _: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
            Ok(false)
        }
    }
    let root = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        root.path().join("image"),
        128 * 1024 * 1024,
        volume::Limits {
            cache_bytes: 0,
            ..volume::Limits::default()
        },
    )
    .unwrap();
    let mut env = streaming_settings_environment();
    env.extend(pairs(&[
        ("GAMJA_CONFIG__S3__STREAM_BUFFER_BYTES", "32768"),
        ("GAMJA_CONFIG__S3__STREAM_BUFFER_COUNT", "3"),
        ("GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_BYTES", "131072"),
        ("GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_COUNT", "1"),
    ]));
    let settings = Settings::check_env_with(env).unwrap();
    let s3 = settings
        .s3
        .unwrap()
        .build(&pool, std::sync::Arc::new(Deny))
        .unwrap();
    let registry = settings.registry.unwrap().build(&pool);
    assert_eq!((s3.stream_buffer_bytes, s3.stream_buffer_count), (32768, 3));
    assert_eq!(
        (registry.stream_buffer_bytes, registry.stream_buffer_count),
        (131072, 1)
    );
    let reserve_s3 = s3
        .memory_reserve
        .as_ref()
        .expect("native S3 must charge the raw owner");
    let reserve_registry = registry
        .memory_reserve
        .as_ref()
        .expect("native registry must charge the same owner");
    let store = pool.raw_store();
    assert_eq!(
        store.limits().memory_bytes,
        volume::Limits::default().memory_bytes
    );
    let baseline = store.budget_stats().used_bytes;
    let remaining = store.limits().memory_bytes - baseline;
    let headroom = 65536;
    let s3_lease = reserve_s3(remaining - headroom).unwrap();
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + remaining - headroom
    );
    assert!(matches!(
        reserve_registry(headroom + 1),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + remaining - headroom
    );
    let registry_lease = reserve_registry(headroom).unwrap();
    assert_eq!(store.budget_stats().used_bytes, store.limits().memory_bytes);
    drop(s3_lease);
    assert_eq!(store.budget_stats().used_bytes, baseline + headroom);
    drop(registry_lease);
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn one_public_origin_resolves_services_and_nfs_host_without_trusting_proxies() {
    let mut env = required();
    env.extend(pairs(&[
        (
            "GAMJA_CONFIG__ENDPOINTS__PUBLIC_ORIGIN",
            "https://storage.example.test:9443",
        ),
        (
            "GAMJA_CONFIG__S3",
            r#"{"bind":"127.0.0.1:0","buckets":{"data":1},"work_directory":"/tmp/spool"}"#,
        ),
        ("GAMJA_CONFIG__NFS", r#"{"bind":"127.0.0.1:0","dataset":2}"#),
    ]));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    assert_eq!(
        settings.auth.public_origin,
        "https://storage.example.test:9443/"
    );
    assert_eq!(
        settings.s3_origin().as_deref(),
        Some("https://storage.example.test:9443")
    );
    assert_eq!(
        settings.nfs.unwrap().public_host.as_deref(),
        Some("storage.example.test")
    );
    assert!(settings.auth.trusted_proxy_ips.is_empty());
    env.extend(pairs(&[(
        "GAMJA_CONFIG__ENDPOINTS__CONSOLE_ORIGIN",
        "https://console.example.test",
    )]));
    assert_eq!(
        Settings::check_env_with(env.clone())
            .unwrap()
            .auth
            .public_origin,
        "https://console.example.test/"
    );
    env.retain(|(key, _)| key != "GAMJA_CONFIG__ENDPOINTS__PUBLIC_ORIGIN");
    env.extend(pairs(&[(
        "GAMJA_CONFIG__ENDPOINTS__PUBLIC_ORIGIN",
        "https://storage.example.test/s3",
    )]));
    assert!(Settings::check_env_with(env).is_err());
}

#[test]
fn web_upload_spool_is_separate_and_quota_includes_part_replacement() {
    let mut env = required();
    env.extend(pairs(&[(
        "GAMJA_CONFIG__S3",
        r#"{"bind":"127.0.0.1:0","work_directory":"/tmp/gamja-web-limits/s3"}"#,
    )]));
    let s = Settings::check_env_with(env.clone()).unwrap();
    assert_eq!(
        s.upload_work_directory(),
        PathBuf::from("/tmp/gamja-web-limits/s3-web")
    );
    let mut nested = env.clone();
    nested.extend(pairs(&[(
        "GAMJA_CONFIG__CONSOLE__UPLOAD_WORK_DIRECTORY",
        "/tmp/gamja-web-limits/s3/web",
    )]));
    assert!(Settings::check_env_with(nested).is_err());
    env.extend(pairs(&[(
        "GAMJA_CONFIG__CONSOLE__MAX_PENDING_UPLOAD_BYTES",
        "1099511627776",
    )]));
    assert!(Settings::check_env_with(env).is_err());
}

#[test]
fn removed_storage_options_are_rejected_before_devices_open() {
    let mut base = required();
    base.extend(pairs(&[
        (
            "GAMJA_CONFIG__BLOCK",
            r#"{"bind":"127.0.0.1:19080","shard":2,"security":{"mode":"loopback","writer":"1234567890abcdef1234567890abcdef"},"token_file":"block.token"}"#,
        ),
        (
            "GAMJA_CONFIG__S3",
            r#"{"bind":"127.0.0.1:19000","buckets":{"files":1},"work_directory":"/tmp/spool"}"#,
        ),
    ]));
    assert!(Settings::check_env_with(base.clone()).is_ok());

    for (key, value) in [
        (
            "GAMJA_CONFIG__BLOCK__WRITER",
            "1234567890abcdef1234567890abcdef",
        ),
        ("GAMJA_CONFIG__BLOCK__COALESCE_WRITES", "true"),
        ("GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL", "true"),
        ("GAMJA_CONFIG__BLOCK__SHARE_READY_EXECUTION", "true"),
        ("GAMJA_CONFIG__BLOCK__BACKGROUND_CHECKPOINT", "true"),
        (
            "GAMJA_CONFIG__BLOCK__JOURNAL_DIRECTORY",
            "/tmp/sector-journal",
        ),
        ("GAMJA_CONFIG__STORAGE__JOURNALED_PUTS", "true"),
        ("GAMJA_CONFIG__STORAGE__INLINE_S3_REUSE_DESCRIPTORS", "true"),
        ("GAMJA_CONFIG__STORAGE__JOURNALED_FILE_WRITES", "true"),
        (
            "GAMJA_CONFIG__STORAGE__REUSE_FILES_OVERWRITE_PAYLOAD",
            "true",
        ),
        ("GAMJA_CONFIG__S3__REMOTE_WHOLE_READS", "true"),
    ] {
        let mut config = base.clone();
        config.extend(pairs(&[(key, value)]));
        assert!(Settings::check_env_with(config).is_err(), "{key}");
    }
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

    // Non-loopback bind without mTLS fails closed.
    let mut remote_bind = env.clone();
    remote_bind.retain(|(k, _)| k != "GAMJA_CONFIG__REPLICATION__BIND");
    remote_bind.extend(pairs(&[(
        "GAMJA_CONFIG__REPLICATION__BIND",
        "192.0.2.10:19501",
    )]));
    assert!(Settings::check_env_with(remote_bind.clone()).is_err());

    // Providing mTLS allows non-loopback bind.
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

    // Explicit approval_directory accepted via env and rejected when overlapping
    // replication shard_directory/catchup_directory or residing under /dev.
    let mut with_approval = env.clone();
    with_approval.extend(pairs(&[(
        "GAMJA_CONFIG__APPROVAL_DIRECTORY",
        "/var/lib/gamja/approval",
    )]));
    let parsed = Settings::check_env_with(with_approval).unwrap();
    assert_eq!(
        parsed.approval_directory.as_deref(),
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
    let settings = Settings::check_env_with(overridden).unwrap();
    let limits = settings.limits().unwrap();
    let base = volume::Limits::for_memory_budget(limits.memory_bytes).unwrap();
    assert_eq!(limits.cache_bytes, 1_048_576);
    assert_eq!(limits.max_read_views, 6);
    assert_eq!(limits.max_write_waiters, base.max_write_waiters);
    assert_eq!(limits.max_write_operations, base.max_write_operations);
    assert_eq!(limits.max_write_bytes, base.max_write_bytes);
    assert_eq!(limits.max_result_bytes, base.max_result_bytes);
    assert_eq!(limits.max_transfer_bytes, base.max_transfer_bytes);

    // Per-field override exceeding auto-sized memory budget must still fail validate().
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
fn memory_limits_explicit_20mib_scales_proportionally_and_respects_overrides() {
    let floor = volume::MIN_AUTO_MEMORY_BYTES;
    assert_eq!(floor, 20 * 1024 * 1024);

    let mut env = required();
    env.push((
        "GAMJA_CONFIG__LIMITS__MEMORY_BYTES".into(),
        floor.to_string().into(),
    ));
    let settings = Settings::check_env_with(env.clone()).unwrap();
    let scaled = settings.limits().unwrap();
    assert_eq!(scaled, volume::Limits::for_memory_budget(floor).unwrap());
    assert_eq!(scaled.memory_bytes, 20 * 1024 * 1024);
    assert_eq!(scaled.cache_bytes, 12 * 1024 * 1024);
    assert_eq!(scaled.max_result_bytes, 10 * 1024 * 1024);
    assert_eq!(scaled.max_write_bytes, 2_621_440);
    assert_eq!(scaled.max_transfer_bytes, 655_360);
    assert_eq!(scaled.max_read_views, 10);
    assert_eq!(scaled.max_write_waiters, 10);
    assert_eq!(scaled.max_write_operations, 320);

    // Partial explicit overrides take precedence while omitted fields keep proportional scaling.
    let mut partial = env.clone();
    partial.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__CACHE_BYTES", "4194304"),
        ("GAMJA_CONFIG__LIMITS__MAX_READ_VIEWS", "24"),
        ("GAMJA_CONFIG__LIMITS__MAX_WRITE_OPERATIONS", "256"),
    ]));
    let limits = Settings::check_env_with(partial).unwrap().limits().unwrap();
    assert_eq!(limits.memory_bytes, floor);
    assert_eq!(limits.cache_bytes, 4 * 1024 * 1024);
    assert_eq!(limits.max_read_views, 24);
    assert_eq!(limits.max_write_operations, 256);
    assert_eq!(limits.max_write_waiters, scaled.max_write_waiters);
    assert_eq!(limits.max_write_bytes, scaled.max_write_bytes);
    assert_eq!(limits.max_result_bytes, scaled.max_result_bytes);
    assert_eq!(limits.max_transfer_bytes, scaled.max_transfer_bytes);

    // Full explicit overrides take precedence over every derived field.
    let mut full = env.clone();
    full.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__CACHE_BYTES", "8388608"),
        ("GAMJA_CONFIG__LIMITS__MAX_READ_VIEWS", "32"),
        ("GAMJA_CONFIG__LIMITS__MAX_WRITE_WAITERS", "12"),
        ("GAMJA_CONFIG__LIMITS__MAX_WRITE_OPERATIONS", "400"),
        ("GAMJA_CONFIG__LIMITS__MAX_WRITE_BYTES", "2097152"),
        ("GAMJA_CONFIG__LIMITS__MAX_RESULT_BYTES", "8388608"),
        ("GAMJA_CONFIG__LIMITS__MAX_TRANSFER_BYTES", "524288"),
    ]));
    let limits = Settings::check_env_with(full).unwrap().limits().unwrap();
    assert_eq!(
        limits,
        volume::Limits {
            memory_bytes: floor,
            cache_bytes: 8 * 1024 * 1024,
            max_read_views: 32,
            max_write_waiters: 12,
            max_write_operations: 400,
            max_write_bytes: 2 * 1024 * 1024,
            max_result_bytes: 8 * 1024 * 1024,
            max_transfer_bytes: 512 * 1024,
        }
    );

    // Invalid overrides against explicit memory_bytes are rejected.
    for (key, value) in [
        (
            "GAMJA_CONFIG__LIMITS__CACHE_BYTES",
            (floor + 4096).to_string(),
        ),
        (
            "GAMJA_CONFIG__LIMITS__MAX_RESULT_BYTES",
            (floor + 1).to_string(),
        ),
        ("GAMJA_CONFIG__LIMITS__MAX_READ_VIEWS", "0".to_string()),
    ] {
        let mut invalid = env.clone();
        invalid.push((key.into(), value.into()));
        assert!(Settings::check_env_with(invalid).is_err(), "{key}");
    }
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

    // Also verify TOML [limits] rejects < min_memory_bytes().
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

    // Exact minimum succeeds with valid proportionally scaled limits.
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
}

#[test]
fn pool_plan_carves_block_share_across_floor_and_large_memory_budgets() {
    let block_json = r#"{"bind":"127.0.0.1:0","shard":0,"security":{"mode":"loopback","writer":"0123456789abcdef0123456789abcdef"},"token_file":"/tmp/block-token","pool":{"devices":["/unformatted/block.img"],"memory_bytes":8388608}}"#;

    // 1. At 20 MiB auto-floor, an 8 MiB block share leaves 12 MiB for the main Pool.
    let mut floor_env = required();
    floor_env.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__MEMORY_BYTES", "20971520"),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__BLOCK", block_json),
    ]));
    let settings = Settings::check_env_with(floor_env).unwrap();
    let total = settings.limits().unwrap();
    let plan = settings.pool_plan(&total).unwrap();
    let block = plan.block.unwrap().limits;
    assert_eq!(block.memory_bytes, 8 * 1024 * 1024);
    assert_eq!(plan.files.memory_bytes, 12 * 1024 * 1024);
    assert_eq!(
        plan.files.max_read_views + block.max_read_views,
        total.max_read_views
    );

    // 2. At a 16 GiB budget (where max_read_views is capped at 1024 and 1024 * 8 MiB / 16 GiB == 0),
    // carving an 8 MiB block share still reserves at least 1 read view and validates cleanly.
    let mut large_env = required();
    large_env.extend(pairs(&[
        (
            "GAMJA_CONFIG__LIMITS__MEMORY_BYTES",
            &(16usize * 1024 * 1024 * 1024).to_string(),
        ),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__BLOCK", block_json),
    ]));
    let settings = Settings::check_env_with(large_env).unwrap();
    let total = settings.limits().unwrap();
    let plan = settings.pool_plan(&total).unwrap();
    let block = plan.block.unwrap().limits;
    assert_eq!(block.memory_bytes, 8 * 1024 * 1024);
    assert_eq!(block.max_read_views, 1);
    assert_eq!(plan.files.max_read_views, total.max_read_views - 1);

    // 3. Block share >= total memory_bytes is rejected.
    let mut oversized = required();
    oversized.extend(pairs(&[
        ("GAMJA_CONFIG__LIMITS__MEMORY_BYTES", "8388608"),
        ("GAMJA_CONFIG__STORAGE__COORDINATED_IO", "true"),
        ("GAMJA_CONFIG__BLOCK", block_json),
    ]));
    assert!(Settings::check_env_with(oversized).is_err());
}
