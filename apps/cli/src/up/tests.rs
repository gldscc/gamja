use super::*;
use contracts::controller::{IssuedJoinToken, JoinTokenSummary, PeerRole};
use parking_lot::Mutex;
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, is_compose_v2_version, parse_compose_ps_json,
    parse_issued_join_token,
};
use spec::{
    OptionalService, StackProfile, compose_yaml_defines_service, discover_compose_dir,
    validate_with_services,
};
use state::{EnvFile, redact_join_tokens};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Debug, Default)]
struct MockDockerState {
    docker_ok: bool,
    docker_err: Option<String>,
    issue_err: Option<String>,
    volumes: BTreeSet<String>,
    containers: BTreeMap<String, ContainerStatus>,
    tokens: Vec<JoinTokenSummary>,
    init_calls: Vec<String>,
    up_calls: Vec<Vec<String>>,
    issue_calls: Vec<(PeerRole, String, u64, u32)>,
    down_calls: Vec<(bool, Vec<String>)>,
    next_token_seq: u8,
    fail_enroll_for: BTreeSet<String>,
}

struct FakeComposeRunner {
    state: Mutex<MockDockerState>,
}

impl FakeComposeRunner {
    fn new() -> Self {
        Self {
            state: Mutex::new(MockDockerState {
                docker_ok: true,
                ..MockDockerState::default()
            }),
        }
    }

    fn failing_docker(msg: &str) -> Self {
        Self {
            state: Mutex::new(MockDockerState {
                docker_ok: false,
                docker_err: Some(msg.to_owned()),
                ..MockDockerState::default()
            }),
        }
    }

    fn stop_service(&self, service: &str) {
        let mut st = self.state.lock();
        if let Some(c) = st.containers.get_mut(service) {
            c.state = "exited".to_owned();
            c.health = String::new();
            c.status = "Exited (0) 2 seconds ago".to_owned();
        }
    }

    fn clear_call_logs(&self) {
        let mut st = self.state.lock();
        st.init_calls.clear();
        st.up_calls.clear();
        st.issue_calls.clear();
        st.down_calls.clear();
    }
}

impl ComposeRunner for FakeComposeRunner {
    fn check_docker(&self) -> Result<()> {
        let st = self.state.lock();
        if st.docker_ok {
            Ok(())
        } else {
            Err(Error::backend_message(
                st.docker_err
                    .clone()
                    .unwrap_or_else(|| "docker unavailable".to_owned()),
            ))
        }
    }

    fn list_project_volumes(&self, _project: &str) -> Result<BTreeSet<String>> {
        Ok(self.state.lock().volumes.clone())
    }

    fn compose_ps(&self, _ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        Ok(self.state.lock().containers.values().cloned().collect())
    }

    fn compose_run_init(&self, _ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut st = self.state.lock();
        st.init_calls.push(init_service.to_owned());
        match init_service {
            "init-storage" => {
                st.volumes.insert("agent-data".to_owned());
            }
            "init-controller" => {
                st.volumes.insert("controller-state".to_owned());
            }
            "init-ha-controllers" => {
                st.volumes.insert("controller-state-1".to_owned());
                st.volumes.insert("controller-state-2".to_owned());
                st.volumes.insert("controller-state-3".to_owned());
            }
            "init-ha-storage-1" => {
                st.volumes.insert("agent-data-1".to_owned());
            }
            "init-ha-storage-2" => {
                st.volumes.insert("agent-data-2".to_owned());
            }
            "init-ha-storage-3" => {
                st.volumes.insert("agent-data-3".to_owned());
            }
            _ => {}
        }
        Ok(())
    }

    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        _timeout_secs: u64,
    ) -> Result<()> {
        let mut st = self.state.lock();
        st.up_calls
            .push(services.iter().map(|s| (*s).to_owned()).collect());
        let workloads = enabled_workloads(ctx.profile, &ctx.with);
        for &svc_name in services {
            if let Some(spec) = workloads.iter().find(|s| s.service == svc_name)
                && !st.fail_enroll_for.contains(svc_name)
            {
                st.volumes.insert(spec.pki_volume.to_owned());
                if let Some(tok) =
                    st.tokens.iter_mut().rev().find(|t| {
                        t.role == spec.role && t.node_hint.as_deref() == Some(spec.node_id)
                    })
                {
                    tok.used_count = 1;
                }
            }
            let healthy = !st.fail_enroll_for.contains(svc_name);
            st.containers.insert(
                svc_name.to_owned(),
                ContainerStatus {
                    service: svc_name.to_owned(),
                    state: if healthy { "running" } else { "exited" }.to_owned(),
                    health: if healthy { "healthy" } else { "unhealthy" }.to_owned(),
                    status: if healthy {
                        "Up 3 seconds (healthy)"
                    } else {
                        "Exited (1) 1 second ago"
                    }
                    .to_owned(),
                },
            );
        }
        Ok(())
    }

    fn exec_join_token_list(
        &self,
        _ctx: &ComposeContext,
        _controller_service: &str,
        _seeds: &str,
        _pki_dir: &str,
    ) -> Result<Vec<JoinTokenSummary>> {
        Ok(self.state.lock().tokens.clone())
    }

    fn exec_join_token_issue(
        &self,
        _ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut st = self.state.lock();
        if let Some(err) = &st.issue_err {
            return Err(Error::backend_message(redact_join_tokens(err)));
        }
        st.next_token_seq = st.next_token_seq.wrapping_add(1).max(1);
        let seq = st.next_token_seq;
        st.issue_calls.push((
            params.role,
            params.node_id.to_owned(),
            params.ttl_secs,
            params.max_uses,
        ));
        let token_id = [seq; 16];
        let secret = [seq.wrapping_add(0x10); 16];
        let pin = [0xab; 32];
        let tok = pki::JoinToken {
            token_id,
            secret,
            ca_sha256_pin: pin,
        };
        st.tokens.push(JoinTokenSummary {
            token_id,
            role: params.role,
            node_hint: Some(params.node_id.to_owned()),
            created_by: "bootstrap-admin".to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_900_000,
            max_uses: params.max_uses,
            used_count: 0,
            revoked: false,
        });
        Ok(tok.encode())
    }

    fn compose_down(
        &self,
        _ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        let mut st = self.state.lock();
        st.down_calls.push((
            volumes,
            all_profiles.iter().map(|s| (*s).to_owned()).collect(),
        ));
        st.containers.clear();
        if volumes {
            st.volumes.clear();
            st.tokens.clear();
        }
        Ok(())
    }
}

fn repo_docker_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/docker")
        .canonicalize()
        .unwrap()
}

fn default_up_args(state_dir: &Path, compose_dir: &Path) -> UpArgs {
    UpArgs {
        profile: None,
        state_dir: Some(state_dir.to_path_buf()),
        with: Vec::new(),
        compose_dir: Some(compose_dir.to_path_buf()),
        project: Some("gamja-test".to_owned()),
        timeout_secs: 60,
    }
}

#[test]
fn first_up_initializes_env_issues_900s_single_use_tokens_and_never_leaks_secrets() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    let summary = execute_up(&runner, &args).unwrap();
    assert!(summary.all_healthy);
    assert_eq!(summary.profile, "default");
    assert_eq!(summary.s3_endpoint, "https://localhost");
    assert_eq!(summary.user_console_url, "https://localhost/console/");
    assert_eq!(
        summary.admin_console_url,
        "https://admin.localhost:8445/console/"
    );
    assert_eq!(summary.admin_login_user, "admin");
    assert!(summary.admin_password_file.is_file());
    assert_eq!(summary.tokens_issued_count, 6);

    // Check .env permissions (0600) and token persistence.
    let env_path = state_dir.join(".env");
    assert!(env_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".env must have mode 0600");
        let secrets_mode = fs::metadata(state_dir.join("secrets"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(secrets_mode, 0o700, "secrets dir must have mode 0700");
    }

    let env_raw = model::fs::read_text(&env_path, 256 * 1024).unwrap();
    let parsed_env = EnvFile::parse(&env_raw);
    let token_keys =
        resolve_service_token_env_keys(&repo_docker_dir(), StackProfile::Default).unwrap();
    for svc in StackProfile::Default.base_workloads() {
        let key = token_keys.get(svc.service).unwrap();
        let tok = parsed_env.get(key).unwrap();
        assert!(tok.starts_with("gjt1."), "{key} must hold a gjt1 token");
    }

    // Verify every issued token used TTL 900s and max_uses 1.
    let st = runner.state.lock();
    assert_eq!(st.init_calls, vec!["init-storage", "init-controller"]);
    assert_eq!(st.up_calls.len(), 2);
    assert_eq!(st.up_calls[0], vec!["gamja-controller"]);
    assert_eq!(st.issue_calls.len(), 6);
    for &(_, _, ttl, max_uses) in &st.issue_calls {
        assert_eq!(ttl, 900);
        assert_eq!(max_uses, 1);
    }
    drop(st);

    // AC #4: output in JSON, YAML, and Table formats must never contain `gjt1.` or admin password.
    let admin_pw = model::fs::read_text(&summary.admin_password_file, 4096).unwrap();
    let val = serde_json::to_value(&summary).unwrap();
    for fmt in [OutputFormat::Json, OutputFormat::Yaml, OutputFormat::Table] {
        let rendered = crate::output::render_value(fmt, &val).unwrap();
        assert!(
            !rendered.contains("gjt1."),
            "{fmt:?} output leaked a join token: {rendered}"
        );
        assert!(
            !rendered.contains(admin_pw.trim()),
            "{fmt:?} output leaked admin password"
        );
    }
}

#[test]
fn second_up_is_noop_and_stopped_service_restarts_only_that_service() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    let first = execute_up(&runner, &args).unwrap();
    let env_before = model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap();
    let pw_before = model::fs::read_text(&first.admin_password_file, 4096).unwrap();
    runner.clear_call_logs();

    // AC #2 part 1: second `gamja up` on healthy stack is a complete no-op.
    let second = execute_up(&runner, &args).unwrap();
    assert!(second.all_healthy);
    assert!(second.started_services.is_empty());
    assert_eq!(second.tokens_issued_count, 0);
    {
        let st = runner.state.lock();
        assert!(st.init_calls.is_empty());
        assert!(st.up_calls.is_empty());
        assert!(st.issue_calls.is_empty());
    }
    assert_eq!(
        model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap(),
        env_before
    );
    assert_eq!(
        model::fs::read_text(&second.admin_password_file, 4096).unwrap(),
        pw_before
    );

    // AC #2 part 2: stop gamja-gw-s3 -> `gamja up` restarts ONLY gamja-gw-s3 with zero new tokens.
    runner.stop_service("gamja-gw-s3");
    runner.clear_call_logs();

    let third = execute_up(&runner, &args).unwrap();
    assert!(third.all_healthy);
    assert_eq!(third.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(third.tokens_issued_count, 0);
    {
        let st = runner.state.lock();
        assert!(st.init_calls.is_empty());
        assert!(st.issue_calls.is_empty());
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-s3".to_owned()]]);
    }
}

#[test]
fn unenrolled_service_reissues_token_only_for_that_service_and_with_rdb_adds_only_rdb() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_enroll_for
        .insert("gamja-gw-s3".to_owned());

    let args = default_up_args(&state_dir, &repo_docker_dir());
    let _ = execute_up(&runner, &args).unwrap();

    // Allow gamja-gw-s3 to enroll now and re-run `up`: only gamja-gw-s3 should get a fresh token.
    runner.state.lock().fail_enroll_for.clear();
    runner.clear_call_logs();

    let retry = execute_up(&runner, &args).unwrap();
    assert_eq!(retry.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(retry.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayS3);
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-s3".to_owned()]]);
    }

    // Adding `--with rdb` starts and enrolls ONLY gamja-gw-rdb.
    runner.clear_call_logs();
    let mut with_rdb = args;
    with_rdb.with = vec![OptionalService::Rdb];
    let added = execute_up(&runner, &with_rdb).unwrap();
    assert_eq!(added.started_services, vec!["gamja-gw-rdb"]);
    assert_eq!(added.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayRdb);
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-rdb".to_owned()]]);
    }
}

#[test]
fn down_volumes_keeps_env_until_purge_and_reup_reinitializes_volumes() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let up_args = default_up_args(&state_dir, &repo_docker_dir());

    let first = execute_up(&runner, &up_args).unwrap();
    let pw_before = model::fs::read_text(&first.admin_password_file, 4096).unwrap();

    // Customize a port in .env to prove `down --volumes` preserves user .env settings.
    let env_path = state_dir.join(".env");
    let mut env_file = EnvFile::load(&env_path).unwrap().unwrap();
    env_file.set("GAMJA_HTTPS_PORT", "18443");
    env_file.write_atomic(&env_path).unwrap();

    // AC #3 part 1: `gamja down --volumes` removes containers + volumes, keeps .env.
    let down_args = DownArgs {
        volumes: true,
        purge: false,
        state_dir: Some(state_dir.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let down = execute_down(&runner, &down_args).unwrap();
    assert!(down.stopped);
    assert!(down.volumes_removed);
    assert!(!down.state_purged);
    assert!(down.env_preserved);
    assert!(env_path.is_file());
    assert!(runner.state.lock().volumes.is_empty());
    assert!(runner.state.lock().containers.is_empty());

    // Re-running `gamja up` reuses .env (and custom port + admin password), re-runs init, and re-issues tokens.
    runner.clear_call_logs();
    let second = execute_up(&runner, &up_args).unwrap();
    assert_eq!(second.s3_endpoint, "https://localhost:18443");
    assert_eq!(second.tokens_issued_count, 6);
    assert_eq!(
        model::fs::read_text(&second.admin_password_file, 4096).unwrap(),
        pw_before
    );
    assert_eq!(
        runner.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // AC #3 part 2: `gamja down --volumes --purge` removes .env and secrets.
    let purge_args = DownArgs {
        purge: true,
        ..down_args
    };
    let purged = execute_down(&runner, &purge_args).unwrap();
    assert!(purged.volumes_removed);
    assert!(purged.state_purged);
    assert!(!purged.env_preserved);
    assert!(!env_path.exists());
    assert!(!state_dir.join("secrets").exists());
    assert!(!state_dir.join("state.json").exists());
}

#[test]
fn git_worktree_state_dir_lists_env_in_gitignore_without_duplication() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".git")).unwrap();
    let state_dir = tmp.path().join("local-bootstrap");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    execute_up(&runner, &args).unwrap();
    let gi_path = state_dir.join(".gitignore");
    assert!(gi_path.is_file());
    let gi = model::fs::read_text(&gi_path, 4096).unwrap();
    assert!(gi.lines().any(|l| l.trim() == ".env"));
    assert!(gi.lines().any(|l| l.trim() == "secrets/"));

    // Second run must not duplicate entries.
    execute_up(&runner, &args).unwrap();
    let gi2 = model::fs::read_text(&gi_path, 4096).unwrap();
    assert_eq!(gi2.lines().filter(|l| l.trim() == ".env").count(), 1);

    // Outside a git work tree, no .gitignore is written.
    let outside = TempDir::new().unwrap();
    let outside_state = outside.path().join("state");
    let outside_args = default_up_args(&outside_state, &repo_docker_dir());
    execute_up(&FakeComposeRunner::new(), &outside_args).unwrap();
    assert!(!outside_state.join(".gitignore").exists());
}

#[test]
fn with_kvstore_fails_clearly_until_701_and_succeeds_once_defined_in_compose() {
    // Current repo compose.yaml does not define gamja-gw-kvstore yet (#701).
    let err = validate_with_services(&repo_docker_dir(), &[OptionalService::Kvstore]).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("kvstore") && msg.contains("#701"),
        "expected clear #701 error message, got: {msg}"
    );

    // Synthetic compose dir that defines gamja-gw-kvstore works automatically.
    let tmp = TempDir::new().unwrap();
    let compose_dir = tmp.path().join("docker");
    fs::create_dir_all(&compose_dir).unwrap();
    let compose_yaml = model::fs::read_text(&repo_docker_dir().join("compose.yaml"), 256 * 1024)
        .unwrap()
        .replacen(
            "services:\n",
            "services:\n  gamja-gw-kvstore:\n    profiles: [kvstore]\n    environment:\n      GAMJA_JOIN_TOKEN: ${GAMJA_GW_KVSTORE_JOIN_TOKEN:-}\n",
            1,
        );
    model::fs::atomic_write(
        &compose_dir.join("compose.yaml"),
        compose_yaml.as_bytes(),
        None,
    )
    .unwrap();
    let env_ex = model::fs::read_text(&repo_docker_dir().join(".env.example"), 256 * 1024).unwrap();
    model::fs::atomic_write(&compose_dir.join(".env.example"), env_ex.as_bytes(), None).unwrap();

    assert!(compose_yaml_defines_service(
        &compose_yaml,
        "gamja-gw-kvstore"
    ));
    validate_with_services(&compose_dir, &[OptionalService::Kvstore]).unwrap();

    let state_dir = tmp.path().join("state");
    let mut args = default_up_args(&state_dir, &compose_dir);
    args.with = vec![OptionalService::Kvstore];
    let runner = FakeComposeRunner::new();
    let summary = execute_up(&runner, &args).unwrap();
    assert_eq!(summary.tokens_issued_count, 7);
    assert!(
        summary
            .started_services
            .contains(&"gamja-gw-kvstore".to_owned())
    );
}

#[test]
fn profiles_ha_autopilot_and_direct_wire_expected_services_and_materials() {
    // HA profile: 3 controllers + 3 agents + 5 default stateless services = 8 join tokens.
    let tmp_ha = TempDir::new().unwrap();
    let runner_ha = FakeComposeRunner::new();
    let mut ha_args = default_up_args(&tmp_ha.path().join("state"), &repo_docker_dir());
    ha_args.profile = Some(StackProfile::Ha);
    let ha = execute_up(&runner_ha, &ha_args).unwrap();
    assert_eq!(ha.profile, "ha");
    assert_eq!(ha.tokens_issued_count, 8);
    {
        let st = runner_ha.state.lock();
        assert_eq!(
            st.init_calls,
            vec![
                "init-ha-controllers",
                "init-ha-storage-1",
                "init-ha-storage-2",
                "init-ha-storage-3"
            ]
        );
        assert_eq!(
            st.up_calls[0],
            vec![
                "gamja-controller-1",
                "gamja-controller-2",
                "gamja-controller-3"
            ]
        );
    }

    // Autopilot profile: adds gamja-autopilot (7 join tokens).
    let tmp_ap = TempDir::new().unwrap();
    let runner_ap = FakeComposeRunner::new();
    let mut ap_args = default_up_args(&tmp_ap.path().join("state"), &repo_docker_dir());
    ap_args.profile = Some(StackProfile::Autopilot);
    let ap = execute_up(&runner_ap, &ap_args).unwrap();
    assert_eq!(ap.profile, "autopilot");
    assert_eq!(ap.tokens_issued_count, 7);
    assert!(ap.started_services.contains(&"gamja-autopilot".to_owned()));

    // Direct profile: zero controllers, zero join tokens, generates static direct-tls certs.
    let tmp_dir = TempDir::new().unwrap();
    let state_dir = tmp_dir.path().join("state");
    let runner_dir = FakeComposeRunner::new();
    let mut dir_args = default_up_args(&state_dir, &repo_docker_dir());
    dir_args.profile = Some(StackProfile::Direct);
    let direct = execute_up(&runner_dir, &dir_args).unwrap();
    assert_eq!(direct.profile, "direct");
    assert_eq!(direct.tokens_issued_count, 0);
    assert!(state_dir.join("secrets/direct-tls/ca.crt").is_file());
    assert!(
        state_dir
            .join("secrets/direct-tls/gamja-gw-s3/tls.crt")
            .is_file()
    );
    assert!(
        state_dir
            .join("secrets/direct-tls/gamja-edge-data/tls.crt")
            .is_file()
    );
    assert_eq!(runner_dir.state.lock().init_calls, vec!["init-storage"]);
    assert!(runner_dir.state.lock().issue_calls.is_empty());
}

#[test]
fn local_status_reports_health_and_parsers_handle_ndjson_and_array() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let up_args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &up_args).unwrap();

    let status_args = StatusArgs {
        state_dir: Some(state_dir.clone()),
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let ok = execute_status(&runner, &status_args).unwrap();
    assert!(ok.all_healthy);
    assert_eq!(ok.healthy_count, 7);
    assert_eq!(ok.expected_count, 7);

    runner.stop_service("gamja-gw-s3");
    let degraded = execute_status(&runner, &status_args).unwrap();
    assert!(!degraded.all_healthy);
    assert_eq!(degraded.healthy_count, 6);

    // NDJSON format (Compose v2.21+)
    let ndjson = "{\"Service\":\"gamja-controller\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 1m\"}\n{\"Service\":\"gamja-gw-s3\",\"State\":\"exited\",\"Health\":\"\",\"Status\":\"Exited (0)\"}\n";
    let parsed_nd = parse_compose_ps_json(ndjson).unwrap();
    assert_eq!(parsed_nd.len(), 2);
    assert!(parsed_nd[0].is_running_healthy());
    assert!(!parsed_nd[1].is_running_healthy());

    // JSON array format (older Compose v2)
    let arr = "[{\"Service\":\"gamja-agent\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 5s\"}]";
    let parsed_arr = parse_compose_ps_json(arr).unwrap();
    assert_eq!(parsed_arr.len(), 1);
    assert!(parsed_arr[0].is_running_healthy());

    // Empty output
    assert!(parse_compose_ps_json("   \n").unwrap().is_empty());
}

#[test]
fn failure_paths_and_token_redaction_fail_closed() {
    // Docker unavailable fails at step 1 before touching state dir.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let failing = FakeComposeRunner::failing_docker("Cannot connect to the Docker daemon");
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let err = execute_up(&failing, &args).unwrap_err();
    assert!(err.to_string().contains("Docker daemon"));
    assert!(!state_dir.exists());

    // Token redaction scrubs gjt1.* tokens from error messages and arbitrary strings.
    let secret_tok = pki::JoinToken::generate([0x55; 32]).unwrap().encode();
    let scrubbed = redact_join_tokens(&format!(
        "exec failed with token {} and trailing",
        *secret_tok
    ));
    assert!(!scrubbed.contains("gjt1."));
    assert!(scrubbed.contains("<redacted-join-token>"));
    assert!(scrubbed.ends_with(" and trailing"));

    // Valid & malformed issued token JSON parsing never leaks gjt1.*.
    let issued = IssuedJoinToken {
        token: (*secret_tok).clone(),
        summary: JoinTokenSummary {
            token_id: [1; 16],
            role: PeerRole::GatewayS3,
            node_hint: Some("gamja-gw-s3-1".to_owned()),
            created_by: "bootstrap-admin".to_owned(),
            created_at_ms: 1,
            expires_at_ms: 2,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        },
    };
    let parsed = parse_issued_join_token(&serde_json::to_string(&issued).unwrap()).unwrap();
    assert_eq!(&*parsed, &*secret_tok);

    let bad_err = parse_issued_join_token(&format!("not json {}", *secret_tok)).unwrap_err();
    assert!(!bad_err.to_string().contains("gjt1."));

    // Compose version check rejects v1 and accepts v2+.
    assert!(is_compose_v2_version("2.29.7\n"));
    assert!(is_compose_v2_version("v2.24.0"));
    assert!(is_compose_v2_version("3.0.0"));
    assert!(!is_compose_v2_version("1.29.2"));
    assert!(!is_compose_v2_version(""));

    // Argument parsing rejects unknown flags/profiles/services.
    let os = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(parse_up_args(&os(&["--profile", "bogus"])).is_err());
    assert!(parse_up_args(&os(&["--with", "unknown-svc"])).is_err());
    assert!(parse_up_args(&os(&["--timeout", "0"])).is_err());
    assert!(parse_down_args(&os(&["--bogus"])).is_err());
    assert!(parse_status_args(&os(&["--bogus"])).is_err());
    assert!(discover_compose_dir(Some(tmp.path()), None).is_err());
}
