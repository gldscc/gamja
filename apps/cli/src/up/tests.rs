use super::*;
use contracts::controller::{IssuedJoinToken, JoinTokenSummary, PeerRole};
use parking_lot::Mutex;
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use pki_check::CommittedPkiBundle;
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, VolumeInitState, is_compose_v2_version,
    is_stripped_docker_env_key, parse_compose_ps_json, parse_issued_join_token,
    parse_pki_bundle_probe_output, parse_volume_ls_output, sanitize_docker_env_keys,
};
use spec::{
    InitTargetKind, OptionalService, StackProfile, compose_yaml_defines_service,
    discover_compose_dir, resolve_service_node_ids, validate_with_services,
};
use state::{EnvFile, redact_join_tokens};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct MockVolume {
    docker_name: String,
    init_state: VolumeInitState,
    committed_pki: Option<CommittedPkiBundle>,
}

struct MockProjectState {
    volumes: BTreeMap<String, MockVolume>,
    containers: BTreeMap<String, ContainerStatus>,
    tokens: Vec<JoinTokenSummary>,
    ca_auth: Option<CaAuthority>,
    ca_cert_pem: Option<String>,
    next_cert_serial: u64,
}

impl Default for MockProjectState {
    fn default() -> Self {
        Self {
            volumes: BTreeMap::new(),
            containers: BTreeMap::new(),
            tokens: Vec::new(),
            ca_auth: None,
            ca_cert_pem: None,
            next_cert_serial: 2,
        }
    }
}

impl MockProjectState {
    fn ensure_ca(&mut self) -> ([u8; 32], String) {
        if let (Some(auth), Some(pem)) = (&self.ca_auth, &self.ca_cert_pem) {
            return (auth.sha256_pin(), pem.clone());
        }
        let now = model::time::now_secs();
        let (mat, auth) = CaAuthority::generate("gamja-test-cluster", now).unwrap();
        let pin = auth.sha256_pin();
        let pem = mat.cert_pem;
        self.ca_auth = Some(auth);
        self.ca_cert_pem = Some(pem.clone());
        (pin, pem)
    }

    fn sign_workload_bundle(&mut self, role: PeerRole, node_id: &str) -> CommittedPkiBundle {
        let (_, ca_pem) = self.ensure_ca();
        let serial = self.next_cert_serial;
        self.next_cert_serial += 1;
        let auth = self.ca_auth.as_ref().unwrap();
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let leaf = auth
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &[node_id.to_owned(), "localhost".to_owned()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: model::time::now_secs(),
            })
            .unwrap();
        CommittedPkiBundle {
            generation: 1,
            ca_pem: ca_pem.into_bytes(),
            cert_pem: leaf.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
        }
    }
}

#[derive(Default)]
struct MockDockerState {
    docker_ok: bool,
    docker_err: Option<String>,
    issue_err: Option<String>,
    projects: BTreeMap<String, MockProjectState>,
    init_calls: Vec<String>,
    up_calls: Vec<Vec<String>>,
    issue_calls: Vec<(PeerRole, String, u64, u32)>,
    down_calls: Vec<(bool, Vec<String>)>,
    removed_stubs: Vec<String>,
    next_token_seq: u8,
    fail_enroll_for: BTreeSet<String>,
    /// Consume the join token and create the PKI volume, but skip committing PKI (simulates crash
    /// between controller token consumption and atomic `current` symlink switch).
    fail_persist_pki_for: BTreeSet<String>,
    /// Create empty volume(s) for an init service and then fail the init container.
    fail_init_after_volume_create: BTreeMap<String, VolumeInitState>,
}

impl MockDockerState {
    fn project_mut(&mut self, project: &str) -> &mut MockProjectState {
        self.projects.entry(project.to_owned()).or_default()
    }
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

    fn stop_service(&self, project: &str, service: &str) {
        let mut st = self.state.lock();
        if let Some(proj) = st.projects.get_mut(project)
            && let Some(c) = proj.containers.get_mut(service)
        {
            c.state = "exited".to_owned();
            c.health = String::new();
            c.status = "Exited (0) 2 seconds ago".to_owned();
        }
    }

    fn clear_join_token_records(&self, project: &str) {
        let mut st = self.state.lock();
        if let Some(proj) = st.projects.get_mut(project) {
            proj.tokens.clear();
        }
    }

    fn set_volume_pki(&self, project: &str, logical_vol: &str, bundle: Option<CommittedPkiBundle>) {
        let mut st = self.state.lock();
        let proj = st.project_mut(project);
        let entry = proj
            .volumes
            .entry(logical_vol.to_owned())
            .or_insert_with(|| MockVolume {
                docker_name: format!("{project}_{logical_vol}"),
                init_state: VolumeInitState::Empty,
                committed_pki: None,
            });
        entry.committed_pki = bundle;
    }

    fn set_volume_init_state(&self, project: &str, logical_vol: &str, init_state: VolumeInitState) {
        let mut st = self.state.lock();
        let proj = st.project_mut(project);
        proj.volumes.insert(
            logical_vol.to_owned(),
            MockVolume {
                docker_name: format!("{project}_{logical_vol}"),
                init_state,
                committed_pki: None,
            },
        );
    }

    fn clear_call_logs(&self) {
        let mut st = self.state.lock();
        st.init_calls.clear();
        st.up_calls.clear();
        st.issue_calls.clear();
        st.down_calls.clear();
        st.removed_stubs.clear();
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

    fn list_project_volumes(&self, project: &str) -> Result<BTreeMap<String, String>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(project) else {
            return Ok(BTreeMap::new());
        };
        Ok(proj
            .volumes
            .iter()
            .map(|(logical, v)| (logical.clone(), v.docker_name.clone()))
            .collect())
    }

    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        _kind: InitTargetKind,
    ) -> Result<VolumeInitState> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(VolumeInitState::Empty);
        };
        for vol in proj.volumes.values() {
            if vol.docker_name == docker_volume {
                return Ok(vol.init_state.clone());
            }
        }
        Ok(VolumeInitState::Empty)
    }

    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()> {
        let mut st = self.state.lock();
        st.removed_stubs.push(docker_volume.to_owned());
        if let Some(proj) = st.projects.get_mut(&ctx.project) {
            for vol in proj.volumes.values_mut() {
                if vol.docker_name == docker_volume
                    && vol.init_state == VolumeInitState::EmptyStorageStub
                {
                    vol.init_state = VolumeInitState::Empty;
                }
            }
        }
        Ok(())
    }

    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        _controller_service: &str,
        _pki_dir: &str,
    ) -> Result<Vec<u8>> {
        let mut st = self.state.lock();
        let proj = st.project_mut(&ctx.project);
        let (_, pem) = proj.ensure_ca();
        Ok(pem.into_bytes())
    }

    fn read_committed_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
    ) -> Result<Option<CommittedPkiBundle>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(None);
        };
        for vol in proj.volumes.values() {
            if vol.docker_name == docker_volume {
                return Ok(vol.committed_pki.clone());
            }
        }
        Ok(None)
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(Vec::new());
        };
        Ok(proj.containers.values().cloned().collect())
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut st = self.state.lock();
        st.init_calls.push(init_service.to_owned());
        let project = ctx.project.clone();

        if let Some(partial_state) = st.fail_init_after_volume_create.remove(init_service) {
            let proj = st.project_mut(&project);
            for vol in init_volumes_for_service(init_service) {
                proj.volumes.insert(
                    (*vol).to_owned(),
                    MockVolume {
                        docker_name: format!("{project}_{vol}"),
                        init_state: partial_state.clone(),
                        committed_pki: None,
                    },
                );
            }
            return Err(Error::backend_message(format!(
                "simulated `{init_service}` failure after creating volumes"
            )));
        }

        let proj = st.project_mut(&project);
        let is_controller = matches!(init_service, "init-controller" | "init-ha-controllers");
        let ca_pin = if is_controller {
            Some(proj.ensure_ca().0)
        } else {
            None
        };
        for vol in init_volumes_for_service(init_service) {
            proj.volumes.insert(
                (*vol).to_owned(),
                MockVolume {
                    docker_name: format!("{project}_{vol}"),
                    init_state: VolumeInitState::Initialized { ca_pin },
                    committed_pki: None,
                },
            );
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
        let env_file = EnvFile::load(&ctx.env_file)?.unwrap_or_default();
        let node_ids =
            resolve_service_node_ids(&ctx.compose_dir, ctx.profile, &workloads, &env_file)?;
        let fail_enroll = st.fail_enroll_for.clone();
        let fail_persist = st.fail_persist_pki_for.clone();
        let project = ctx.project.clone();
        let proj = st.project_mut(&project);

        for &svc_name in services {
            let mut healthy = true;
            if let Some(spec) = workloads.iter().find(|s| s.service == svc_name) {
                let effective_node_id = node_ids
                    .get(spec.service)
                    .map(String::as_str)
                    .unwrap_or(spec.node_id);
                if spec.service == "gamja-id" {
                    proj.volumes
                        .entry("id-vault-data".to_owned())
                        .or_insert_with(|| MockVolume {
                            docker_name: format!("{project}_id-vault-data"),
                            init_state: VolumeInitState::Initialized { ca_pin: None },
                            committed_pki: None,
                        });
                }
                if fail_enroll.contains(svc_name) {
                    healthy = false;
                } else if fail_persist.contains(svc_name) {
                    // Consume the matching join token AND create the PKI volume, but do NOT
                    // persist committed PKI (simulates crash after token consumption).
                    if let Some(tok) = proj.tokens.iter_mut().rev().find(|t| {
                        t.role == spec.role
                            && t.node_hint.as_deref() == Some(effective_node_id)
                            && t.used_count == 0
                    }) {
                        tok.used_count = 1;
                    }
                    proj.volumes
                        .entry(spec.pki_volume.to_owned())
                        .or_insert_with(|| MockVolume {
                            docker_name: format!("{project}_{}", spec.pki_volume),
                            init_state: VolumeInitState::Empty,
                            committed_pki: None,
                        });
                    healthy = false;
                } else if ctx.profile.has_controller() {
                    let already_committed = proj
                        .volumes
                        .get(spec.pki_volume)
                        .and_then(|v| v.committed_pki.as_ref())
                        .is_some();
                    if !already_committed {
                        // Require a matching unused join token for the effective node_id.
                        let tok = proj.tokens.iter_mut().rev().find(|t| {
                            t.role == spec.role
                                && t.node_hint.as_deref() == Some(effective_node_id)
                                && t.used_count == 0
                        });
                        if let Some(tok) = tok {
                            tok.used_count = 1;
                            let bundle = proj.sign_workload_bundle(spec.role, effective_node_id);
                            proj.volumes.insert(
                                spec.pki_volume.to_owned(),
                                MockVolume {
                                    docker_name: format!("{project}_{}", spec.pki_volume),
                                    init_state: VolumeInitState::Initialized { ca_pin: None },
                                    committed_pki: Some(bundle),
                                },
                            );
                        } else {
                            return Err(Error::backend_message(format!(
                                "workload `{svc_name}` (node_id `{effective_node_id}`) had neither committed PKI nor a matching unused join token"
                            )));
                        }
                    }
                }
            }
            proj.containers.insert(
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

    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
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
        let project = ctx.project.clone();
        let proj = st.project_mut(&project);
        let (pin, _) = proj.ensure_ca();
        let token_id = [seq; 16];
        let secret = [seq.wrapping_add(0x10); 16];
        let tok = pki::JoinToken {
            token_id,
            secret,
            ca_sha256_pin: pin,
        };
        proj.tokens.push(JoinTokenSummary {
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
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        let mut st = self.state.lock();
        st.down_calls.push((
            volumes,
            all_profiles.iter().map(|s| (*s).to_owned()).collect(),
        ));
        if let Some(proj) = st.projects.get_mut(&ctx.project) {
            proj.containers.clear();
            if volumes {
                proj.volumes.clear();
                proj.tokens.clear();
                proj.ca_auth = None;
                proj.ca_cert_pem = None;
            }
        }
        Ok(())
    }
}

fn init_volumes_for_service(init_service: &str) -> &'static [&'static str] {
    match init_service {
        "init-storage" => &["agent-data"],
        "init-controller" => &["controller-state"],
        "init-ha-controllers" => &[
            "controller-state-1",
            "controller-state-2",
            "controller-state-3",
        ],
        "init-ha-storage-1" => &["agent-data-1"],
        "init-ha-storage-2" => &["agent-data-2"],
        "init-ha-storage-3" => &["agent-data-3"],
        _ => &[],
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
    runner.stop_service("gamja-test", "gamja-gw-s3");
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
    {
        let st = runner.state.lock();
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes.is_empty());
        assert!(proj.containers.is_empty());
    }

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

    runner.stop_service("gamja-test", "gamja-gw-s3");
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

#[test]
fn finding1_interrupted_pki_persistence_after_token_consumption_reissues_fresh_token() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_persist_pki_for
        .insert("gamja-gw-s3".to_owned());

    let args = default_up_args(&state_dir, &repo_docker_dir());
    let _ = execute_up(&runner, &args).unwrap();

    // Confirm token WAS consumed (used_count == 1) and volume exists, while PKI was NOT committed.
    {
        let st = runner.state.lock();
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes.contains_key("gw-s3-pki"));
        assert!(proj.volumes["gw-s3-pki"].committed_pki.is_none());
        assert!(proj.tokens.iter().any(|t| {
            t.role == PeerRole::GatewayS3
                && t.node_hint.as_deref() == Some("gamja-gw-s3-1")
                && t.used_count == 1
        }));
    }

    // Retry with PKI persistence restored: must issue a fresh join token ONLY for gamja-gw-s3.
    runner.state.lock().fail_persist_pki_for.clear();
    runner.clear_call_logs();

    let retry = execute_up(&runner, &args).unwrap();
    assert_eq!(retry.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(retry.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayS3);
        assert_eq!(st.issue_calls[0].1, "gamja-gw-s3-1");
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes["gw-s3-pki"].committed_pki.is_some());
    }
}

#[test]
fn finding1_gc_removed_tokens_with_valid_committed_pki_and_foreign_ca_rejection() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    // Simulate controller GC removing all historical join token records while committed PKI stays valid.
    runner.clear_join_token_records("gamja-test");
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_call_logs();

    let restart = execute_up(&runner, &args).unwrap();
    assert_eq!(restart.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(
        restart.tokens_issued_count, 0,
        "valid committed PKI bound to current CA must not re-issue tokens after token GC"
    );

    // Replace committed PKI in gw-s3-pki with a valid cert signed by a DIFFERENT CA -> fail closed.
    let now = model::time::now_secs();
    let (foreign_ca_mat, foreign_ca) = CaAuthority::generate("foreign-cluster", now).unwrap();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let foreign_leaf = foreign_ca
        .sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::GatewayS3,
            node_id: "gamja-gw-s3-1",
            dns_names: &["gamja-gw-s3".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    runner.set_volume_pki(
        "gamja-test",
        "gw-s3-pki",
        Some(CommittedPkiBundle {
            generation: 1,
            ca_pem: foreign_ca_mat.cert_pem.into_bytes(),
            cert_pem: foreign_leaf.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
        }),
    );
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_call_logs();

    let err = execute_up(&runner, &args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict for foreign-CA committed PKI, got {err:?}"
    );
    assert!(runner.state.lock().issue_calls.is_empty());
}

#[test]
fn finding2_initializer_failure_after_volume_create_recovers_and_never_overwrites_existing_storage()
{
    // 1. Storage initializer fails after creating an empty `agent-data` volume -> retry recovers.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-storage".to_owned(), VolumeInitState::Empty);
    let args = default_up_args(&state_dir, &repo_docker_dir());

    assert!(execute_up(&runner, &args).is_err());
    runner.clear_call_logs();

    let recovered = execute_up(&runner, &args).unwrap();
    assert!(recovered.all_healthy);
    assert_eq!(
        runner.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // 2. Zero-byte `pool.img` stub from interrupted create-image is safely cleaned and recovered.
    let tmp_stub = TempDir::new().unwrap();
    let state_stub = tmp_stub.path().join("state");
    let runner_stub = FakeComposeRunner::new();
    runner_stub
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-storage".to_owned(), VolumeInitState::EmptyStorageStub);
    let stub_args = default_up_args(&state_stub, &repo_docker_dir());
    assert!(execute_up(&runner_stub, &stub_args).is_err());
    runner_stub.clear_call_logs();

    let recovered_stub = execute_up(&runner_stub, &stub_args).unwrap();
    assert!(recovered_stub.all_healthy);
    assert_eq!(
        runner_stub.state.lock().removed_stubs,
        vec!["gamja-test_agent-data"]
    );
    assert_eq!(
        runner_stub.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // 3. Non-empty corrupt/existing storage volume MUST fail closed without running init-storage.
    let tmp_corrupt = TempDir::new().unwrap();
    let state_corrupt = tmp_corrupt.path().join("state");
    let runner_corrupt = FakeComposeRunner::new();
    let corrupt_args = default_up_args(&state_corrupt, &repo_docker_dir());
    execute_up(&runner_corrupt, &corrupt_args).unwrap();
    runner_corrupt.set_volume_init_state(
        "gamja-test",
        "agent-data",
        VolumeInitState::PartialOrCorrupt("invalid pool.img superblock".to_owned()),
    );
    runner_corrupt.clear_call_logs();

    let err = execute_up(&runner_corrupt, &corrupt_args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict refusing to overwrite non-empty storage, got {err:?}"
    );
    assert!(runner_corrupt.state.lock().init_calls.is_empty());
}

#[test]
fn finding2_ha_checks_all_three_controller_volumes_and_refuses_partial_overwrite() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut ha_args = default_up_args(&state_dir, &repo_docker_dir());
    ha_args.profile = Some(StackProfile::Ha);

    // Fail `init-ha-controllers` after creating all 3 empty volumes -> retry succeeds cleanly.
    runner
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-ha-controllers".to_owned(), VolumeInitState::Empty);
    assert!(execute_up(&runner, &ha_args).is_err());
    runner.clear_call_logs();

    let ok = execute_up(&runner, &ha_args).unwrap();
    assert!(ok.all_healthy);
    assert_eq!(
        runner.state.lock().init_calls,
        vec![
            "init-ha-controllers",
            "init-ha-storage-1",
            "init-ha-storage-2",
            "init-ha-storage-3"
        ]
    );

    // Now remove controller-state-2 while controller-state-1 & 3 remain initialized:
    // must NOT silently skip init and must NOT overwrite controller-state-1/3.
    {
        let mut st = runner.state.lock();
        let proj = st.projects.get_mut("gamja-test").unwrap();
        proj.volumes.remove("controller-state-2");
    }
    runner.clear_call_logs();
    let err = execute_up(&runner, &ha_args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when controller-state-2 is missing while controller-state-1 exists, got {err:?}"
    );
    assert!(
        err.to_string().contains("controller-state-2"),
        "error should name missing HA controller volume: {err}"
    );
    assert!(runner.state.lock().init_calls.is_empty());
}

#[test]
fn finding3_direct_mode_reconciles_added_optional_service_and_rejects_incomplete_cert_tree() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut args = default_up_args(&state_dir, &repo_docker_dir());
    args.profile = Some(StackProfile::Direct);

    execute_up(&runner, &args).unwrap();
    let root_ca_pem =
        model::fs::read_bounded(&state_dir.join("secrets/direct-tls/ca.crt"), 65536).unwrap();
    let root_ca_pin = cert_pem_sha256_pin(&root_ca_pem).unwrap();
    let s3_cert_before = model::fs::read_bounded(
        &state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.crt"),
        65536,
    )
    .unwrap();

    // Add `--with webdav` to existing direct stack -> mints webdav leaf under the SAME CA without
    // modifying existing gamja-gw-s3 certs.
    let mut with_webdav = args.clone();
    with_webdav.with = vec![OptionalService::Webdav];
    execute_up(&runner, &with_webdav).unwrap();

    let webdav_dir = state_dir.join("secrets/direct-tls/gamja-gw-webdav");
    assert!(webdav_dir.join("ca.crt").is_file());
    assert!(webdav_dir.join("tls.crt").is_file());
    assert!(webdav_dir.join("tls.key").is_file());
    let webdav_ca_pin =
        cert_pem_sha256_pin(&model::fs::read_bounded(&webdav_dir.join("ca.crt"), 65536).unwrap())
            .unwrap();
    assert_eq!(
        webdav_ca_pin, root_ca_pin,
        "added service must share the same CA"
    );
    assert_eq!(
        model::fs::read_bounded(
            &state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.crt"),
            65536
        )
        .unwrap(),
        s3_cert_before,
        "existing service certificates must remain untouched"
    );

    // Corrupt/break direct-tls tree by removing a required private key, then attempt adding rdb:
    // MUST fail explicitly BEFORE mutating state.json!
    fs::remove_file(state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.key")).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    let mut with_rdb = args;
    with_rdb.with = vec![OptionalService::Rdb];
    let err = execute_up(&runner, &with_rdb).unwrap_err();
    assert!(
        err.to_string().contains("gamja-gw-s3"),
        "expected error naming incomplete service cert dir, got: {err}"
    );
    let state_after = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        state_after, state_before,
        "state.json must not be mutated when direct-tls validation fails"
    );
}

#[test]
fn finding4_profile_transitions_against_existing_stack_are_rejected_before_mutating_state() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    execute_up(&runner, &args).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    let env_before = model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap();
    runner.clear_call_logs();

    for target_profile in [
        StackProfile::Direct,
        StackProfile::Autopilot,
        StackProfile::Ha,
    ] {
        let mut switched = args.clone();
        switched.profile = Some(target_profile);
        let err = execute_up(&runner, &switched).unwrap_err();
        assert!(
            matches!(err, Error::Conflict(_)),
            "switching default -> {} must fail with Conflict, got {err:?}",
            target_profile.as_str()
        );
        assert_eq!(
            StackState::load(&state_dir).unwrap().unwrap(),
            state_before,
            "state.json must remain unchanged on rejected profile transition"
        );
        assert_eq!(
            model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap(),
            env_before,
            ".env must remain unchanged on rejected profile transition"
        );
        assert!(runner.state.lock().init_calls.is_empty());
        assert!(runner.state.lock().up_calls.is_empty());
    }
}

#[test]
fn finding5_project_ownership_rejects_foreign_adoption_invalid_down_and_preserves_user_secrets() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("stack-a");
    let dir_b = tmp.path().join("stack-b");
    let runner = FakeComposeRunner::new();

    // Bootstrap stack in dir_a owning project `gamja-owned`.
    let mut args_a = default_up_args(&dir_a, &repo_docker_dir());
    args_a.project = Some("gamja-owned".to_owned());
    execute_up(&runner, &args_a).unwrap();

    // Distinct state directory dir_b targeting the same project MUST be refused before creating state.
    let mut args_b = default_up_args(&dir_b, &repo_docker_dir());
    args_b.project = Some("gamja-owned".to_owned());
    let adopt_err = execute_up(&runner, &args_b).unwrap_err();
    assert!(
        matches!(adopt_err, Error::Conflict(_)),
        "expected Conflict refusing foreign project adoption, got {adopt_err:?}"
    );
    assert!(!dir_b.join("state.json").exists());
    assert!(!dir_b.join(".env").exists());

    // `down --volumes --purge` against missing/unowned state dir MUST fail without touching stack-a.
    let invalid_down = DownArgs {
        volumes: true,
        purge: true,
        state_dir: Some(dir_b.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-owned".to_owned()),
    };
    assert!(execute_down(&runner, &invalid_down).is_err());
    assert!(
        !runner
            .state
            .lock()
            .projects
            .get("gamja-owned")
            .unwrap()
            .containers
            .is_empty(),
        "invalid down must not stop existing stack-a containers"
    );

    // `down` with mismatched `--project` against dir_a MUST fail without stopping stack-a.
    let mismatch_down = DownArgs {
        volumes: true,
        purge: false,
        state_dir: Some(dir_a.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("wrong-project".to_owned()),
    };
    assert!(matches!(
        execute_down(&runner, &mismatch_down),
        Err(Error::Conflict(_))
    ));

    // Purge on a direct-mode stack removes only bootstrap-owned files and preserves user files in secrets/.
    let dir_direct = tmp.path().join("stack-direct");
    let mut direct_up = default_up_args(&dir_direct, &repo_docker_dir());
    direct_up.profile = Some(StackProfile::Direct);
    direct_up.project = Some("gamja-direct-purge".to_owned());
    execute_up(&runner, &direct_up).unwrap();

    let user_secret = dir_direct.join("secrets/user-custom-secret.txt");
    let user_tls_note = dir_direct.join("secrets/direct-tls/user-note.txt");
    model::fs::atomic_write(&user_secret, b"keep-me", Some(0o600)).unwrap();
    model::fs::atomic_write(&user_tls_note, b"keep-me-too", Some(0o600)).unwrap();

    let purge_direct = DownArgs {
        volumes: true,
        purge: true,
        state_dir: Some(dir_direct.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-direct-purge".to_owned()),
    };
    execute_down(&runner, &purge_direct).unwrap();

    assert!(!dir_direct.join(".env").exists());
    assert!(!dir_direct.join("state.json").exists());
    assert!(!dir_direct.join("secrets/admin-password").exists());
    assert!(!dir_direct.join("secrets/direct-ca-seed.json").exists());
    assert!(!dir_direct.join("secrets/direct-tls/ca.crt").exists());
    assert!(!dir_direct.join("secrets/direct-tls/gamja-gw-s3").exists());
    assert!(
        user_secret.is_file(),
        "user secret file must survive --purge"
    );
    assert!(
        user_tls_note.is_file(),
        "user file inside direct-tls must survive --purge"
    );
}

#[test]
fn finding6_id_vault_down_purge_without_volumes_is_refused_and_retained_volume_keeps_unseal_key() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut up_args = default_up_args(&state_dir, &repo_docker_dir());
    up_args.with = vec![OptionalService::IdVault];

    execute_up(&runner, &up_args).unwrap();
    let env_path = state_dir.join(".env");
    let unseal_key_before = EnvFile::load(&env_path)
        .unwrap()
        .unwrap()
        .get("GAMJA_ID_VAULT_UNSEAL_KEY")
        .unwrap()
        .to_owned();
    assert_eq!(unseal_key_before.len(), 64);

    // Refused: `down --purge` without `--volumes` would orphan retained id-vault-data.
    runner.clear_call_logs();
    let unsafe_purge = DownArgs {
        volumes: false,
        purge: true,
        state_dir: Some(state_dir.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let err = execute_down(&runner, &unsafe_purge).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict refusing purge without --volumes for id-vault, got {err:?}"
    );
    assert!(err.to_string().contains("GAMJA_ID_VAULT_UNSEAL_KEY"));
    assert!(runner.state.lock().down_calls.is_empty());
    assert!(env_path.is_file());

    // Allowed: `down` without `--volumes` or `--purge` retains volume AND `.env` unseal key.
    let stop_only = DownArgs {
        volumes: false,
        purge: false,
        ..unsafe_purge.clone()
    };
    let stopped = execute_down(&runner, &stop_only).unwrap();
    assert!(stopped.env_preserved);
    assert!(!stopped.volumes_removed);

    // Re-running `up` reuses the exact same unseal key for the retained vault volume.
    execute_up(&runner, &up_args).unwrap();
    let unseal_key_after = EnvFile::load(&env_path)
        .unwrap()
        .unwrap()
        .get("GAMJA_ID_VAULT_UNSEAL_KEY")
        .unwrap()
        .to_owned();
    assert_eq!(unseal_key_after, unseal_key_before);

    // Allowed: `down --volumes --purge` removes both the vault volume and `.env`.
    let full_purge = DownArgs {
        volumes: true,
        purge: true,
        ..unsafe_purge
    };
    let purged = execute_down(&runner, &full_purge).unwrap();
    assert!(purged.volumes_removed);
    assert!(purged.state_purged);
    assert!(!env_path.exists());
}

#[test]
fn finding8_customized_env_node_ids_endpoints_and_docker_env_isolation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Pre-populate customized .env settings (custom node IDs + custom public/admin ports & origins).
    let mut custom_env = EnvFile::parse(
        &model::fs::read_text(&repo_docker_dir().join(".env.example"), 256 * 1024).unwrap(),
    );
    custom_env.set("GAMJA_GW_S3_NODE_ID", "custom-s3-node");
    custom_env.set("GAMJA_AGENT_NODE_ID", "custom-agent-node");
    custom_env.set("GAMJA_PUBLIC_HOST", "demo.local");
    custom_env.set("GAMJA_HTTPS_PORT", "19443");
    custom_env.set("GAMJA_PUBLIC_ORIGIN", "https://demo.local:19443");
    custom_env.set("GAMJA_ADMIN_HOST", "admin.demo.local");
    custom_env.set("GAMJA_EDGE_CONTROL_HTTPS_PORT", "19445");
    custom_env.write_atomic(&state_dir.join(".env")).unwrap();

    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let summary = execute_up(&runner, &args).unwrap();

    assert_eq!(summary.s3_endpoint, "https://demo.local:19443");
    assert_eq!(
        summary.user_console_url,
        "https://demo.local:19443/console/"
    );
    assert_eq!(
        summary.admin_console_url,
        "https://admin.demo.local:19445/console/"
    );

    // Join tokens MUST have been issued for the customized effective Compose node IDs.
    {
        let st = runner.state.lock();
        assert!(
            st.issue_calls
                .iter()
                .any(|(role, id, _, _)| *role == PeerRole::GatewayS3 && id == "custom-s3-node"),
            "expected join token issued for custom-s3-node, got {:?}",
            st.issue_calls
        );
        assert!(
            st.issue_calls
                .iter()
                .any(|(role, id, _, _)| *role == PeerRole::Agent && id == "custom-agent-node"),
            "expected join token issued for custom-agent-node, got {:?}",
            st.issue_calls
        );
    }

    // Inherited parent GAMJA_* and COMPOSE_* env vars are stripped before spawning `docker`,
    // while Docker daemon connection variables are preserved.
    let mut cmd = std::process::Command::new("docker");
    sanitize_docker_env_keys(
        &mut cmd,
        [
            "GAMJA_GW_S3_NODE_ID",
            "GAMJA_GW_S3_JOIN_TOKEN",
            "GAMJA_HTTPS_PORT",
            "COMPOSE_FILE",
            "COMPOSE_PROJECT_NAME",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "PATH",
        ],
    );
    let removed: BTreeSet<String> = cmd
        .get_envs()
        .filter(|&(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    for key in [
        "GAMJA_GW_S3_NODE_ID",
        "GAMJA_GW_S3_JOIN_TOKEN",
        "GAMJA_HTTPS_PORT",
        "COMPOSE_FILE",
        "COMPOSE_PROJECT_NAME",
    ] {
        assert!(is_stripped_docker_env_key(key));
        assert!(
            removed.contains(key),
            "{key} must be removed from docker cmd"
        );
    }
    for kept in ["DOCKER_HOST", "DOCKER_CONTEXT", "PATH"] {
        assert!(!is_stripped_docker_env_key(kept));
        assert!(
            !removed.contains(kept),
            "{kept} must NOT be removed from docker cmd"
        );
    }

    // Verify volume ls and PKI bundle probe parsers.
    let vols = parse_volume_ls_output(
        "agent-data\tproj_agent-data\ncontroller-state\tproj_controller-state\n",
    );
    assert_eq!(
        vols.get("agent-data").map(String::as_str),
        Some("proj_agent-data")
    );
    assert_eq!(
        vols.get("controller-state").map(String::as_str),
        Some("proj_controller-state")
    );

    let probe_ok = "gen-00000000000000000001\n---GAMJA-PKI-SEP---\nCA_PEM\n---GAMJA-PKI-SEP---\nCERT_PEM\n---GAMJA-PKI-SEP---\nKEY_PEM\n";
    let parsed_pki = parse_pki_bundle_probe_output(probe_ok).unwrap();
    assert_eq!(parsed_pki.generation, 1);
    assert_eq!(parsed_pki.ca_pem, b"CA_PEM\n");
    assert_eq!(parsed_pki.cert_pem, b"CERT_PEM\n");
    assert_eq!(&*parsed_pki.key_pem, b"KEY_PEM\n");
    assert!(parse_pki_bundle_probe_output("gen-00000000000000000000\n---GAMJA-PKI-SEP---\na\n---GAMJA-PKI-SEP---\nb\n---GAMJA-PKI-SEP---\nc").is_none());
    assert!(
        parse_pki_bundle_probe_output(
            "not-a-gen\n---GAMJA-PKI-SEP---\na\n---GAMJA-PKI-SEP---\nb\n---GAMJA-PKI-SEP---\nc"
        )
        .is_none()
    );
}
