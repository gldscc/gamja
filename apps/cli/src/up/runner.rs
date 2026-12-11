//! Docker Engine and Compose v2 command adapter for `gamja up` / `gamja down` / `gamja status`.
//!
//! All subprocess stdout/stderr is captured (never inherited) and scrubbed via
//! [`super::state::redact_join_tokens`] before surfacing any error so join tokens can never
//! leak to stdout, stderr, or logs.

pub(crate) use super::runner_parse::{
    PKI_PROBE_SEP, is_compose_v2_version, parse_compose_ps_json, parse_issued_join_token,
    parse_pki_bundle_probe_output, parse_volume_ls_output, sanitize_docker_env, summarize_failure,
};
#[cfg(test)]
pub(crate) use super::runner_parse::{is_stripped_docker_env_key, sanitize_docker_env_keys};
use super::{
    pki_check::CommittedPkiBundle,
    spec::{InitTargetKind, OptionalService, StackProfile},
};
use contracts::controller::PeerRole;
use model::{Error, Result};
use pki::cert_pem_sha256_pin;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::{Command, Output},
};
use volume::{PAGE_BYTES, block_container::BlockSuperblock};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_CLI_IMAGE: &str = "gamja-cli:local";
pub(crate) const DEFAULT_CONTROLLER_IMAGE: &str = "gamja-controller:local";

/// Resolved Compose invocation parameters shared across runner calls.
#[derive(Clone, Debug)]
pub struct ComposeContext {
    pub compose_dir: PathBuf,
    pub env_file: PathBuf,
    pub project: String,
    pub profile: StackProfile,
    pub with: Vec<OptionalService>,
    pub cli_image: String,
    pub controller_image: String,
}

/// Inspected initialization state of a Docker named volume owned by a Compose project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeInitState {
    /// Volume exists and contains no files (e.g. created before an initializer could write).
    Empty,
    /// Storage volume contains only a zero-byte `pool.img` stub from an interrupted create-image.
    EmptyStorageStub,
    /// Volume contains complete, validated initialized storage or controller PKI + seed.
    Initialized { ca_pin: Option<[u8; 32]> },
    /// Volume contains unexpected, partial, or corrupt data that must not be overwritten.
    PartialOrCorrupt(String),
}

/// Container status parsed from `docker compose ps --all --format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContainerStatus {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

impl ContainerStatus {
    pub fn is_running_healthy(&self) -> bool {
        self.state.eq_ignore_ascii_case("running") && self.health.eq_ignore_ascii_case("healthy")
    }
}

/// Parameters for issuing a single-use join token via `gamja-controller join-token issue`.
#[derive(Clone, Copy, Debug)]
pub struct JoinTokenIssueParams<'a> {
    pub controller_service: &'a str,
    pub seeds: &'a str,
    pub pki_dir: &'a str,
    pub role: PeerRole,
    pub node_id: &'a str,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

/// Dependency-inverted Compose execution port (mocked in deterministic unit tests).
pub trait ComposeRunner {
    fn check_docker(&self) -> Result<()>;
    /// Map Compose logical volume name (`com.docker.compose.volume`) to Docker volume name.
    fn list_project_volumes(&self, project: &str) -> Result<BTreeMap<String, String>>;
    /// Inspect an existing Docker volume to verify whether initialization completed cleanly.
    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        kind: InitTargetKind,
    ) -> Result<VolumeInitState>;
    /// Safely remove a verified zero-byte `pool.img` stub from an incomplete storage volume.
    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()>;
    /// Read the active cluster Root CA PEM from a running healthy controller container.
    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        pki_dir: &str,
    ) -> Result<Vec<u8>>;
    /// Read the committed generational PKI bundle (`current -> gen-<20d>/{ca.crt,tls.crt,tls.key}`)
    /// from an existing workload PKI volume, or `None` if no generation is committed.
    fn read_committed_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
    ) -> Result<Option<CommittedPkiBundle>>;
    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>>;
    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()>;
    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()>;
    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>>;
    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()>;
}

/// Production runner backed by the local `docker` CLI and Compose v2 plugin.
#[derive(Clone, Copy, Debug, Default)]
pub struct DockerComposeRunner;

impl DockerComposeRunner {
    fn run_docker(&self, args: &[String], cwd: Option<&PathBuf>) -> Result<Output> {
        let mut cmd = Command::new("docker");
        sanitize_docker_env(&mut cmd);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args);
        cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                Error::backend_message(
                    "Docker Engine CLI (`docker`) not found on PATH; install Docker Engine with Compose v2",
                )
            } else {
                Error::backend_message(format!("failed to execute docker: {err}"))
            }
        })
    }

    fn run_volume_probe(
        &self,
        cli_image: &str,
        docker_volume: &str,
        read_only: bool,
        script: &str,
    ) -> Result<Output> {
        let mount_mode = if read_only { "ro" } else { "rw" };
        let args = vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "--user".to_owned(),
            "10001:10001".to_owned(),
            "--network".to_owned(),
            "none".to_owned(),
            "--read-only".to_owned(),
            "--cap-drop".to_owned(),
            "ALL".to_owned(),
            "--security-opt".to_owned(),
            "no-new-privileges:true".to_owned(),
            "-v".to_owned(),
            format!("{docker_volume}:/mnt:{mount_mode}"),
            "--entrypoint".to_owned(),
            "/bin/sh".to_owned(),
            cli_image.to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ];
        self.run_docker(&args, None)
    }

    fn base_compose_args(ctx: &ComposeContext, extra_profiles: &[&str]) -> Vec<String> {
        let mut args = vec![
            "compose".to_owned(),
            "-p".to_owned(),
            ctx.project.clone(),
            "--env-file".to_owned(),
            ctx.env_file.to_string_lossy().into_owned(),
        ];
        for file in ctx.profile.compose_files() {
            args.push("-f".to_owned());
            args.push(ctx.compose_dir.join(file).to_string_lossy().into_owned());
        }
        let mut seen = BTreeSet::new();
        for &opt in &ctx.with {
            let p = opt.compose_profile();
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        for &p in extra_profiles {
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        args
    }
}

impl ComposeRunner for DockerComposeRunner {
    fn check_docker(&self) -> Result<()> {
        let info = self.run_docker(
            &[
                "info".to_owned(),
                "--format".to_owned(),
                "{{.ServerVersion}}".to_owned(),
            ],
            None,
        )?;
        if !info.status.success() {
            let detail = summarize_failure(&info);
            return Err(Error::backend_message(format!(
                "Docker Engine is not reachable (is the Docker daemon running?): {detail}"
            )));
        }

        let compose = self.run_docker(
            &[
                "compose".to_owned(),
                "version".to_owned(),
                "--short".to_owned(),
            ],
            None,
        )?;
        if !compose.status.success() {
            let detail = summarize_failure(&compose);
            return Err(Error::backend_message(format!(
                "Docker Compose v2 (`docker compose`) is not available: {detail}"
            )));
        }
        let version = String::from_utf8_lossy(&compose.stdout);
        if !is_compose_v2_version(&version) {
            return Err(Error::backend_message(format!(
                "Docker Compose v2 is required (got `{}`)",
                version.trim()
            )));
        }
        Ok(())
    }

    fn list_project_volumes(&self, project: &str) -> Result<BTreeMap<String, String>> {
        let out = self.run_docker(
            &[
                "volume".to_owned(),
                "ls".to_owned(),
                "--filter".to_owned(),
                format!("label=com.docker.compose.project={project}"),
                "--format".to_owned(),
                "{{.Label \"com.docker.compose.volume\"}}\t{{.Name}}".to_owned(),
            ],
            None,
        )?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect Docker volumes: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_volume_ls_output(&stdout))
    }

    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        kind: InitTargetKind,
    ) -> Result<VolumeInitState> {
        match kind {
            InitTargetKind::Storage => {
                const SCRIPT: &str = concat!(
                    "set -eu; ",
                    "entries=$(ls -A /mnt); ",
                    "if [ -z \"$entries\" ]; then exit 10; fi; ",
                    "if [ -L /mnt/pool.img ] || [ ! -f /mnt/pool.img ]; then exit 12; fi; ",
                    "if [ ! -s /mnt/pool.img ] && [ \"$entries\" = \"pool.img\" ]; then exit 11; fi; ",
                    "head -c 8192 /mnt/pool.img"
                );
                let out = self.run_volume_probe(&ctx.cli_image, docker_volume, true, SCRIPT)?;
                match out.status.code() {
                    Some(10) => Ok(VolumeInitState::Empty),
                    Some(11) => Ok(VolumeInitState::EmptyStorageStub),
                    Some(12) => Ok(VolumeInitState::PartialOrCorrupt(format!(
                        "volume `{docker_volume}` is non-empty and does not contain a valid pool.img"
                    ))),
                    Some(0) => {
                        if out.stdout.len() < 2 * PAGE_BYTES {
                            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                                "volume `{docker_volume}` pool.img is truncated ({} bytes < {})",
                                out.stdout.len(),
                                2 * PAGE_BYTES,
                            )));
                        }
                        match (
                            BlockSuperblock::decode(&out.stdout[..PAGE_BYTES]),
                            BlockSuperblock::decode(&out.stdout[PAGE_BYTES..2 * PAGE_BYTES]),
                        ) {
                            (Ok(_), _) | (_, Ok(_)) => {
                                Ok(VolumeInitState::Initialized { ca_pin: None })
                            }
                            (Err(err), Err(_)) => Ok(VolumeInitState::PartialOrCorrupt(format!(
                                "volume `{docker_volume}` pool.img superblock failed validation: {err}"
                            ))),
                        }
                    }
                    _ => Err(Error::backend_message(format!(
                        "failed to inspect storage volume `{docker_volume}`: {}",
                        summarize_failure(&out)
                    ))),
                }
            }
            InitTargetKind::Controller => {
                let script = format!(
                    "set -eu; \
                     entries=$(ls -A /mnt); \
                     if [ -z \"$entries\" ]; then exit 10; fi; \
                     if [ ! -s /mnt/pki/ca-seed.json ] || [ ! -L /mnt/pki/current ]; then exit 12; fi; \
                     target=$(readlink /mnt/pki/current); \
                     dir=\"/mnt/pki/$target\"; \
                     if [ ! -f \"$dir/ca.crt\" ] || [ ! -f \"$dir/tls.crt\" ] || [ ! -f \"$dir/tls.key\" ]; then exit 12; fi; \
                     printf '%s\\n%s\\n' \"$target\" '{PKI_PROBE_SEP}'; \
                     cat \"$dir/ca.crt\"; \
                     printf '\\n%s\\n' '{PKI_PROBE_SEP}'; \
                     cat \"$dir/tls.crt\"; \
                     printf '\\n%s\\n' '{PKI_PROBE_SEP}'; \
                     cat \"$dir/tls.key\""
                );
                let out =
                    self.run_volume_probe(&ctx.controller_image, docker_volume, true, &script)?;
                match out.status.code() {
                    Some(10) => Ok(VolumeInitState::Empty),
                    Some(12) => Ok(VolumeInitState::PartialOrCorrupt(format!(
                        "controller volume `{docker_volume}` has incomplete PKI or ca-seed.json"
                    ))),
                    Some(0) => {
                        let stdout =
                            Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
                        let Some(bundle) = parse_pki_bundle_probe_output(&stdout) else {
                            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                                "controller volume `{docker_volume}` has malformed committed PKI generation"
                            )));
                        };
                        if pki::tls::client(&bundle.ca_pem, &bundle.cert_pem, &bundle.key_pem)
                            .is_err()
                        {
                            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                                "controller volume `{docker_volume}` committed PKI failed TLS validation"
                            )));
                        }
                        let Ok(ca_pin) = cert_pem_sha256_pin(&bundle.ca_pem) else {
                            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                                "controller volume `{docker_volume}` ca.crt PEM is invalid"
                            )));
                        };
                        Ok(VolumeInitState::Initialized {
                            ca_pin: Some(ca_pin),
                        })
                    }
                    _ => Err(Error::backend_message(format!(
                        "failed to inspect controller volume `{docker_volume}`: {}",
                        summarize_failure(&out)
                    ))),
                }
            }
        }
    }

    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()> {
        const SCRIPT: &str = "set -eu; if [ -f /mnt/pool.img ] && [ ! -L /mnt/pool.img ] && [ ! -s /mnt/pool.img ]; then rm /mnt/pool.img; fi";
        let out = self.run_volume_probe(&ctx.cli_image, docker_volume, false, SCRIPT)?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to clean zero-byte pool.img stub in `{docker_volume}`: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        pki_dir: &str,
    ) -> Result<Vec<u8>> {
        let ca_path = format!("{}/ca.crt", pki_dir.trim_end_matches('/'));
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            controller_service.to_owned(),
            "/bin/cat".to_owned(),
            ca_path,
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to read active cluster CA from `{controller_service}`: {}",
                summarize_failure(&out)
            )));
        }
        cert_pem_sha256_pin(&out.stdout).map_err(|_| {
            Error::backend_message(format!(
                "controller `{controller_service}` returned invalid ca.crt PEM"
            ))
        })?;
        Ok(out.stdout)
    }

    fn read_committed_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
    ) -> Result<Option<CommittedPkiBundle>> {
        let script = format!(
            "set -eu; \
             if [ ! -L /mnt/current ]; then exit 10; fi; \
             target=$(readlink /mnt/current); \
             dir=\"/mnt/$target\"; \
             if [ ! -f \"$dir/ca.crt\" ] || [ ! -f \"$dir/tls.crt\" ] || [ ! -f \"$dir/tls.key\" ]; then exit 10; fi; \
             printf '%s\\n%s\\n' \"$target\" '{PKI_PROBE_SEP}'; \
             cat \"$dir/ca.crt\"; \
             printf '\\n%s\\n' '{PKI_PROBE_SEP}'; \
             cat \"$dir/tls.crt\"; \
             printf '\\n%s\\n' '{PKI_PROBE_SEP}'; \
             cat \"$dir/tls.key\""
        );
        let out = self.run_volume_probe(&ctx.cli_image, docker_volume, true, &script)?;
        match out.status.code() {
            Some(10) => Ok(None),
            Some(0) => {
                let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
                Ok(parse_pki_bundle_probe_output(&stdout))
            }
            _ => Err(Error::backend_message(format!(
                "failed to inspect PKI volume `{docker_volume}`: {}",
                summarize_failure(&out)
            ))),
        }
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "ps".to_owned(),
            "--all".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose ps failed: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_compose_ps_json(&stdout)
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, &["init"]);
        args.extend(["run".to_owned(), "--rm".to_owned(), init_service.to_owned()]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "initializer `{init_service}` failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()> {
        if services.is_empty() {
            return Ok(());
        }
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "up".to_owned(),
            "-d".to_owned(),
            "--no-deps".to_owned(),
            "--wait".to_owned(),
            "--wait-timeout".to_owned(),
            timeout_secs.to_string(),
        ]);
        args.extend(services.iter().map(|s| (*s).to_owned()));
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose up failed for [{}]: {}",
                services.join(", "),
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            params.controller_service.to_owned(),
            "/usr/local/bin/gamja-controller".to_owned(),
            "join-token".to_owned(),
            "issue".to_owned(),
            params.seeds.to_owned(),
            params.pki_dir.to_owned(),
            params.role.as_str().to_owned(),
            params.node_id.to_owned(),
            params.ttl_secs.to_string(),
            params.max_uses.to_string(),
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to issue join token for `{}` ({}): {}",
                params.node_id,
                params.role.as_str(),
                summarize_failure(&out)
            )));
        }
        let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
        parse_issued_join_token(&stdout)
    }

    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, all_profiles);
        args.push("down".to_owned());
        if volumes {
            args.push("--volumes".to_owned());
        }
        args.push("--remove-orphans".to_owned());
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose down failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }
}
