//! Docker Engine and Compose v2 command adapter for `gamja up` / `gamja down` / `gamja status`.
//!
//! All subprocess stdout/stderr is captured (never inherited) and scrubbed via
//! [`super::state::redact_sensitive_output`] before surfacing any error so join tokens and
//! private key material can never leak to stdout, stderr, or logs.

mod docker;

#[cfg(test)]
pub(crate) use super::runner_parse::{
    is_compose_v2_version, is_stripped_docker_env_key, parse_compose_ps_json,
    parse_container_ls_output, parse_issued_join_token, parse_pki_verification_output,
    parse_volume_ls_output, parse_volume_probe_report, sanitize_docker_env_keys,
};
use super::{
    pki_check::PkiVerification,
    spec::{InitTargetKind, OptionalService, ServiceSpec, StackProfile},
};
use contracts::controller::PeerRole;
pub use docker::DockerComposeRunner;
#[cfg(test)]
pub(crate) use docker::lock_project_file;
use model::Result;
use serde::Serialize;
use std::{collections::BTreeMap, fs::File, path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_CLI_IMAGE: &str = "gamja-cli:local";
/// Docker label binding containers and named volumes to a specific bootstrap `StackState::owner_id`.
pub(crate) const BOOTSTRAP_OWNER_LABEL: &str = "io.gamja.bootstrap.owner";

/// Resolved Compose invocation parameters shared across runner calls. Paths are absolute
/// because Docker runs from the caller's directory.
#[derive(Clone, Debug)]
pub struct ComposeContext {
    pub compose_dir: PathBuf,
    pub env_file: PathBuf,
    pub project: String,
    pub profile: StackProfile,
    pub with: Vec<OptionalService>,
    pub cli_image: String,
    pub owner_override_file: Option<PathBuf>,
    pub(crate) project_lock: Option<Arc<File>>,
}

/// Docker named volume belonging to a Compose project along with its bootstrap ownership label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectVolume {
    pub logical: String,
    pub docker_name: String,
    pub owner_id: Option<String>,
}

/// Docker container belonging to a Compose project along with its bootstrap ownership label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectContainer {
    pub name: String,
    pub service: String,
    pub owner_id: Option<String>,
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
    /// Hold exclusive project access from ownership inspection through the last lifecycle action.
    fn lock_project(&self, project: &str) -> Result<File>;
    fn resolve_node_ids(
        &self,
        ctx: &ComposeContext,
        workloads: &[ServiceSpec],
    ) -> Result<BTreeMap<String, String>>;
    /// List all Docker named volumes labeled for `project` along with their bootstrap owner label.
    fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>>;
    /// List all Docker containers labeled for `project` along with their bootstrap owner label.
    fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>>;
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
    /// Validate the committed generational PKI bundle inside an existing workload PKI volume
    /// without ever emitting private key material outside the probe container.
    fn verify_workload_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        expected_ca_pin: &[u8; 32],
        expected_role: PeerRole,
        expected_node_id: &str,
    ) -> Result<PkiVerification>;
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
