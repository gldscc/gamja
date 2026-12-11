//! Declarative Compose topology specification for `gamja up` / `gamja down` / `gamja status`.
//!
//! Wraps the canonical `deploy/docker/compose*.yaml` definitions without introducing a
//! second deployment manifest.

use contracts::controller::PeerRole;
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) const DEFAULT_PROJECT_NAME: &str = "gamja-msa";
pub(crate) const CONTROLLER_PKI_DIR_IN_CONTAINER: &str = "/var/lib/gamja/controller/pki";
pub(crate) const JOIN_TOKEN_TTL_SECS: u64 = 900;
pub(crate) const JOIN_TOKEN_MAX_USES: u32 = 1;

const SINGLE_CONTROLLER_SEEDS: &str = "https://gamja-controller:7443";
const HA_CONTROLLER_SEEDS: &str = "https://gamja-controller-1:7443,https://gamja-controller-2:7443,https://gamja-controller-3:7443";

/// Supported local Compose deployment profiles matching `deploy/docker/compose*.yaml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackProfile {
    #[default]
    Default,
    Ha,
    Direct,
    Autopilot,
}

impl StackProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "ha" => Ok(Self::Ha),
            "direct" => Ok(Self::Direct),
            "autopilot" => Ok(Self::Autopilot),
            _ => Err(Error::InvalidArgument(
                "invalid --profile (expected default, ha, direct, or autopilot)".into(),
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ha => "ha",
            Self::Direct => "direct",
            Self::Autopilot => "autopilot",
        }
    }

    pub const fn compose_files(self) -> &'static [&'static str] {
        match self {
            Self::Default => &["compose.yaml"],
            Self::Ha => &["compose.yaml", "compose.ha.yaml"],
            Self::Direct => &["compose.yaml", "compose.direct.yaml"],
            Self::Autopilot => &["compose.yaml", "compose.autopilot.yaml"],
        }
    }

    pub const fn has_controller(self) -> bool {
        !matches!(self, Self::Direct)
    }

    pub const fn controller_services(self) -> &'static [&'static str] {
        match self {
            Self::Default | Self::Autopilot => &["gamja-controller"],
            Self::Ha => &[
                "gamja-controller-1",
                "gamja-controller-2",
                "gamja-controller-3",
            ],
            Self::Direct => &[],
        }
    }

    pub const fn controller_exec_service(self) -> Option<&'static str> {
        match self {
            Self::Default | Self::Autopilot => Some("gamja-controller"),
            Self::Ha => Some("gamja-controller-1"),
            Self::Direct => None,
        }
    }

    pub const fn controller_seeds(self) -> Option<&'static str> {
        match self {
            Self::Default | Self::Autopilot => Some(SINGLE_CONTROLLER_SEEDS),
            Self::Ha => Some(HA_CONTROLLER_SEEDS),
            Self::Direct => None,
        }
    }

    pub const fn init_targets(self) -> &'static [InitSpec] {
        match self {
            Self::Default | Self::Autopilot => &[
                InitSpec {
                    service: "init-storage",
                    volume: "agent-data",
                },
                InitSpec {
                    service: "init-controller",
                    volume: "controller-state",
                },
            ],
            Self::Ha => &[
                InitSpec {
                    service: "init-ha-controllers",
                    volume: "controller-state-1",
                },
                InitSpec {
                    service: "init-ha-storage-1",
                    volume: "agent-data-1",
                },
                InitSpec {
                    service: "init-ha-storage-2",
                    volume: "agent-data-2",
                },
                InitSpec {
                    service: "init-ha-storage-3",
                    volume: "agent-data-3",
                },
            ],
            Self::Direct => &[InitSpec {
                service: "init-storage",
                volume: "agent-data",
            }],
        }
    }

    /// Base non-controller services started by this profile (excluding `--with` extras).
    pub fn base_workloads(self) -> Vec<ServiceSpec> {
        let mut out = Vec::with_capacity(9);
        match self {
            Self::Ha => {
                out.push(ServiceSpec::new(
                    "gamja-agent-1",
                    PeerRole::Agent,
                    "gamja-agent-1",
                    "agent-pki-1",
                    true,
                ));
                out.push(ServiceSpec::new(
                    "gamja-agent-2",
                    PeerRole::Agent,
                    "gamja-agent-2",
                    "agent-pki-2",
                    true,
                ));
                out.push(ServiceSpec::new(
                    "gamja-agent-3",
                    PeerRole::Agent,
                    "gamja-agent-3",
                    "agent-pki-3",
                    true,
                ));
            }
            Self::Default | Self::Direct | Self::Autopilot => {
                out.push(ServiceSpec::new(
                    "gamja-agent",
                    PeerRole::Agent,
                    "gamja-agent-1",
                    "agent-pki",
                    true,
                ));
            }
        }
        out.extend_from_slice(&[
            ServiceSpec::new(
                "gamja-console-user",
                PeerRole::Console,
                "gamja-console-user-1",
                "console-user-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-console-admin",
                PeerRole::Console,
                "gamja-console-admin-1",
                "console-admin-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-gw-s3",
                PeerRole::GatewayS3,
                "gamja-gw-s3-1",
                "gw-s3-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-edge-data",
                PeerRole::Edge,
                "gamja-edge-data-1",
                "edge-data-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-edge-control",
                PeerRole::Edge,
                "gamja-edge-control-1",
                "edge-control-pki",
                false,
            ),
        ]);
        if self == Self::Autopilot {
            out.push(ServiceSpec::new(
                "gamja-autopilot",
                PeerRole::Autopilot,
                "gamja-autopilot-1",
                "autopilot-pki",
                false,
            ));
        }
        out
    }
}

/// Optional Compose gateway/service profiles enabled via `--with`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OptionalService {
    Nfs,
    Registry,
    Webdav,
    Table,
    Sqs,
    Function,
    Rdb,
    IdVault,
    Kvstore,
}

impl OptionalService {
    pub const ALL: &'static [Self] = &[
        Self::Nfs,
        Self::Registry,
        Self::Webdav,
        Self::Table,
        Self::Sqs,
        Self::Function,
        Self::Rdb,
        Self::IdVault,
        Self::Kvstore,
    ];

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nfs" => Ok(Self::Nfs),
            "registry" => Ok(Self::Registry),
            "webdav" => Ok(Self::Webdav),
            "table" => Ok(Self::Table),
            "sqs" => Ok(Self::Sqs),
            "function" => Ok(Self::Function),
            "rdb" => Ok(Self::Rdb),
            "id-vault" | "id" | "vault" => Ok(Self::IdVault),
            "kvstore" => Ok(Self::Kvstore),
            other => Err(Error::InvalidArgument(
                format!(
                    "unknown --with service `{other}` (expected one of: nfs, registry, webdav, table, sqs, function, rdb, id-vault, kvstore)"
                )
                .into(),
            )),
        }
    }

    pub const fn compose_profile(self) -> &'static str {
        match self {
            Self::Nfs => "nfs",
            Self::Registry => "registry",
            Self::Webdav => "webdav",
            Self::Table => "table",
            Self::Sqs => "sqs",
            Self::Function => "function",
            Self::Rdb => "rdb",
            Self::IdVault => "id-vault",
            Self::Kvstore => "kvstore",
        }
    }

    pub const fn service_spec(self) -> ServiceSpec {
        match self {
            Self::Nfs => ServiceSpec::new(
                "gamja-gw-nfs",
                PeerRole::GatewayNfs,
                "gamja-gw-nfs-1",
                "gw-nfs-pki",
                true,
            ),
            Self::Registry => ServiceSpec::new(
                "gamja-gw-registry",
                PeerRole::GatewayRegistry,
                "gamja-gw-registry-1",
                "gw-registry-pki",
                false,
            ),
            Self::Webdav => ServiceSpec::new(
                "gamja-gw-webdav",
                PeerRole::GatewayWebdav,
                "gamja-gw-webdav-1",
                "gw-webdav-pki",
                false,
            ),
            Self::Table => ServiceSpec::new(
                "gamja-gw-table",
                PeerRole::GatewayTable,
                "gamja-gw-table-1",
                "gw-table-pki",
                false,
            ),
            Self::Sqs => ServiceSpec::new(
                "gamja-gw-sqs",
                PeerRole::GatewaySqs,
                "gamja-gw-sqs-1",
                "gw-sqs-pki",
                false,
            ),
            Self::Function => ServiceSpec::new(
                "gamja-gw-function",
                PeerRole::GatewayFunction,
                "gamja-gw-function-1",
                "gw-function-pki",
                false,
            ),
            Self::Rdb => ServiceSpec::new(
                "gamja-gw-rdb",
                PeerRole::GatewayRdb,
                "gamja-gw-rdb-1",
                "gw-rdb-pki",
                false,
            ),
            Self::IdVault => ServiceSpec::new(
                "gamja-id",
                PeerRole::IdVault,
                "gamja-id-vault-1",
                "id-vault-pki",
                false,
            ),
            Self::Kvstore => ServiceSpec::new(
                "gamja-gw-kvstore",
                PeerRole::GatewayKvstore,
                "gamja-gw-kvstore-1",
                "gw-kvstore-pki",
                false,
            ),
        }
    }
}

/// One-off Compose initializer service and the named volume it initializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitSpec {
    pub service: &'static str,
    pub volume: &'static str,
}

/// Metadata for a single enrollable Compose service.
///
/// The `.env` variable name for each service's join token is read directly from
/// `deploy/docker/compose*.yaml` (`GAMJA_JOIN_TOKEN: ${<VAR>:-}`) via
/// [`resolve_service_token_env_keys`] so Compose remains the single source of truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub service: &'static str,
    pub role: PeerRole,
    pub node_id: &'static str,
    pub pki_volume: &'static str,
    pub direct_uses_root_tls: bool,
}

impl ServiceSpec {
    pub const fn new(
        service: &'static str,
        role: PeerRole,
        node_id: &'static str,
        pki_volume: &'static str,
        direct_uses_root_tls: bool,
    ) -> Self {
        Self {
            service,
            role,
            node_id,
            pki_volume,
            direct_uses_root_tls,
        }
    }
}

/// Read each service's `GAMJA_JOIN_TOKEN: ${<ENV_KEY>:-}` variable name directly from the
/// active `deploy/docker/compose*.yaml` files (SSOT).
pub fn resolve_service_token_env_keys(
    compose_dir: &Path,
    profile: StackProfile,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut keys = std::collections::BTreeMap::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        extract_join_token_env_keys(&raw, &mut keys);
    }
    Ok(keys)
}

fn extract_join_token_env_keys(yaml: &str, out: &mut std::collections::BTreeMap<String, String>) {
    let mut in_services = false;
    let mut current_service: Option<&str> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_services = trimmed == "services:";
            current_service = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if let Some(after_two) = line.strip_prefix("  ")
            && !after_two.starts_with(' ')
            && let Some(svc) = after_two.trim_end().strip_suffix(':')
        {
            current_service = Some(svc);
            continue;
        }
        if let Some(svc) = current_service
            && let Some(rest) = trimmed.strip_prefix("GAMJA_JOIN_TOKEN:")
            && let Some(var) = extract_compose_env_var(rest.trim())
        {
            out.insert(svc.to_owned(), var.to_owned());
        }
    }
}

fn extract_compose_env_var(expr: &str) -> Option<&str> {
    let inner = expr
        .trim_matches('"')
        .trim_matches('\'')
        .strip_prefix("${")?
        .strip_suffix('}')?;
    let name = inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map_or(inner, |(k, _)| k)
        .trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(name)
}

/// Compute all non-controller workloads enabled for `(profile, with)`.
pub fn enabled_workloads(profile: StackProfile, with: &[OptionalService]) -> Vec<ServiceSpec> {
    let mut services = profile.base_workloads();
    for &extra in with {
        services.push(extra.service_spec());
    }
    services
}

/// Verify that every `--with` service is actually defined in `<compose_dir>/compose.yaml`.
///
/// Specifically allows `--with kvstore` to work automatically once #701 adds
/// `gamja-gw-kvstore` to `deploy/docker/compose.yaml`, while failing with a clear message until
/// then.
pub fn validate_with_services(compose_dir: &Path, with: &[OptionalService]) -> Result<()> {
    if with.is_empty() {
        return Ok(());
    }
    let compose_path = compose_dir.join("compose.yaml");
    let raw = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES)?;
    for &extra in with {
        let svc = extra.service_spec().service;
        if !compose_yaml_defines_service(&raw, svc) {
            if extra == OptionalService::Kvstore {
                return Err(Error::InvalidArgument(
                    "optional service `kvstore` (gamja-gw-kvstore) is not yet defined in deploy/docker/compose.yaml (tracked by #701); remove `kvstore` from --with until #701 lands".into(),
                ));
            }
            return Err(Error::InvalidArgument(
                format!(
                    "optional service `{}` ({svc}) is not defined in {}",
                    extra.compose_profile(),
                    compose_path.display()
                )
                .into(),
            ));
        }
    }
    Ok(())
}

/// Return true if `compose.yaml` defines `service` under its top-level `services:` mapping.
pub fn compose_yaml_defines_service(yaml: &str, service: &str) -> bool {
    let mut in_services = false;
    let target = format!("{service}:");
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_services = trimmed == "services:";
            continue;
        }
        if in_services
            && let Some(after_indent) = line.strip_prefix("  ")
            && !after_indent.starts_with(' ')
            && after_indent.trim_end() == target
        {
            return true;
        }
    }
    false
}

/// Parse the top-level `name:` field from `compose.yaml`, falling back to `gamja-msa`.
pub fn compose_project_name(compose_dir: &Path) -> String {
    let compose_path = compose_dir.join("compose.yaml");
    let Ok(raw) = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES) else {
        return DEFAULT_PROJECT_NAME.to_owned();
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("name:") {
            let name = rest.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return name.to_owned();
            }
        }
    }
    DEFAULT_PROJECT_NAME.to_owned()
}

/// Locate the `deploy/docker` directory containing `compose.yaml`.
pub fn discover_compose_dir(explicit: Option<&Path>, saved: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return validate_compose_dir(dir);
    }
    if let Ok(env_dir) = std::env::var("GAMJA_COMPOSE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return validate_compose_dir(Path::new(trimmed));
        }
    }
    if let Some(dir) = saved
        && dir.join("compose.yaml").is_file()
    {
        return Ok(dir.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = search_ancestors_for_compose(&cwd)
    {
        return Ok(found);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && let Some(found) = search_ancestors_for_compose(parent)
    {
        return Ok(found);
    }
    Err(Error::InvalidArgument(
        "could not locate deploy/docker/compose.yaml (run inside the gamja repository or pass --compose-dir <dir>)"
            .into(),
    ))
}

fn validate_compose_dir(dir: &Path) -> Result<PathBuf> {
    let compose = dir.join("compose.yaml");
    if !compose.is_file() {
        return Err(Error::InvalidArgument(
            format!("compose directory missing compose.yaml: {}", dir.display()).into(),
        ));
    }
    Ok(dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()))
}

fn search_ancestors_for_compose(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("compose.yaml").is_file() && ancestor.join(".env.example").is_file() {
            return Some(
                ancestor
                    .canonicalize()
                    .unwrap_or_else(|_| ancestor.to_path_buf()),
            );
        }
        let nested = ancestor.join("deploy/docker");
        if nested.join("compose.yaml").is_file() {
            return Some(nested.canonicalize().unwrap_or(nested));
        }
    }
    None
}
