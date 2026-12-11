//! State directory, `.env` (`0600`), bootstrap credentials, `.gitignore`, and token redaction
//! for `gamja up` / `gamja down` / `gamja status`.

use super::spec::{OptionalService, ServiceSpec, StackProfile};
use contracts::{controller::PeerRole, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    env, fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const ENV_FILE_NAME: &str = ".env";
pub(crate) const STATE_FILE_NAME: &str = "state.json";
const SECRETS_DIR_NAME: &str = "secrets";
const ADMIN_PASSWORD_FILE_NAME: &str = "admin-password";
const DIRECT_TLS_DIR_NAME: &str = "direct-tls";
const GITIGNORE_FILE_NAME: &str = ".gitignore";

const ENV_FILE_MODE: u32 = 0o600;
const ADMIN_PASSWORD_MODE: u32 = 0o444;
const DIRECT_TLS_FILE_MODE: u32 = 0o444;
const GITIGNORE_MODE: u32 = 0o644;

/// Non-secret metadata persisted at `<state-dir>/state.json` (`0600`) so subsequent
/// `gamja up`, `gamja status`, and `gamja down` runs target the exact same Compose stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackState {
    pub profile: StackProfile,
    #[serde(default)]
    pub with: Vec<OptionalService>,
    pub compose_dir: PathBuf,
    pub project: String,
}

impl StackState {
    pub fn load(state_dir: &Path) -> Result<Option<Self>> {
        let path = state_dir.join(STATE_FILE_NAME);
        let raw = match model::fs::read_text(&path, MAX_CONFIG_BYTES) {
            Ok(raw) => raw,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let parsed = serde_json::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid local stack state.json", e))?;
        Ok(Some(parsed))
    }

    pub fn save(&self, state_dir: &Path) -> Result<()> {
        ensure_private_dir(state_dir)?;
        let encoded = serde_json::to_string_pretty(self).map_err(Error::backend)?;
        model::fs::atomic_write(
            &state_dir.join(STATE_FILE_NAME),
            encoded.as_bytes(),
            Some(ENV_FILE_MODE),
        )
    }
}

/// Public endpoints and credential file location printed after `gamja up` / `gamja status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StackEndpoints {
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_login_user: String,
    pub admin_password_file: PathBuf,
}

/// Line-preserving `.env` document so user edits and comments survive token updates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvFile {
    lines: Vec<String>,
}

impl EnvFile {
    pub fn parse(raw: &str) -> Self {
        let lines = raw.lines().map(str::to_owned).collect();
        Self { lines }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        match model::fs::read_text(path, MAX_CONFIG_BYTES) {
            Ok(raw) => Ok(Some(Self::parse(&raw))),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        for line in self.lines.iter().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == key
            {
                return Some(v.trim());
            }
        }
        None
    }

    /// Update `key=value` in place if present, or append it if absent. Returns true if changed.
    pub fn set(&mut self, key: &str, value: &str) -> bool {
        let rendered = format!("{key}={value}");
        for line in &mut self.lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, _)) = trimmed.split_once('=')
                && k.trim() == key
            {
                if line == &rendered {
                    return false;
                }
                *line = rendered;
                return true;
            }
        }
        self.lines.push(rendered);
        true
    }

    pub fn render(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    /// Persist atomically with Unix mode `0600`.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let body = Zeroizing::new(self.render());
        model::fs::atomic_write(path, body.as_bytes(), Some(ENV_FILE_MODE))
    }
}

/// Resolve the default state directory when `--dir` is not supplied.
pub fn default_state_dir() -> PathBuf {
    if let Ok(explicit) = env::var("GAMJA_UP_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("gamja/up");
        }
    }
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".local/state/gamja/up");
        }
    }
    PathBuf::from(".gamja/up")
}

/// Return true if `<state-dir>` already holds a local stack `.env` or `state.json`.
pub fn has_local_state_dir(state_dir: &Path) -> bool {
    state_dir.join(STATE_FILE_NAME).is_file() || state_dir.join(ENV_FILE_NAME).is_file()
}

/// Ensure `<state-dir>`, `secrets/admin-password`, `.env` (`0600`), direct TLS (when
/// `--profile direct`), and `.gitignore` (when inside a git work tree) are initialized.
///
/// Reuses any existing `.env` and `secrets/admin-password` verbatim on later runs.
pub fn prepare_state_env(
    state_dir: &Path,
    compose_dir: &Path,
    profile: StackProfile,
    with: &[OptionalService],
    workloads: &[ServiceSpec],
) -> Result<(EnvFile, PathBuf, PathBuf)> {
    ensure_private_dir(state_dir)?;
    let abs_state_dir = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.to_path_buf());
    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let admin_pw_path = ensure_admin_password(&abs_state_dir)?;

    let (mut env_file, mut dirty) = match EnvFile::load(&env_path)? {
        Some(existing) => (existing, false),
        None => {
            let example_path = compose_dir.join(".env.example");
            let template = match model::fs::read_text(&example_path, MAX_CONFIG_BYTES) {
                Ok(raw) => EnvFile::parse(&raw),
                Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    EnvFile::default()
                }
                Err(err) => return Err(err),
            };
            (template, true)
        }
    };

    if env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .is_none_or(|v| v.is_empty() || v == "./secrets/admin-password")
    {
        dirty |= env_file.set(
            "GAMJA_BOOTSTRAP_PASSWORD_FILE",
            &admin_pw_path.to_string_lossy(),
        );
    }

    if with.contains(&OptionalService::IdVault)
        && env_file
            .get("GAMJA_ID_VAULT_UNSEAL_KEY")
            .is_none_or(str::is_empty)
    {
        let key = generate_secret_hex_32()?;
        dirty |= env_file.set("GAMJA_ID_VAULT_UNSEAL_KEY", &key);
    }

    if profile == StackProfile::Direct {
        let direct_tls_dir = ensure_direct_tls_material(&abs_state_dir, workloads)?;
        if env_file
            .get("GAMJA_DIRECT_TLS_DIR")
            .is_none_or(|v| v.is_empty() || v == "./secrets/direct-tls")
        {
            dirty |= env_file.set("GAMJA_DIRECT_TLS_DIR", &direct_tls_dir.to_string_lossy());
        }
    }

    if dirty || !env_path.is_file() {
        env_file.write_atomic(&env_path)?;
    } else {
        enforce_mode(&env_path, ENV_FILE_MODE)?;
    }

    ensure_gitignore_if_in_git_repo(&abs_state_dir)?;

    let resolved_pw_path = env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(admin_pw_path);

    Ok((env_file, env_path, resolved_pw_path))
}

/// Derive the printed User Console URL, Admin Console URL, S3 endpoint, and admin password path
/// from `.env` (never reading or exposing the secret password content).
pub fn derive_endpoints(env_file: &EnvFile, admin_password_file: &Path) -> StackEndpoints {
    let public_host = env_file
        .get("GAMJA_PUBLIC_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or("localhost");
    let https_port = env_file
        .get("GAMJA_HTTPS_PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or("443");
    let configured_public_origin = env_file
        .get("GAMJA_PUBLIC_ORIGIN")
        .filter(|v| !v.is_empty());

    let s3_endpoint = match configured_public_origin {
        Some(origin) if https_port == "443" || origin_has_explicit_port(origin) => {
            origin.trim_end_matches('/').to_owned()
        }
        _ => format_https_origin(public_host, https_port),
    };

    let admin_host = env_file
        .get("GAMJA_ADMIN_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or("admin.localhost");
    let admin_port = env_file
        .get("GAMJA_EDGE_CONTROL_HTTPS_PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or("8445");
    let admin_origin = env_file
        .get("GAMJA_ADMIN_ORIGIN")
        .filter(|v| !v.is_empty())
        .map(|v| v.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format_https_origin(admin_host, admin_port));

    StackEndpoints {
        user_console_url: format!("{s3_endpoint}/console/"),
        admin_console_url: format!("{admin_origin}/console/"),
        s3_endpoint,
        admin_login_user: "admin".to_owned(),
        admin_password_file: admin_password_file.to_path_buf(),
    }
}

/// Remove `.env`, `secrets/`, and `state.json` from `<state-dir>` when `--purge` is given.
pub fn purge_state_dir(state_dir: &Path) -> Result<bool> {
    let mut removed_any = false;
    for name in [ENV_FILE_NAME, STATE_FILE_NAME] {
        let path = state_dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => removed_any = true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    let secrets = state_dir.join(SECRETS_DIR_NAME);
    match fs::remove_dir_all(&secrets) {
        Ok(()) => removed_any = true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(removed_any)
}

/// Redact any `gjt1.<...>` join token occurrences so secrets never leak to stdout/stderr/logs.
pub fn redact_join_tokens(input: &str) -> String {
    const PREFIX: &str = "gjt1.";
    if !input.contains(PREFIX) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(&rest[..idx]);
        out.push_str("<redacted-join-token>");
        let after = &rest[idx + PREFIX.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            .count();
        rest = &after[token_len..];
    }
    out.push_str(rest);
    out
}

/// Return true if `dir` sits inside a Git work tree (an ancestor contains a `.git` entry).
pub fn is_inside_git_work_tree(dir: &Path) -> bool {
    let start = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    start.ancestors().any(|anc| anc.join(".git").exists())
}

fn ensure_gitignore_if_in_git_repo(state_dir: &Path) -> Result<()> {
    if !is_inside_git_work_tree(state_dir) {
        return Ok(());
    }
    let path = state_dir.join(GITIGNORE_FILE_NAME);
    let existing = match model::fs::read_text(&path, MAX_CONFIG_BYTES) {
        Ok(raw) => raw,
        Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let present: BTreeSet<&str> = existing.lines().map(str::trim).collect();
    let required = [".env", "secrets/"];
    let missing: Vec<&str> = required
        .into_iter()
        .filter(|entry| {
            !present.contains(*entry) && !present.contains(format!("/{entry}").as_str())
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    model::fs::atomic_write(&path, updated.as_bytes(), Some(GITIGNORE_MODE))
}

fn ensure_admin_password(state_dir: &Path) -> Result<PathBuf> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    ensure_private_dir(&secrets_dir)?;
    let pw_path = secrets_dir.join(ADMIN_PASSWORD_FILE_NAME);
    if !pw_path.is_file() {
        let password = generate_secret_hex_32()?;
        model::fs::atomic_write(&pw_path, password.as_bytes(), Some(ADMIN_PASSWORD_MODE))?;
    }
    Ok(pw_path)
}

/// Generate 32 bytes (256 bits) of OS CSPRNG entropy encoded as 64 lowercase hex characters.
fn generate_secret_hex_32() -> Result<Zeroizing<String>> {
    let token = pki::JoinToken::generate([1u8; 32])?;
    let mut raw = Zeroizing::new([0u8; 32]);
    raw[..16].copy_from_slice(&token.token_id);
    raw[16..].copy_from_slice(&token.secret);
    Ok(Zeroizing::new(model::hex::encode(&*raw)))
}

fn ensure_direct_tls_material(state_dir: &Path, workloads: &[ServiceSpec]) -> Result<PathBuf> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    ensure_private_dir(&secrets_dir)?;
    let tls_root = secrets_dir.join(DIRECT_TLS_DIR_NAME);
    if tls_root.join("ca.crt").is_file() && tls_root.join("tls.crt").is_file() {
        return Ok(tls_root);
    }
    fs::create_dir_all(&tls_root)?;
    let now = model::time::now_secs();
    let (ca_mat, ca_auth) = CaAuthority::generate("gamja-direct-local", now)?;
    let mut serial: u64 = 2;

    // Root directory holds the gamja-agent leaf (and is shared by gamja-gw-nfs in compose.direct.yaml).
    let agent_ips = vec![
        IpAddr::V4(Ipv4Addr::new(172, 30, 95, 10)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    let agent_dns = vec![
        "gamja-agent".to_owned(),
        "gamja-agent-1".to_owned(),
        "localhost".to_owned(),
    ];
    write_direct_leaf(
        &tls_root,
        &ca_auth,
        &ca_mat.cert_pem,
        &DirectLeafParams {
            serial,
            role: PeerRole::Agent,
            node_id: "gamja-agent-1",
            dns_names: &agent_dns,
            ip_addrs: &agent_ips,
            now,
        },
    )?;
    serial += 1;

    for svc in workloads {
        if svc.direct_uses_root_tls {
            continue;
        }
        let svc_dir = tls_root.join(svc.service);
        fs::create_dir_all(&svc_dir)?;
        let dns = vec![svc.service.to_owned(), "localhost".to_owned()];
        write_direct_leaf(
            &svc_dir,
            &ca_auth,
            &ca_mat.cert_pem,
            &DirectLeafParams {
                serial,
                role: svc.role,
                node_id: svc.node_id,
                dns_names: &dns,
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                now,
            },
        )?;
        serial += 1;
    }

    Ok(tls_root)
}

struct DirectLeafParams<'a> {
    serial: u64,
    role: PeerRole,
    node_id: &'a str,
    dns_names: &'a [String],
    ip_addrs: &'a [IpAddr],
    now: u64,
}

fn write_direct_leaf(
    dir: &Path,
    ca: &CaAuthority,
    ca_pem: &str,
    params: &DirectLeafParams<'_>,
) -> Result<()> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: params.serial,
        role: params.role,
        node_id: params.node_id,
        dns_names: params.dns_names,
        ip_addrs: params.ip_addrs,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: params.now,
    })?;
    model::fs::atomic_write(
        &dir.join("ca.crt"),
        ca_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    model::fs::atomic_write(
        &dir.join("tls.crt"),
        leaf.cert_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    model::fs::atomic_write(
        &dir.join("tls.key"),
        kp.key_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    enforce_mode(dir, 0o700)
}

fn enforce_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn format_https_origin(host: &str, port: &str) -> String {
    if port == "443" {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

fn origin_has_explicit_port(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = rest.split('/').next().unwrap_or("");
    authority.contains(':')
}
