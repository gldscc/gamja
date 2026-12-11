//! State directory, `.env` (`0600`), bootstrap credentials, `.gitignore`, and token redaction
//! for `gamja up` / `gamja down` / `gamja status`.

use super::{
    direct_tls::{DIRECT_CA_SEED_FILE_NAME, DIRECT_TLS_DIR_NAME, reconcile_direct_tls_material},
    spec::{
        OptionalService, ServiceSpec, StackProfile, all_direct_leaf_service_names,
        resolve_service_node_ids,
    },
};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const ENV_FILE_NAME: &str = ".env";
pub(crate) const STATE_FILE_NAME: &str = "state.json";
pub(crate) const SECRETS_DIR_NAME: &str = "secrets";
const ADMIN_PASSWORD_FILE_NAME: &str = "admin-password";
const GITIGNORE_FILE_NAME: &str = ".gitignore";

pub(crate) const ENV_FILE_MODE: u32 = 0o600;
const ADMIN_PASSWORD_MODE: u32 = 0o444;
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

/// Prepared state-directory materials returned by [`prepare_state_env`].
pub struct PreparedStateEnv {
    pub env_file: EnvFile,
    pub env_path: PathBuf,
    pub admin_pw_path: PathBuf,
    pub effective_node_ids: BTreeMap<String, String>,
}

/// Ensure `<state-dir>`, `secrets/admin-password`, `.env` (`0600`), direct TLS (when
/// `--profile direct`), and `.gitignore` (when inside a git work tree) are initialized.
///
/// Validates effective `GAMJA_NODE_ID` values and any existing direct-mode certificate tree before
/// mutating `.env` or creating credentials on disk. Reuses existing `.env` and
/// `secrets/admin-password` verbatim on later runs.
pub fn prepare_state_env(
    state_dir: &Path,
    compose_dir: &Path,
    profile: StackProfile,
    with: &[OptionalService],
    workloads: &[ServiceSpec],
) -> Result<PreparedStateEnv> {
    let abs_state_dir = absolutize_path(state_dir);
    let env_path = abs_state_dir.join(ENV_FILE_NAME);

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

    // Validate effective per-service GAMJA_NODE_ID values against Compose definitions before
    // writing any state or credentials.
    let effective_node_ids = resolve_service_node_ids(compose_dir, profile, workloads, &env_file)?;

    // Validate or reconcile the full direct-mode certificate tree BEFORE mutating `.env` or
    // creating any new credentials so invalid/incomplete cert trees fail cleanly.
    let managed_direct_tls_dir = if profile == StackProfile::Direct {
        Some(reconcile_direct_tls_material(
            &abs_state_dir,
            compose_dir,
            &env_file,
            workloads,
            &effective_node_ids,
        )?)
    } else {
        None
    };

    ensure_private_dir(&abs_state_dir)?;
    let abs_state_dir = absolutize_path(&abs_state_dir);
    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let admin_pw_path = ensure_admin_password(&abs_state_dir)?;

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

    if let Some(direct_tls_dir) = managed_direct_tls_dir
        && env_file
            .get("GAMJA_DIRECT_TLS_DIR")
            .is_none_or(|v| v.is_empty() || v == "./secrets/direct-tls")
    {
        let abs_tls_dir = absolutize_path(&direct_tls_dir);
        dirty |= env_file.set("GAMJA_DIRECT_TLS_DIR", &abs_tls_dir.to_string_lossy());
    }

    if dirty || !env_path.is_file() {
        env_file.write_atomic(&env_path)?;
    } else {
        enforce_mode(&env_path, ENV_FILE_MODE)?;
    }

    ensure_gitignore_if_in_git_repo(&abs_state_dir)?;

    let resolved_pw_path = resolve_admin_password_path(&env_file, compose_dir, &admin_pw_path);

    Ok(PreparedStateEnv {
        env_file,
        env_path,
        admin_pw_path: resolved_pw_path,
        effective_node_ids,
    })
}

/// Resolve `GAMJA_BOOTSTRAP_PASSWORD_FILE` consistently with Docker Compose (relative paths are
/// resolved against `compose_dir`).
pub fn resolve_admin_password_path(
    env_file: &EnvFile,
    compose_dir: &Path,
    default_pw_path: &Path,
) -> PathBuf {
    match env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .filter(|v| !v.is_empty())
    {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else {
                compose_dir.join(p)
            }
        }
        None => default_pw_path.to_path_buf(),
    }
}

/// Return true if purging `.env` while retaining Docker volumes would destroy recovery material
/// needed to unseal an `id-vault` volume.
pub fn has_id_vault_recovery_risk(
    saved: &StackState,
    env_file: &EnvFile,
    existing_volumes: &BTreeMap<String, String>,
) -> bool {
    saved.with.contains(&OptionalService::IdVault)
        || env_file
            .get("GAMJA_ID_VAULT_UNSEAL_KEY")
            .is_some_and(|v| !v.is_empty())
        || existing_volumes.contains_key("id-vault-data")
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

/// Remove only bootstrap-owned files from `<state-dir>` when `--purge` is given.
///
/// User-created files inside `secrets/` or `secrets/direct-tls/` are preserved; empty directories
/// are removed tidily after deleting bootstrap-owned files.
pub fn purge_state_dir(state_dir: &Path) -> Result<bool> {
    let mut removed_any = false;
    for name in [ENV_FILE_NAME, STATE_FILE_NAME] {
        removed_any |= remove_file_if_exists(&state_dir.join(name))?;
    }
    let secrets = state_dir.join(SECRETS_DIR_NAME);
    removed_any |= remove_file_if_exists(&secrets.join(ADMIN_PASSWORD_FILE_NAME))?;
    removed_any |= remove_file_if_exists(&secrets.join(DIRECT_CA_SEED_FILE_NAME))?;

    let direct_tls = secrets.join(DIRECT_TLS_DIR_NAME);
    for leaf_name in ["ca.crt", "tls.crt", "tls.key"] {
        removed_any |= remove_file_if_exists(&direct_tls.join(leaf_name))?;
    }
    for svc in all_direct_leaf_service_names() {
        let svc_dir = direct_tls.join(svc);
        for leaf_name in ["ca.crt", "tls.crt", "tls.key"] {
            removed_any |= remove_file_if_exists(&svc_dir.join(leaf_name))?;
        }
        remove_dir_if_empty(&svc_dir)?;
    }
    remove_dir_if_empty(&direct_tls)?;
    remove_dir_if_empty(&secrets)?;
    Ok(removed_any)
}

fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn remove_dir_if_empty(dir: &Path) -> Result<()> {
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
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

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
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

fn absolutize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn origin_has_explicit_port(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = rest.split('/').next().unwrap_or("");
    authority.contains(':')
}
