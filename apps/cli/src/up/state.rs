//! State directory, `.env` (`0600`), bootstrap credentials, ownership tracking, `.gitignore`,
//! Compose-compatible dotenv resolution, and secret redaction for `gamja up` / `down` / `status`.

use super::{
    direct_tls::{ReconciledDirectTls, reconcile_direct_tls_material},
    spec::{OptionalService, ServiceSpec, StackProfile, resolve_service_node_ids},
};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const ENV_FILE_NAME: &str = ".env";
pub(crate) const STATE_FILE_NAME: &str = "state.json";
pub(crate) const OWNER_OVERRIDE_FILE_NAME: &str = "compose.owner.yaml";
pub(crate) const SECRETS_DIR_NAME: &str = "secrets";
const ADMIN_PASSWORD_FILE_NAME: &str = "admin-password";
const GITIGNORE_FILE_NAME: &str = ".gitignore";

pub(crate) const ENV_FILE_MODE: u32 = 0o600;
const ADMIN_PASSWORD_MODE: u32 = 0o444;
const GITIGNORE_MODE: u32 = 0o644;

/// Non-secret metadata persisted at `<state-dir>/state.json` (`0600`) so subsequent
/// `gamja up`, `gamja status`, and `gamja down` runs target and verify ownership of the exact
/// same Compose stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackState {
    pub owner_id: String,
    pub profile: StackProfile,
    #[serde(default)]
    pub with: Vec<OptionalService>,
    pub compose_dir: PathBuf,
    pub project: String,
    /// Relative paths inside `<state-dir>` generated and owned by bootstrap (eligible for `--purge`).
    #[serde(default)]
    pub owned_files: BTreeSet<String>,
}

impl StackState {
    pub fn load(state_dir: &Path) -> Result<Option<Self>> {
        let path = state_dir.join(STATE_FILE_NAME);
        let raw = match model::fs::read_text(&path, MAX_CONFIG_BYTES) {
            Ok(raw) => raw,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid local stack state.json", e))?;
        if parsed.owner_id.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "invalid local stack state.json: missing owner_id".into(),
            ));
        }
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

/// Generate a fresh 128-bit lowercase hex bootstrap ownership ID.
pub(crate) fn generate_owner_id() -> Result<String> {
    let raw = generate_secret_hex_32()?;
    Ok(raw[..32].to_owned())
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

/// Line-preserving `.env` document with Compose-compatible value parsing & interpolation.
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

    /// Resolve all key/value assignments in order using Docker Compose dotenv semantics:
    /// - optional `export ` prefix
    /// - single-quoted literals (`'...'`, no escapes, no interpolation)
    /// - double-quoted strings (`"..."`, standard escapes + `${VAR}` / `$VAR` interpolation)
    /// - unquoted values (strips whitespace-preceded `# comment`, interpolates `${VAR}` / `$VAR`)
    /// - rejects unterminated quotes and unsupported command substitution (`$(...)` / backticks)
    pub fn resolve_all(&self) -> Result<BTreeMap<String, String>> {
        let mut resolved = BTreeMap::new();
        for (idx, line) in self.lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let body = trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .trim_start();
            let Some((raw_key, raw_val)) = body.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if key.is_empty() {
                return Err(Error::InvalidArgument(
                    format!("invalid `.env` line {line_no}: empty variable name").into(),
                ));
            }
            let val = parse_dotenv_value(raw_val.trim_start(), &resolved, line_no)?;
            resolved.insert(key.to_owned(), val);
        }
        Ok(resolved)
    }

    /// Return the resolved value of `key` under Compose-compatible dotenv semantics.
    pub fn get(&self, key: &str) -> Option<String> {
        self.resolve_all().ok()?.remove(key)
    }

    /// Update `key=value` in place if present, or append it if absent. Returns true if changed.
    pub fn set(&mut self, key: &str, value: &str) -> bool {
        let rendered = format!("{key}={value}");
        for line in &mut self.lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let body = trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .trim_start();
            if let Some((k, _)) = body.split_once('=')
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

fn parse_dotenv_value(raw: &str, env: &BTreeMap<String, String>, line_no: usize) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        // Single-quoted literal: no escape expansion, no variable interpolation.
        let Some(end) = rest.find('\'') else {
            return Err(Error::InvalidArgument(
                format!("invalid `.env` line {line_no}: unterminated single-quoted value").into(),
            ));
        };
        let trailing = rest[end + 1..].trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(Error::InvalidArgument(
                format!("invalid `.env` line {line_no}: unexpected trailing characters after closing quote").into(),
            ));
        }
        return Ok(rest[..end].to_owned());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        // Double-quoted value: decode escapes, then expand `${VAR}` / `$VAR`.
        let mut unescaped = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(Error::InvalidArgument(
                            format!("invalid `.env` line {line_no}: trailing backslash in double-quoted value").into(),
                        ));
                    };
                    match next {
                        'n' => unescaped.push('\n'),
                        'r' => unescaped.push('\r'),
                        't' => unescaped.push('\t'),
                        '"' => unescaped.push('"'),
                        '\\' => unescaped.push('\\'),
                        '$' => {
                            unescaped.push('\\');
                            unescaped.push('$');
                        }
                        other => {
                            unescaped.push('\\');
                            unescaped.push(other);
                        }
                    }
                }
                '"' => {
                    closed = true;
                    break;
                }
                other => unescaped.push(other),
            }
        }
        if !closed {
            return Err(Error::InvalidArgument(
                format!("invalid `.env` line {line_no}: unterminated double-quoted value").into(),
            ));
        }
        let trailing = chars.as_str().trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(Error::InvalidArgument(
                format!("invalid `.env` line {line_no}: unexpected trailing characters after closing quote").into(),
            ));
        }
        reject_unsupported_shell_syntax(&unescaped, line_no)?;
        return Ok(interpolate_env_str(&unescaped, env));
    }

    // Unquoted value: strip trailing `# comment` preceded by whitespace.
    let without_comment = strip_unquoted_comment(raw).trim_end();
    reject_unsupported_shell_syntax(without_comment, line_no)?;
    Ok(interpolate_env_str(without_comment, env))
}

fn strip_unquoted_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &raw[..i];
        }
    }
    raw
}

fn reject_unsupported_shell_syntax(val: &str, line_no: usize) -> Result<()> {
    if val.contains("$(") || val.contains('`') {
        return Err(Error::InvalidArgument(
            format!("invalid `.env` line {line_no}: shell command substitution is not supported")
                .into(),
        ));
    }
    Ok(())
}

/// Expand Compose-style `$$`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, and `$VAR`
/// references against `env`.
pub(crate) fn interpolate_env_str(input: &str, env: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        if bytes[i] != b'$' {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if i + 1 >= bytes.len() {
            out.push('$');
            break;
        }
        if bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        if bytes[i + 1] == b'{' {
            if let Some(rel_close) = input[i + 2..].find('}') {
                let inner = &input[i + 2..i + 2 + rel_close];
                out.push_str(&eval_braced_var(inner, env));
                i = i + 2 + rel_close + 1;
                continue;
            }
            out.push('$');
            i += 1;
            continue;
        }
        if is_var_start(bytes[i + 1]) {
            let start = i + 1;
            let mut end = start + 1;
            while end < bytes.len() && is_var_continue(bytes[end]) {
                end += 1;
            }
            let name = &input[start..end];
            if let Some(val) = env.get(name) {
                out.push_str(val);
            }
            i = end;
            continue;
        }
        out.push('$');
        i += 1;
    }
    out
}

fn eval_braced_var(inner: &str, env: &BTreeMap<String, String>) -> String {
    if let Some((var, default)) = inner.split_once(":-") {
        match env.get(var.trim()) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => default.to_owned(),
        }
    } else if let Some((var, default)) = inner.split_once('-') {
        match env.get(var.trim()) {
            Some(v) => v.clone(),
            None => default.to_owned(),
        }
    } else {
        env.get(inner.trim()).cloned().unwrap_or_default()
    }
}

fn is_var_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_var_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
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
    /// Relative paths inside `<state-dir>` generated/owned by bootstrap during this call.
    pub owned_files: BTreeSet<String>,
}

/// Ensure `<state-dir>`, `secrets/admin-password`, `.env` (`0600`), direct TLS (when
/// `--profile direct`), and `.gitignore` (when inside a git work tree) are initialized.
///
/// Validates `.env` syntax, effective `GAMJA_NODE_ID` values, and any existing direct-mode
/// certificate tree before mutating `.env` or creating credentials on disk. Reuses existing
/// `.env` and `secrets/admin-password` verbatim on later runs, and tracks strictly which files
/// were generated by bootstrap.
pub fn prepare_state_env(
    state_dir: &Path,
    compose_dir: &Path,
    profile: StackProfile,
    with: &[OptionalService],
    workloads: &[ServiceSpec],
) -> Result<PreparedStateEnv> {
    let abs_state_dir = absolutize_path(state_dir);
    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let mut owned_files = BTreeSet::new();

    let (mut env_file, mut dirty, env_created_by_bootstrap) = match EnvFile::load(&env_path)? {
        Some(existing) => (existing, false, false),
        None => {
            let example_path = compose_dir.join(".env.example");
            let template = match model::fs::read_text(&example_path, MAX_CONFIG_BYTES) {
                Ok(raw) => EnvFile::parse(&raw),
                Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    EnvFile::default()
                }
                Err(err) => return Err(err),
            };
            (template, true, true)
        }
    };

    // Validate `.env` syntax and effective per-service GAMJA_NODE_ID values against Compose
    // definitions before writing any state or credentials.
    let effective_node_ids = resolve_service_node_ids(compose_dir, profile, workloads, &env_file)?;

    // Validate or reconcile the full direct-mode certificate tree BEFORE mutating `.env` or
    // creating any new credentials so invalid/incomplete cert trees fail cleanly.
    let managed_direct_tls: Option<ReconciledDirectTls> = if profile == StackProfile::Direct {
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
    let (admin_pw_path, pw_created_by_bootstrap) = ensure_admin_password(&abs_state_dir)?;
    if pw_created_by_bootstrap {
        owned_files.insert(format!("{SECRETS_DIR_NAME}/{ADMIN_PASSWORD_FILE_NAME}"));
    }

    if let Some(reconciled) = &managed_direct_tls {
        owned_files.extend(reconciled.owned_files.iter().cloned());
    }

    if env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .as_deref()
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
            .as_deref()
            .is_none_or(str::is_empty)
    {
        let key = generate_secret_hex_32()?;
        dirty |= env_file.set("GAMJA_ID_VAULT_UNSEAL_KEY", &key);
    }

    if let Some(reconciled) = managed_direct_tls
        && env_file
            .get("GAMJA_DIRECT_TLS_DIR")
            .as_deref()
            .is_none_or(|v| v.is_empty() || v == "./secrets/direct-tls")
    {
        let abs_tls_dir = absolutize_path(&reconciled.tls_dir);
        dirty |= env_file.set("GAMJA_DIRECT_TLS_DIR", &abs_tls_dir.to_string_lossy());
    }

    if dirty || !env_path.is_file() {
        env_file.write_atomic(&env_path)?;
        if env_created_by_bootstrap {
            owned_files.insert(ENV_FILE_NAME.to_owned());
        }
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
        owned_files,
    })
}

/// Write the generated Compose owner-label override YAML atomically into `<state-dir>`.
pub(crate) fn write_owner_override(state_dir: &Path, yaml: &str) -> Result<PathBuf> {
    ensure_private_dir(state_dir)?;
    let path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    model::fs::atomic_write(&path, yaml.as_bytes(), Some(ENV_FILE_MODE))?;
    Ok(path)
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

/// Derive the printed User Console URL, Admin Console URL, S3 endpoint, and admin password path
/// from `.env` (never reading or exposing the secret password content).
pub fn derive_endpoints(env_file: &EnvFile, admin_password_file: &Path) -> StackEndpoints {
    let public_host = env_file
        .get("GAMJA_PUBLIC_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let https_port = env_file
        .get("GAMJA_HTTPS_PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "443".to_owned());
    let configured_public_origin = env_file
        .get("GAMJA_PUBLIC_ORIGIN")
        .filter(|v| !v.is_empty());

    let s3_endpoint = match configured_public_origin {
        Some(origin) if https_port == "443" || origin_has_explicit_port(&origin) => {
            origin.trim_end_matches('/').to_owned()
        }
        _ => format_https_origin(&public_host, &https_port),
    };

    let admin_host = env_file
        .get("GAMJA_ADMIN_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin.localhost".to_owned());
    let admin_port = env_file
        .get("GAMJA_EDGE_CONTROL_HTTPS_PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "8445".to_owned());
    let admin_origin = env_file
        .get("GAMJA_ADMIN_ORIGIN")
        .filter(|v| !v.is_empty())
        .map(|v| v.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format_https_origin(&admin_host, &admin_port));

    StackEndpoints {
        user_console_url: format!("{s3_endpoint}/console/"),
        admin_console_url: format!("{admin_origin}/console/"),
        s3_endpoint,
        admin_login_user: "admin".to_owned(),
        admin_password_file: admin_password_file.to_path_buf(),
    }
}

/// Remove ONLY files explicitly recorded as bootstrap-owned in `saved.owned_files` plus
/// `state.json`, without following symlinks or directory indirection outside `<state-dir>`.
///
/// User-managed files (including user-supplied `secrets/admin-password`, `secrets/direct-tls/*`,
/// or `.env` created outside bootstrap) are preserved untouched; empty non-symlink directories
/// beneath `<state-dir>/secrets` are tidily removed afterward.
pub fn purge_state_dir(state_dir: &Path, saved: &StackState) -> Result<bool> {
    let mut removed_any = false;
    let mut parent_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for rel in &saved.owned_files {
        if let Some(parent) = remove_owned_file_no_follow(state_dir, Path::new(rel))? {
            removed_any = true;
            let mut cur = parent.as_path();
            while cur != state_dir && cur.starts_with(state_dir) {
                parent_dirs.insert(cur.to_path_buf());
                let Some(next) = cur.parent() else { break };
                cur = next;
            }
        }
    }

    if remove_owned_file_no_follow(state_dir, Path::new(STATE_FILE_NAME))?.is_some() {
        removed_any = true;
    }

    // Remove empty real directories deepest-first without following symlinks.
    let mut dirs_by_depth: Vec<PathBuf> = parent_dirs.into_iter().collect();
    dirs_by_depth.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in dirs_by_depth {
        remove_real_dir_if_empty(&dir)?;
    }
    Ok(removed_any)
}

/// Remove a single relative file beneath `state_dir`, refusing to traverse any symlinked
/// intermediate directory or delete a symlinked target. Returns `Some(parent_dir)` if removed.
fn remove_owned_file_no_follow(state_dir: &Path, rel: &Path) -> Result<Option<PathBuf>> {
    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            _ => return Ok(None),
        }
    }
    if components.is_empty() {
        return Ok(None);
    }

    let mut cur = state_dir.to_path_buf();
    for seg in &components[..components.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(None), // symlink or non-dir: never follow
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }

    let parent = cur.clone();
    cur.push(components[components.len() - 1]);
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.file_type().is_file() => {
            fs::remove_file(&cur)?;
            Ok(Some(parent))
        }
        Ok(_) => Ok(None), // symlink or dir: do not delete
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn remove_real_dir_if_empty(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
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

/// Redact any `gjt1.<...>` join tokens and any PEM private key blocks so secrets never leak to
/// stdout, stderr, or surfaced error messages.
pub fn redact_sensitive_output(input: &str) -> String {
    let without_tokens = redact_join_tokens(input);
    redact_pem_private_keys(&without_tokens)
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

fn redact_pem_private_keys(input: &str) -> String {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const KEY_SUFFIX: &str = "PRIVATE KEY-----";
    if !input.contains(KEY_SUFFIX) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find(BEGIN_MARKER) {
        let after_begin = &rest[begin_idx..];
        let Some(header_end_rel) = after_begin.find('\n').or(Some(after_begin.len())) else {
            break;
        };
        let header_line = &after_begin[..header_end_rel];
        if !header_line.contains(KEY_SUFFIX) {
            let advance = begin_idx + BEGIN_MARKER.len();
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        out.push_str(&rest[..begin_idx]);
        out.push_str("<redacted-private-key>");
        let search_after = &after_begin[header_end_rel..];
        if let Some(end_idx) = search_after.find("-----END ")
            && let Some(end_suffix_rel) = search_after[end_idx..].find(KEY_SUFFIX)
        {
            rest = &search_after[end_idx + end_suffix_rel + KEY_SUFFIX.len()..];
        } else {
            // Unterminated private key block: redact the entire remainder fail-closed.
            rest = "";
            break;
        }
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

fn ensure_admin_password(state_dir: &Path) -> Result<(PathBuf, bool)> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    ensure_private_dir(&secrets_dir)?;
    let pw_path = secrets_dir.join(ADMIN_PASSWORD_FILE_NAME);
    let existed = fs::symlink_metadata(&pw_path).is_ok();
    if !existed {
        let password = generate_secret_hex_32()?;
        model::fs::atomic_write(&pw_path, password.as_bytes(), Some(ADMIN_PASSWORD_MODE))?;
        return Ok((pw_path, true));
    }
    Ok((pw_path, false))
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
