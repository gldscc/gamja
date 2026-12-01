//! Multi-context CLI profile management (`~/.config/gamja/contexts.toml`).

use crate::{
    ArgCursor,
    output::{OutputFormat, print_output},
    split_csv, text,
};
use contracts::events::mask_secret;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const MAX_CONTEXTS_FILE_BYTES: usize = 256 * 1024;

const CONTEXT_USAGE: &str = "Usage:
  gamja context list
  gamja context use <name>
  gamja context set <name> [--controller <url,...>] [--pki-dir <dir>] [--agent <host:port>] [--tls-dir <dir>] [--token <tok>] [--console <url>] [--autopilot-url <url>] [--operator <profile>] [--default-output <table|json|yaml>] [--use]
  gamja context delete <name>";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextProfile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

impl ContextProfile {
    pub fn redacted(&self) -> ContextProfileView {
        ContextProfileView {
            controller: self.controller.clone(),
            pki_dir: self.pki_dir.clone(),
            agent: self.agent.clone(),
            tls_dir: self.tls_dir.clone(),
            token_masked: self.token.as_deref().map(mask_secret),
            console: self.console.clone(),
            autopilot_url: self.autopilot_url.clone(),
            operator: self.operator.clone(),
            output: self.output.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContextProfileView {
    pub controller: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextsFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_context: Option<String>,
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextProfile>,
}

impl ContextsFile {
    pub fn load_default() -> Result<Self> {
        Self::load(&contexts_file_path())
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_CONTEXTS_FILE_BYTES as u64 {
            return Err(Error::InvalidArgument("contexts.toml exceeds 256 KiB"));
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| Error::invalid_input("invalid contexts.toml", e))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = toml::to_string_pretty(self).map_err(|e| Error::Backend(Box::new(e)))?;
        let tmp = path.with_extension("toml.tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(encoded.as_bytes())?;
        f.sync_data()?;
        drop(f);
        model::fs::atomic_rename_durable(&tmp, path)?;
        Ok(())
    }

    fn lookup_named(&self, name: &str) -> Result<(String, ContextProfile)> {
        let prof = self.contexts.get(name).cloned().ok_or(Error::NotFound)?;
        Ok((name.to_owned(), prof))
    }

    pub fn resolve(&self, explicit_name: Option<&str>) -> Result<Option<(String, ContextProfile)>> {
        if let Some(name) = explicit_name {
            return self.lookup_named(name).map(Some);
        }
        if let Ok(env_name) = env::var("GAMJA_CONTEXT") {
            let trimmed = env_name.trim();
            if !trimmed.is_empty() {
                return self.lookup_named(trimmed).map(Some);
            }
        }
        if let Some(cur) = &self.current_context
            && let Some(prof) = self.contexts.get(cur)
        {
            return Ok(Some((cur.clone(), prof.clone())));
        }
        Ok(None)
    }

    pub fn to_redacted_toml(&self) -> Result<String> {
        let mut masked = Self {
            current_context: self.current_context.clone(),
            contexts: BTreeMap::new(),
        };
        for (name, prof) in &self.contexts {
            let mut copy = prof.clone();
            if let Some(tok) = &copy.token {
                copy.token = Some(mask_secret(tok));
            }
            masked.contexts.insert(name.clone(), copy);
        }
        toml::to_string_pretty(&masked).map_err(|e| Error::Backend(Box::new(e)))
    }
}

pub fn contexts_file_path() -> PathBuf {
    if let Ok(explicit) = env::var("GAMJA_CONTEXTS_FILE")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit.trim());
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg.trim()).join("gamja/contexts.toml");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join(".config/gamja/contexts.toml");
    }
    PathBuf::from(".config/gamja/contexts.toml")
}

fn validate_context_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "context name must be 1..=64 ASCII [a-zA-Z0-9._-] characters",
        ));
    }
    Ok(())
}

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let path = contexts_file_path();
    run_at(args, format, &path)
}

pub fn run_at(args: &[OsString], format: OutputFormat, path: &Path) -> Result<()> {
    match args {
        [sub] if sub == "list" => cmd_list(path, format),
        [sub, name_os] if sub == "use" => cmd_use(path, text(name_os)?, format),
        [sub, name_os] if sub == "delete" => cmd_delete(path, text(name_os)?, format),
        [sub, name_os, rest @ ..] if sub == "set" => cmd_set(path, text(name_os)?, rest, format),
        _ => Err(Error::InvalidArgument(CONTEXT_USAGE)),
    }
}

fn cmd_list(path: &Path, format: OutputFormat) -> Result<()> {
    let file = ContextsFile::load(path)?;
    let rows: Vec<_> = file
        .contexts
        .iter()
        .map(|(name, prof)| {
            let active = file.current_context.as_deref() == Some(name.as_str());
            context_list_row(name, prof, active)
        })
        .collect();
    print_output(
        format,
        &serde_json::json!({
            "config_path": path,
            "current_context": file.current_context,
            "contexts": rows,
        }),
    )
}

fn context_list_row(name: &str, prof: &ContextProfile, active: bool) -> serde_json::Value {
    serde_json::json!({
        "current": if active { "*" } else { "" },
        "name": name,
        "controller": prof.controller.join(","),
        "agent": prof.agent,
        "console": prof.console,
        "autopilot_url": prof.autopilot_url,
        "operator": prof.operator,
        "pki_dir": prof.pki_dir,
        "token_masked": prof.token.as_deref().map(mask_secret),
        "output": prof.output,
    })
}

fn cmd_use(path: &Path, name: &str, format: OutputFormat) -> Result<()> {
    validate_context_name(name)?;
    let mut file = ContextsFile::load(path)?;
    if !file.contexts.contains_key(name) {
        return Err(Error::NotFound);
    }
    file.current_context = Some(name.to_owned());
    file.save(path)?;
    print_output(
        format,
        &serde_json::json!({
            "current_context": name,
            "config_path": path,
        }),
    )
}

fn cmd_delete(path: &Path, name: &str, format: OutputFormat) -> Result<()> {
    validate_context_name(name)?;
    let mut file = ContextsFile::load(path)?;
    if file.contexts.remove(name).is_none() {
        return Err(Error::NotFound);
    }
    if file.current_context.as_deref() == Some(name) {
        file.current_context = file.contexts.keys().next().cloned();
    }
    file.save(path)?;
    print_output(
        format,
        &serde_json::json!({
            "deleted": name,
            "current_context": file.current_context,
        }),
    )
}

fn cmd_set(path: &Path, name: &str, args: &[OsString], format: OutputFormat) -> Result<()> {
    validate_context_name(name)?;
    let mut file = ContextsFile::load(path)?;
    let mut profile = file.contexts.get(name).cloned().unwrap_or_default();
    let use_requested = apply_set_flags(&mut profile, args)?;
    let set_current = use_requested || file.current_context.is_none();

    let view = profile.redacted();
    file.contexts.insert(name.to_owned(), profile);
    if set_current {
        file.current_context = Some(name.to_owned());
    }
    file.save(path)?;
    print_output(
        format,
        &serde_json::json!({
            "context": name,
            "current": file.current_context.as_deref() == Some(name),
            "profile": view,
        }),
    )
}

fn apply_set_flags(profile: &mut ContextProfile, args: &[OsString]) -> Result<bool> {
    let mut set_current = false;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--controller" => {
                let raw = cursor.next_str("--controller requires URL list")?;
                profile.controller = split_csv(raw);
            }
            "--pki-dir" => {
                profile.pki_dir = Some(cursor.next_path("--pki-dir requires path")?);
            }
            "--agent" => {
                profile.agent = Some(cursor.next_string("--agent requires host:port")?);
            }
            "--tls-dir" => {
                profile.tls_dir = Some(cursor.next_path("--tls-dir requires path")?);
            }
            "--token" => {
                profile.token = Some(cursor.next_string("--token requires value")?);
            }
            "--console" => {
                profile.console = Some(cursor.next_string("--console requires URL")?);
            }
            "--autopilot-url" => {
                profile.autopilot_url = Some(cursor.next_string("--autopilot-url requires URL")?);
            }
            "--operator" => {
                profile.operator = Some(cursor.next_string("--operator requires name")?);
            }
            "--default-output" => {
                let parsed = cursor.next_parsed(
                    "--default-output requires table, json, or yaml",
                    OutputFormat::parse,
                )?;
                profile.output = Some(parsed.as_str().to_owned());
            }
            "--use" => set_current = true,
            _ => return Err(Error::InvalidArgument(CONTEXT_USAGE)),
        }
    }
    Ok(set_current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    #[test]
    fn context_crud_and_redaction() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("contexts.toml");
        run_at(
            &os(&[
                "set",
                "prod",
                "--controller",
                "https://10.0.0.1:7443, https://10.0.0.2:7443",
                "--token",
                "secret-bearer-token-9999",
                "--autopilot-url",
                "http://127.0.0.1:8082",
                "--default-output",
                "yaml",
            ]),
            OutputFormat::Json,
            &path,
        )?;
        run_at(
            &os(&["set", "staging", "--agent", "127.0.0.1:7000", "--use"]),
            OutputFormat::Json,
            &path,
        )?;
        let loaded = ContextsFile::load(&path)?;
        assert_eq!(
            (loaded.current_context.as_deref(), loaded.contexts.len()),
            (Some("staging"), 2)
        );
        let prod = loaded.contexts.get("prod").ok_or(Error::NotFound)?;
        assert_eq!(
            prod.controller,
            vec!["https://10.0.0.1:7443", "https://10.0.0.2:7443"]
        );
        assert_eq!(prod.output.as_deref(), Some("yaml"));

        let redacted = loaded.to_redacted_toml()?;
        assert!(!redacted.contains("secret-bearer-token-9999") && redacted.contains("****9999"));
        run_at(&os(&["use", "prod"]), OutputFormat::Json, &path)?;
        assert_eq!(
            ContextsFile::load(&path)?.current_context.as_deref(),
            Some("prod")
        );
        run_at(&os(&["delete", "prod"]), OutputFormat::Json, &path)?;
        assert_eq!(
            ContextsFile::load(&path)?.current_context.as_deref(),
            Some("staging")
        );
        Ok(())
    }

    #[test]
    fn context_validation_and_error_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("contexts.toml");

        assert!(run_at(&os(&["set", "bad name!"]), OutputFormat::Json, &path).is_err());
        assert!(run_at(&os(&["use", "missing"]), OutputFormat::Json, &path).is_err());
        assert!(run_at(&os(&["delete", "missing"]), OutputFormat::Json, &path).is_err());
        assert!(
            run_at(
                &os(&["set", "ok", "--unknown-flag"]),
                OutputFormat::Json,
                &path
            )
            .is_err()
        );
        assert!(run_at(&os(&["bogus"]), OutputFormat::Json, &path).is_err());

        run_at(
            &os(&["set", "alpha", "--operator", "sre-1"]),
            OutputFormat::Json,
            &path,
        )?;
        let loaded = ContextsFile::load(&path)?;
        let (resolved_name, resolved_profile) =
            loaded.resolve(Some("alpha"))?.ok_or(Error::NotFound)?;
        assert_eq!(resolved_name, "alpha");
        assert_eq!(resolved_profile.operator.as_deref(), Some("sre-1"));
        assert!(loaded.resolve(Some("missing")).is_err());

        fs::write(&path, "current_context = 123\n")?;
        let parse_err = ContextsFile::load(&path).unwrap_err();
        assert!(matches!(parse_err, Error::InvalidInput(_)));
        let parse_msg = parse_err.to_string();
        assert!(parse_msg.contains("invalid contexts.toml:"), "{parse_msg}");
        assert!(parse_msg.contains("current_context"), "{parse_msg}");
        Ok(())
    }
}
