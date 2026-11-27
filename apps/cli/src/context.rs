//! Multi-context CLI profile management (`~/.config/gamja/contexts.toml`).

use crate::{
    output::{OutputFormat, print_output},
    text,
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
  gamja context set <name> [--controller <url,...>] [--pki-dir <dir>] [--agent <host:port>] [--tls-dir <dir>] [--token <tok>] [--console <url>] [--operator <profile>] [--output <table|json|yaml>] [--use]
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
        toml::from_str(&raw).map_err(|_| Error::InvalidArgument("invalid contexts.toml"))
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(&contexts_file_path())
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
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn resolve(&self, explicit_name: Option<&str>) -> Result<Option<(String, ContextProfile)>> {
        if let Some(name) = explicit_name {
            let prof = self.contexts.get(name).cloned().ok_or(Error::NotFound)?;
            return Ok(Some((name.to_owned(), prof)));
        }
        if let Ok(env_name) = env::var("GAMJA_CONTEXT") {
            let trimmed = env_name.trim();
            if !trimmed.is_empty() {
                let prof = self.contexts.get(trimmed).cloned().ok_or(Error::NotFound)?;
                return Ok(Some((trimmed.to_owned(), prof)));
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
        [sub] if sub == "list" => {
            let file = ContextsFile::load(path)?;
            let rows: Vec<serde_json::Value> = file
                .contexts
                .iter()
                .map(|(name, prof)| {
                    let active = file.current_context.as_deref() == Some(name.as_str());
                    serde_json::json!({
                        "current": if active { "*" } else { "" },
                        "name": name,
                        "controller": prof.controller.join(","),
                        "agent": prof.agent,
                        "console": prof.console,
                        "operator": prof.operator,
                        "pki_dir": prof.pki_dir,
                        "token_masked": prof.token.as_deref().map(mask_secret),
                        "output": prof.output,
                    })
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
        [sub, name_os] if sub == "use" => {
            let name = text(name_os)?;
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
        [sub, name_os] if sub == "delete" => {
            let name = text(name_os)?;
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
        [sub, name_os, rest @ ..] if sub == "set" => {
            let name = text(name_os)?;
            validate_context_name(name)?;
            let mut file = ContextsFile::load(path)?;
            let mut profile = file.contexts.get(name).cloned().unwrap_or_default();
            let mut set_current = file.current_context.is_none();
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--controller" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--controller requires URL list"))?;
                        profile.controller = text(v)?
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        i += 2;
                    }
                    "--pki-dir" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--pki-dir requires path"))?;
                        profile.pki_dir = Some(PathBuf::from(v));
                        i += 2;
                    }
                    "--agent" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--agent requires host:port"))?;
                        profile.agent = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--tls-dir" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--tls-dir requires path"))?;
                        profile.tls_dir = Some(PathBuf::from(v));
                        i += 2;
                    }
                    "--token" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--token requires value"))?;
                        profile.token = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--console" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--console requires URL"))?;
                        profile.console = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--operator" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--operator requires name"))?;
                        profile.operator = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--default-output" => {
                        let v = rest.get(i + 1).ok_or(Error::InvalidArgument(
                            "--default-output requires table, json, or yaml",
                        ))?;
                        let parsed = OutputFormat::parse(text(v)?)?;
                        profile.output = Some(parsed.as_str().to_owned());
                        i += 2;
                    }
                    "--use" => {
                        set_current = true;
                        i += 1;
                    }
                    _ => return Err(Error::InvalidArgument(CONTEXT_USAGE)),
                }
            }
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
        _ => Err(Error::InvalidArgument(CONTEXT_USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_crud_and_redaction() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("contexts.toml");

        run_at(
            &[
                "set".into(),
                "prod".into(),
                "--controller".into(),
                "https://10.0.0.1:7443,https://10.0.0.2:7443".into(),
                "--token".into(),
                "secret-bearer-token-9999".into(),
                "--operator".into(),
                "sre-oncall".into(),
                "--console".into(),
                "http://127.0.0.1:8080".into(),
            ],
            OutputFormat::Json,
            &path,
        )?;
        run_at(
            &[
                "set".into(),
                "staging".into(),
                "--agent".into(),
                "127.0.0.1:7000".into(),
                "--use".into(),
            ],
            OutputFormat::Json,
            &path,
        )?;

        let loaded = ContextsFile::load(&path)?;
        assert_eq!(loaded.current_context.as_deref(), Some("staging"));
        assert_eq!(loaded.contexts.len(), 2);
        let redacted = loaded.to_redacted_toml()?;
        assert!(!redacted.contains("secret-bearer-token-9999"));
        assert!(redacted.contains("****9999"));

        run_at(&["use".into(), "prod".into()], OutputFormat::Json, &path)?;
        let loaded = ContextsFile::load(&path)?;
        assert_eq!(loaded.current_context.as_deref(), Some("prod"));

        run_at(&["delete".into(), "prod".into()], OutputFormat::Json, &path)?;
        let loaded = ContextsFile::load(&path)?;
        assert_eq!(loaded.current_context.as_deref(), Some("staging"));
        Ok(())
    }
}
