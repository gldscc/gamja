//! Multi-context CLI profile management (`~/.config/gamja/contexts.toml`).

use crate::{
    ArgCursor,
    output::{OutputFormat, print_output},
    split_csv, text,
};
use contracts::events::mask_secret;
use model::{Error, Result};
use std::{ffi::OsString, path::Path};
pub use transport::public_client::profile::ContextsFile;
use transport::public_client::profile::{ContextProfile, contexts_file_path};

const CONTEXT_USAGE: &str = "Usage:
  gamja context list
  gamja context use <name>
  gamja context set <name> [--controller <url,...>] [--pki-dir <dir>] [--agent <host:port>] [--tls-dir <dir>] [--token <tok>] [--autopilot-url <url>] [--operator <profile>] [--default-output <table|json|yaml>] [--use]
  gamja context delete <name>";

fn validate_context_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "context name must be 1..=64 ASCII [a-zA-Z0-9._-] characters".into(),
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
        _ => Err(Error::InvalidArgument(CONTEXT_USAGE.into())),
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
        "autopilot_url": prof.autopilot_url,
        "operator": prof.operator,
        "pki_dir": prof.pki_dir,
        "token_masked": prof.token.as_deref().map(mask_secret),
        "output": prof.output,
        "access_key_id": prof.access_key_id,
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
            _ => return Err(Error::InvalidArgument(CONTEXT_USAGE.into())),
        }
    }
    Ok(set_current)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::fs;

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
        assert!(matches!(parse_err, Error::InvalidArgument(_)));
        let parse_msg = parse_err.to_string();
        assert!(parse_msg.contains("invalid contexts.toml:"), "{parse_msg}");

        Ok(())
    }
}
