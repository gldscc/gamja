//! Line-preserving Compose dotenv document, value parsing, interpolation, and persistence.

use super::{ENV_FILE_MODE, ensure_private_dir};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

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
    /// - optional `export ` prefix and equals or colon assignment delimiters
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
            let Some((raw_key, raw_val)) = body.split_once(['=', ':']) else {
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
        for line in self.lines.iter_mut().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let body = trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .trim_start();
            if let Some((k, _)) = body.split_once(['=', ':'])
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
