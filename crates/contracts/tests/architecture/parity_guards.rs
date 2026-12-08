//! Cross-boundary SSOT parity CI meta-guards:
//! 1. Web <-> Rust `x-gamja-*` HTTP header parity (`crates/dashboard/web/src` <-> `crates/contracts/src/headers.rs`)
//! 2. `.config/nextest.toml` `profile.fast` <-> `profile.durability` exact complement & scheduling invariants

use super::{MAX_SOURCE_BYTES, extract_production_lines, strip_rust_comments, workspace_root};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const HEADERS_SSOT_REL: &str = "crates/contracts/src/headers.rs";
const WEB_SRC_REL: &str = "crates/dashboard/web/src";
const NEXTEST_CONFIG_REL: &str = ".config/nextest.toml";

/// Parse every `pub const ...: &str = "x-gamja-...";` value from `crates/contracts/src/headers.rs`.
fn parse_canonical_gamja_headers(headers_src: &str) -> BTreeSet<String> {
    let prod = extract_production_lines(headers_src);
    let cleaned = strip_rust_comments(&prod);
    let joined: String = cleaned
        .iter()
        .map(|(_, l)| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let mut out = BTreeSet::new();
    for stmt in joined.split(';') {
        let s = stmt.trim();
        if !s.contains("pub const ") || !s.contains("&str") {
            continue;
        }
        let Some((_, rhs)) = s.split_once('=') else {
            continue;
        };
        if let Some(lit) = extract_first_double_quoted(rhs)
            && lit.starts_with("x-gamja-")
        {
            out.insert(lit);
        }
    }
    out
}

fn extract_first_double_quoted(text: &str) -> Option<String> {
    let start = text.find('"')? + 1;
    let rest = &text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn collect_production_ts_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "__tests__" || n == "node_modules")
            {
                continue;
            }
            collect_production_ts_files(&path, out);
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.ends_with(".ts") || name.ends_with(".tsx")) {
            continue;
        }
        if name.ends_with(".test.ts") || name.ends_with(".test.tsx") || name.ends_with(".d.ts") {
            continue;
        }
        out.push(path);
    }
}

/// Strip JS/TS `//` and `/* ... */` comments while preserving line breaks and string/template literals.
fn strip_ts_comments_preserving_lines(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(q) = quote {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let next = source[i..].chars().next().unwrap_or('\0');
                out.push(next);
                i += next.len_utf8();
            } else if ch as u32 == u32::from(q) {
                quote = None;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            out.push(b as char);
            i += 1;
        } else {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Find every quoted `'x-gamja-...'`, `"x-gamja-..."`, or `` `x-gamja-...` `` literal (case-insensitive).
fn find_ts_gamja_header_literals(source: &str) -> Vec<(usize, String)> {
    let cleaned = strip_ts_comments_preserving_lines(source);
    let mut found = Vec::new();

    for (idx, line) in cleaned.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if !matches!(b, b'\'' | b'"' | b'`') {
                i += 1;
                continue;
            }
            let quote = b;
            let start = i + 1;
            i = start;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        let escaped = line[i..].chars().next().unwrap_or('\0');
                        i += escaped.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == quote {
                    break;
                }
                let ch = line[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
            let lit = &line[start..i.min(bytes.len())];
            let prefix = b"x-gamja-";
            if lit.len() > prefix.len()
                && lit
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                found.push((idx + 1, lit.to_owned()));
            }
            if i < bytes.len() {
                i += 1;
            }
        }
    }
    found
}

#[test]
fn web_to_rust_gamja_header_parity() {
    let root = workspace_root();
    let headers_src = model::fs::read_text(&root.join(HEADERS_SSOT_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {HEADERS_SSOT_REL}: {e}"));
    let canonical_headers = parse_canonical_gamja_headers(&headers_src);
    assert!(
        canonical_headers.len() >= 5,
        "expected >= 5 canonical x-gamja-* headers in {HEADERS_SSOT_REL}, found {canonical_headers:?}"
    );
    assert!(
        canonical_headers.contains("x-gamja-branch") && canonical_headers.contains("x-gamja-as-of"),
        "expected canonical x-gamja-branch and x-gamja-as-of in {HEADERS_SSOT_REL}, found {canonical_headers:?}"
    );

    let mut ts_files = Vec::new();
    collect_production_ts_files(&root.join(WEB_SRC_REL), &mut ts_files);
    ts_files.sort();
    assert!(
        ts_files.len() > 20,
        "expected >20 production TS/TSX files under {WEB_SRC_REL}, found {}",
        ts_files.len()
    );

    let mut total_frontend_headers = 0usize;
    let mut violations = Vec::new();
    for path in &ts_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let src = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for (line_no, header) in find_ts_gamja_header_literals(&src) {
            total_frontend_headers += 1;
            if !canonical_headers.contains(&header) {
                violations.push(format!(
                    "{rel}:{line_no}: frontend header `{header}` is missing from {HEADERS_SSOT_REL} (canonical: {canonical_headers:?})"
                ));
            }
        }
    }

    assert!(
        total_frontend_headers > 0,
        "expected at least one x-gamja-* header reference in {WEB_SRC_REL}"
    );
    assert!(
        violations.is_empty(),
        "Web <-> Rust x-gamja-* header parity violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn parity_guard_detectors_catch_synthetic_drift_and_ignore_comments() {
    // Web <-> Rust header parity detector
    let headers_rs = r#"
        pub const BRANCH: &str = "x-gamja-branch";
        pub const AS_OF: &str = "x-gamja-as-of";
    "#;
    let canonical = parse_canonical_gamja_headers(headers_rs);
    assert_eq!(canonical.len(), 2);

    let ts_src = r#"
        // 'x-gamja-comment-only' must be ignored
        /* "x-gamja-block-comment" must be ignored */
        const kr = '데이터 스토리지';
        const a = 'x-gamja-branch';
        const b = "x-gamja-as-of-ms";
        const c = `X-Gamja-Bogus`;
    "#;
    let ts_hits = find_ts_gamja_header_literals(ts_src);
    assert_eq!(ts_hits.len(), 3, "unexpected TS header hits: {ts_hits:?}");
    let missing: Vec<_> = ts_hits
        .iter()
        .filter(|(_, h)| !canonical.contains(h))
        .map(|(_, h)| h.as_str())
        .collect();
    assert_eq!(missing, vec!["x-gamja-as-of-ms", "X-Gamja-Bogus"]);
}

fn strip_toml_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_nextest_toml_fields(src: &str) -> BTreeMap<(String, String), Vec<String>> {
    let mut out: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut section = String::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let raw = strip_toml_line_comment(lines[i]).trim();
        i += 1;
        if raw.is_empty() {
            continue;
        }
        if raw.starts_with('[') && raw.ends_with(']') {
            section = raw.trim_matches(|c| c == '[' || c == ']').trim().to_owned();
            continue;
        }
        let Some((key_raw, val_raw)) = raw.split_once('=') else {
            continue;
        };
        let key = key_raw.trim().to_owned();
        let val = val_raw.trim();

        let parsed = if let Some(delim) = ["\"\"\"", "'''"].into_iter().find(|d| val.starts_with(d))
        {
            let rest = &val[delim.len()..];
            if let Some(end) = rest.find(delim) {
                rest[..end].to_owned()
            } else {
                let mut buf = String::from(rest);
                while i < lines.len() {
                    let next_line = lines[i];
                    i += 1;
                    if let Some(end) = next_line.find(delim) {
                        if !buf.is_empty() {
                            buf.push('\n');
                        }
                        buf.push_str(&next_line[..end]);
                        break;
                    }
                    if !buf.is_empty() {
                        buf.push('\n');
                    }
                    buf.push_str(next_line);
                }
                buf
            }
        } else if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val[1..val.len() - 1].to_owned()
        } else {
            val.to_owned()
        };

        out.entry((section.clone(), key)).or_default().push(parsed);
    }
    out
}

fn normalize_filter_ws(filter: &str) -> String {
    filter.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn validate_nextest_config(src: &str) -> Vec<String> {
    let fields = parse_nextest_toml_fields(src);
    let mut violations = Vec::new();

    let durability_filter = fields
        .get(&("profile.durability".to_owned(), "default-filter".to_owned()))
        .and_then(|vals| vals.last())
        .map(|s| normalize_filter_ws(s))
        .unwrap_or_default();
    let fast_filter = fields
        .get(&("profile.fast".to_owned(), "default-filter".to_owned()))
        .and_then(|vals| vals.last())
        .map(|s| normalize_filter_ws(s))
        .unwrap_or_default();

    if durability_filter.is_empty() {
        violations.push("profile.durability.default-filter is missing or empty".to_owned());
    }
    if fast_filter.is_empty() {
        violations.push("profile.fast.default-filter is missing or empty".to_owned());
    }
    if !durability_filter.is_empty() && !fast_filter.is_empty() {
        let fast_inner = fast_filter
            .strip_prefix("all() - (")
            .and_then(|rest| rest.strip_suffix(')'))
            .map(str::trim);
        if fast_inner != Some(durability_filter.as_str()) {
            violations.push(
                "profile.fast.default-filter must be exact `all() - (<profile.durability.default-filter>)` (one-sided drift detected)".to_owned(),
            );
        }
    }

    let default_retries = fields
        .get(&("profile.default".to_owned(), "retries".to_owned()))
        .and_then(|vals| vals.last())
        .map(String::as_str);
    if default_retries != Some("0") {
        violations.push(format!(
            "profile.default.retries must be explicitly `0`, found {default_retries:?}"
        ));
    }

    for ((section, key), vals) in &fields {
        if key == "retries" {
            for v in vals {
                if v.trim() != "0" {
                    violations.push(format!("[{section}] retries must be 0, found `{v}`"));
                }
            }
        }
        if section.starts_with("test-groups.") && key == "max-threads" {
            for v in vals {
                if v.trim() == "1" {
                    violations.push(format!(
                        "[{section}] max-threads must never be 1 (no blanket serialization)"
                    ));
                }
            }
        }
    }

    for required_group in ["test-groups.msa-e2e", "test-groups.multi-node-durability"] {
        if !fields.contains_key(&(required_group.to_owned(), "max-threads".to_owned())) {
            violations.push(format!(
                "required test group [{required_group}] with max-threads is missing"
            ));
        }
    }

    violations
}

#[test]
fn nextest_fast_durability_partition_and_scheduling_invariants() {
    let root = workspace_root();
    let src = model::fs::read_text(&root.join(NEXTEST_CONFIG_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {NEXTEST_CONFIG_REL}: {e}"));
    let violations = validate_nextest_config(&src);
    assert!(
        violations.is_empty(),
        "{NEXTEST_CONFIG_REL} invariant violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn nextest_parity_guard_catches_synthetic_drift_retries_and_serial_groups() {
    let valid = r#"
[test-groups.msa-e2e]
max-threads = 4

[test-groups.multi-node-durability]
max-threads = 4

[profile.default]
retries = 0

[profile.fast]
default-filter = """
all() - (
  package(volume) & test(/^commit_metrics::/)
)
"""

[profile.durability]
default-filter = """
package(volume) & test(/^commit_metrics::/)
"""
"#;
    assert!(
        validate_nextest_config(valid).is_empty(),
        "valid synthetic nextest config should pass"
    );

    let drifted = valid.replace(
        "all() - (\n  package(volume) & test(/^commit_metrics::/)\n)",
        "all() - (\n  package(volume) & test(/^other::/)\n)",
    );
    let drift_violations = validate_nextest_config(&drifted);
    assert!(
        drift_violations
            .iter()
            .any(|v| v.contains("one-sided drift detected")),
        "expected drift violation, got {drift_violations:?}"
    );

    let bad_retries = valid.replace("retries = 0", "retries = 2");
    let retry_violations = validate_nextest_config(&bad_retries);
    assert!(
        retry_violations.iter().any(|v| v.contains("retries")),
        "expected retries violation, got {retry_violations:?}"
    );

    let serial_group = valid.replace("max-threads = 4", "max-threads = 1");
    let serial_violations = validate_nextest_config(&serial_group);
    assert!(
        serial_violations
            .iter()
            .any(|v| v.contains("max-threads must never be 1")),
        "expected serial group violation, got {serial_violations:?}"
    );
}
