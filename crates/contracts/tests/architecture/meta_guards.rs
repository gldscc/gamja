//! Anti-regression CI meta-guards for production Rust code:
//! 1. Zero production fake/stub/InMemory fallbacks
//! 3. Zero ignored serde `Deserialize` input fields (`pub _...`) & zero dual parsers / duplicate validators
//! 4. Strict production raw OS thread spawn allowlist + zero `Drop`-impl thread spawns

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, rust_identifiers, strip_rust_comments, workspace_root,
};
use std::collections::BTreeSet;

/// Forbidden production mode string literals representing headless/fake/recorded fallbacks.
const FORBIDDEN_PROD_MODE_LITERALS: &[&str] = &[
    "\"recorded_standalone\"",
    "\"recorded_approval\"",
    "\"standalone_headless\"",
];

/// Forbidden production stub/fake type identifiers.
const FORBIDDEN_PROD_IDENTIFIERS: &[&str] = &["NoopGsiRecordSink", "RecordedApprovalCommand"];

/// Validators owned exclusively by `crates/contracts/src/validation.rs`.
const CANONICAL_VALIDATOR_FNS: &[&str] = &[
    "validate_segment_id",
    "validate_bucket_name",
    "validate_object_key",
];

/// Canonical validation SSOT path.
const VALIDATION_SSOT_PATH: &str = "crates/contracts/src/validation.rs";

/// Minimal allowlist of sanctioned daemon/supervisor/mux/pool/runtime files permitted to
/// spawn raw OS threads (`thread::spawn` / `thread::Builder::new()`).
///
/// Every entry MUST match at least one production thread spawn (no stale entries).
/// Request handlers, protocol adapters, and `Drop` impls MUST NEVER be added here.
const PROD_THREAD_SPAWN_ALLOWLIST: &[&str] = &[
    "apps/agent/src/lifecycle/approval.rs",
    "apps/controller/src/consensus/dispatcher.rs",
    "crates/gateway-kit/src/supervisor.rs",
    "crates/model/src/exec.rs",
    "crates/model/src/io/trace/tail.rs",
    "crates/nfs/src/server/mod.rs",
    "crates/nfs/src/server/reads.rs",
    "crates/replication/src/quorum/coordinator.rs",
    "crates/transport/src/bootstrap/strategy.rs",
    "crates/transport/src/metrics/server.rs",
    "crates/transport/src/server/listener/accept.rs",
    "crates/volume/src/transaction/delta_overlay/bg_flush.rs",
];

fn is_forbidden_inmemory_ident(ident: &str) -> bool {
    ident.starts_with("InMemory")
        && (ident.ends_with("Backend") || ident.ends_with("Store") || ident.ends_with("State"))
}

fn scan_fake_stub_inmemory(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        for ident in rust_identifiers(&masked) {
            if is_forbidden_inmemory_ident(ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production InMemory fallback `{ident}` (must be #[cfg(test)] or deleted)"
                ));
            } else if FORBIDDEN_PROD_IDENTIFIERS.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production stub/fake `{ident}`"
                ));
            }
        }
        for &literal in FORBIDDEN_PROD_MODE_LITERALS {
            if code.contains(literal) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production fallback mode literal {literal}"
                ));
            }
        }
    }
    violations
}

/// Detect `pub _[a-z]...:` or `pub(...) _[a-z]...:` field declarations on a struct body line.
fn find_ignored_pub_field(masked_line: &str) -> Option<String> {
    let trimmed = masked_line.trim();
    if trimmed.is_empty() || trimmed.starts_with("#[") {
        return None;
    }
    let rest = trimmed.strip_prefix("pub")?;
    if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let rest = rest.trim_start();
    let after_pub = if let Some(after_paren) = rest.strip_prefix('(') {
        let close = after_paren.find(')')?;
        after_paren[close + 1..].trim_start()
    } else {
        rest
    };

    let bytes = after_pub.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'_' || !bytes[1].is_ascii_lowercase() {
        return None;
    }
    let mut end = 2;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    let after_ident = after_pub[end..].trim_start();
    // Require `:` (not `::`) so we match a struct field declaration.
    if after_ident.starts_with(':') && !after_ident.starts_with("::") {
        Some(after_pub[..end].to_owned())
    } else {
        None
    }
}

fn line_declares_struct(masked: &str) -> bool {
    let idents = rust_identifiers(masked);
    idents.contains(&"struct")
}

fn line_starts_other_item(masked: &str) -> bool {
    let trimmed = masked.trim();
    if trimmed.is_empty() || trimmed.starts_with("#[") {
        return false;
    }
    let idents = rust_identifiers(trimmed);
    let Some(&first) = idents.first() else {
        return trimmed.ends_with(';');
    };
    let keyword = if first == "pub" {
        idents
            .iter()
            .copied()
            .find(|&id| !matches!(id, "pub" | "crate" | "super" | "self" | "in"))
            .unwrap_or("")
    } else {
        first
    };
    matches!(
        keyword,
        "enum" | "fn" | "impl" | "trait" | "type" | "mod" | "const" | "static" | "use" | "union"
    )
}

fn scan_ignored_serde_fields(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_derive = false;
    let mut derive_paren_depth: i32 = 0;
    let mut attr_bracket_depth: i32 = 0;
    let mut pending_deserialize = false;
    let mut in_deserialize_struct = false;
    let mut struct_brace_depth: i32 = 0;

    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }

        if in_deserialize_struct {
            let depth_before = struct_brace_depth;
            if depth_before == 1
                && let Some(field) = find_ignored_pub_field(trimmed)
            {
                violations.push(format!(
                    "{rel}:{line_no}: ignored serde `Deserialize` field `pub {field}` — wire it or delete it"
                ));
            }
            for ch in trimmed.chars() {
                match ch {
                    '{' => struct_brace_depth += 1,
                    '}' => struct_brace_depth -= 1,
                    _ => {}
                }
            }
            if struct_brace_depth <= 0 {
                in_deserialize_struct = false;
                struct_brace_depth = 0;
            }
            continue;
        }

        // Handle multi-line `#[derive(...)]` and single-line `#[derive(Deserialize)] struct Foo { ... }`.
        let mut remainder: &str = trimmed;
        if in_derive {
            let mut end_idx = remainder.len();
            for (idx, ch) in remainder.char_indices() {
                match ch {
                    '(' => derive_paren_depth += 1,
                    ')' => {
                        derive_paren_depth -= 1;
                        if derive_paren_depth <= 0 {
                            end_idx = idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if rust_identifiers(&remainder[..end_idx]).contains(&"Deserialize") {
                pending_deserialize = true;
            }
            if derive_paren_depth <= 0 {
                in_derive = false;
                derive_paren_depth = 0;
                // Advance past closing `]` of `#[derive(...)]` if on the same line.
                let after = remainder[end_idx..].trim_start();
                remainder = after.strip_prefix(']').unwrap_or(after).trim_start();
            } else {
                continue;
            }
        }

        if attr_bracket_depth > 0 {
            for ch in remainder.chars() {
                match ch {
                    '[' => attr_bracket_depth += 1,
                    ']' => attr_bracket_depth -= 1,
                    _ => {}
                }
            }
            continue;
        }

        // Process any `#[derive(` appearing on `remainder`.
        while let Some(pos) = remainder.find("#[derive(") {
            let after_open = &remainder[pos + "#[derive(".len()..];
            derive_paren_depth = 1;
            let mut close_rel = None;
            for (idx, ch) in after_open.char_indices() {
                match ch {
                    '(' => derive_paren_depth += 1,
                    ')' => {
                        derive_paren_depth -= 1;
                        if derive_paren_depth == 0 {
                            close_rel = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(close_idx) = close_rel {
                if rust_identifiers(&after_open[..close_idx]).contains(&"Deserialize") {
                    pending_deserialize = true;
                }
                let after_close = after_open[close_idx + 1..].trim_start();
                remainder = after_close
                    .strip_prefix(']')
                    .unwrap_or(after_close)
                    .trim_start();
            } else {
                if rust_identifiers(after_open).contains(&"Deserialize") {
                    pending_deserialize = true;
                }
                in_derive = true;
                remainder = "";
                break;
            }
        }

        if remainder.is_empty() {
            continue;
        }

        // Skip sibling non-derive attributes attached to the struct (e.g. `#[serde(...)]`).
        if remainder.starts_with("#[") {
            for ch in remainder.chars() {
                match ch {
                    '[' => attr_bracket_depth += 1,
                    ']' => attr_bracket_depth -= 1,
                    _ => {}
                }
            }
            continue;
        }

        if !pending_deserialize {
            continue;
        }

        if line_declares_struct(remainder) {
            pending_deserialize = false;
            if let Some(brace_pos) = remainder.find('{') {
                let body = &remainder[brace_pos + 1..];
                struct_brace_depth = 1;
                // Handle single-line braced struct: `struct Foo { pub _x: u64 }`
                if let Some(close_rel) = body.find('}') {
                    let inner = &body[..close_rel];
                    for part in inner.split(',') {
                        if let Some(field) = find_ignored_pub_field(part) {
                            violations.push(format!(
                                "{rel}:{line_no}: ignored serde `Deserialize` field `pub {field}` — wire it or delete it"
                            ));
                        }
                    }
                    struct_brace_depth = 0;
                } else {
                    in_deserialize_struct = true;
                }
            } else if !remainder.contains(';') {
                // Multi-line `struct Foo\nwhere ... {` — keep pending_deserialize until `{` or `;`.
                pending_deserialize = true;
            }
        } else if remainder.starts_with('{') {
            pending_deserialize = false;
            in_deserialize_struct = true;
            struct_brace_depth = 1;
        } else if line_starts_other_item(remainder) || remainder.ends_with(';') {
            pending_deserialize = false;
        }
    }

    violations
}

fn scan_dual_parsers_and_duplicate_validators(
    rel: &str,
    cleaned_lines: &[(usize, String)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        let idents = rust_identifiers(&masked);
        for pair in idents.windows(2) {
            if pair[0] != "fn" {
                continue;
            }
            let fn_name = pair[1];
            if fn_name == "extract_dual_field" {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden dual-casing parser `fn extract_dual_field` — use a single canonical contract field"
                ));
            } else if rel != VALIDATION_SSOT_PATH && CANONICAL_VALIDATOR_FNS.contains(&fn_name) {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate validator `fn {fn_name}` outside {VALIDATION_SSOT_PATH}"
                ));
            }
        }
    }
    violations
}

fn line_spawns_raw_os_thread(masked: &str) -> bool {
    if masked.contains("thread::spawn") || masked.contains("thread::Builder::new") {
        return true;
    }
    // Catch direct `use std::thread::spawn` or `use std::thread::{..., Builder, ...}` bypasses.
    let trimmed = masked.trim();
    if trimmed.starts_with("use ")
        && trimmed.contains("thread::")
        && let Some((_, tail)) = trimmed.split_once("thread::")
    {
        let idents = rust_identifiers(tail);
        if idents.contains(&"spawn") || idents.contains(&"Builder") {
            return true;
        }
    }
    false
}

fn line_starts_drop_impl(masked: &str) -> bool {
    let idents = rust_identifiers(masked);
    idents.contains(&"impl") && idents.contains(&"Drop") && idents.contains(&"for")
}

struct ThreadSpawnScan {
    matched_spawn: bool,
    outside_allowlist: Vec<String>,
    drop_impl_spawns: Vec<String>,
}

fn scan_raw_thread_spawns(
    rel: &str,
    cleaned_lines: &[(usize, String)],
    allowlisted: bool,
) -> ThreadSpawnScan {
    let mut matched_spawn = false;
    let mut outside_allowlist = Vec::new();
    let mut drop_impl_spawns = Vec::new();
    let mut in_drop_impl = false;
    let mut waiting_drop_brace = false;
    let mut drop_brace_depth: i32 = 0;

    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }

        if !in_drop_impl && !waiting_drop_brace && line_starts_drop_impl(trimmed) {
            if trimmed.contains('{') {
                in_drop_impl = true;
                drop_brace_depth = 0;
            } else {
                waiting_drop_brace = true;
            }
        } else if waiting_drop_brace && trimmed.contains('{') {
            waiting_drop_brace = false;
            in_drop_impl = true;
            drop_brace_depth = 0;
        }

        if line_spawns_raw_os_thread(trimmed) {
            matched_spawn = true;
            if in_drop_impl {
                drop_impl_spawns.push(format!(
                    "{rel}:{line_no}: `Drop` impl must never spawn raw OS threads: {trimmed}"
                ));
            }
            if !allowlisted {
                outside_allowlist.push(format!(
                    "{rel}:{line_no}: unauthorized raw OS thread spawn outside PROD_THREAD_SPAWN_ALLOWLIST (use tokio::task::spawn_blocking or gateway-kit supervisor): {trimmed}"
                ));
            }
        }

        if in_drop_impl {
            for ch in trimmed.chars() {
                match ch {
                    '{' => drop_brace_depth += 1,
                    '}' => drop_brace_depth -= 1,
                    _ => {}
                }
            }
            if drop_brace_depth <= 0 {
                in_drop_impl = false;
                drop_brace_depth = 0;
            }
        }
    }

    ThreadSpawnScan {
        matched_spawn,
        outside_allowlist,
        drop_impl_spawns,
    }
}

#[test]
fn zero_production_fake_stub_or_inmemory_fallbacks() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production Rust files, found {}",
        files.len()
    );

    let mut violations = Vec::new();
    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        violations.extend(scan_fake_stub_inmemory(rel, &cleaned));
    }

    assert!(
        violations.is_empty(),
        "Production fake/stub/InMemory fallback violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn zero_ignored_serde_fields_dual_parsers_and_duplicate_validators() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        violations.extend(scan_ignored_serde_fields(rel, &cleaned));
        violations.extend(scan_dual_parsers_and_duplicate_validators(rel, &cleaned));
    }

    assert!(
        violations.is_empty(),
        "Serde ignored-field / dual-parser / duplicate-validator violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn production_raw_thread_spawn_allowlist_and_drop_guard() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let allowlist: BTreeSet<&str> = PROD_THREAD_SPAWN_ALLOWLIST.iter().copied().collect();
    assert_eq!(
        allowlist.len(),
        PROD_THREAD_SPAWN_ALLOWLIST.len(),
        "PROD_THREAD_SPAWN_ALLOWLIST contains duplicate entries"
    );

    let mut seen_allowlisted = BTreeSet::new();
    let mut violations = Vec::new();

    for (rel, path) in &files {
        // Benchmark harness (`apps/bench/`) is excluded, matching the 620-LOC production budget.
        if rel.starts_with("apps/bench/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        let allowlisted = allowlist.contains(rel.as_str());
        let scan = scan_raw_thread_spawns(rel, &cleaned, allowlisted);
        if allowlisted && scan.matched_spawn {
            seen_allowlisted.insert(rel.as_str());
        }
        violations.extend(scan.drop_impl_spawns);
        violations.extend(scan.outside_allowlist);
    }

    for &entry in PROD_THREAD_SPAWN_ALLOWLIST {
        if !seen_allowlisted.contains(entry) {
            violations.push(format!(
                "stale PROD_THREAD_SPAWN_ALLOWLIST entry `{entry}` has no production raw thread spawn — remove it"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Production raw OS thread spawn violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn meta_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    // 1. Fake/stub/InMemory detector
    let fake_sample = r#"
        // InMemoryBranchBackend and "recorded_standalone" in comments are ignored.
        pub struct InMemoryFooBackend;
        pub struct InMemoryBarStore;
        pub struct InMemoryBazState;
        pub struct NoopGsiRecordSink;
        pub struct RecordedApprovalCommand;
        const M1: &str = "recorded_standalone";
        const M2: &str = "recorded_approval";
        const M3: &str = "standalone_headless";
        #[cfg(test)]
        pub struct InMemoryTestOnlyBackend;
    "#;
    let fake_cleaned = strip_rust_comments(&extract_production_lines(fake_sample));
    let fake_hits = scan_fake_stub_inmemory("apps/demo/src/lib.rs", &fake_cleaned);
    assert_eq!(fake_hits.len(), 8, "unexpected fake hits: {fake_hits:?}");

    // 3A. Ignored serde Deserialize field detector
    let serde_sample = r#"
        #[derive(Debug, Clone, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct BadReq {
            pub bucket: String,
            pub _as_of_ms: Option<u64>,
            pub(crate) _branch: Option<String>,
        }

        #[derive(
            Debug,
            serde::Deserialize,
        )]
        struct SingleLineBad { pub _stale: u32 }

        // Non-Deserialize RAII guard structs MUST be allowed.
        pub struct LeaseGuard {
            pub _lease: Box<dyn Send>,
        }
    "#;
    let serde_cleaned = strip_rust_comments(&extract_production_lines(serde_sample));
    let serde_hits = scan_ignored_serde_fields("apps/demo/src/api.rs", &serde_cleaned);
    assert_eq!(serde_hits.len(), 3, "unexpected serde hits: {serde_hits:?}");

    // 3B. Dual parser & duplicate validator detector
    let dup_sample = r#"
        fn extract_dual_field() {}
        fn validate_segment_id(s: &str) {}
        pub(crate) fn validate_bucket_name(s: &str) {}
        pub fn validate_object_key(s: &str) {}
        // Calling canonical validators is fine:
        fn ok(s: &str) { let _ = contracts::validation::validate_bucket_name(s); }
    "#;
    let dup_cleaned = strip_rust_comments(&extract_production_lines(dup_sample));
    let dup_hits = scan_dual_parsers_and_duplicate_validators("apps/demo/src/val.rs", &dup_cleaned);
    assert_eq!(dup_hits.len(), 4, "unexpected dup hits: {dup_hits:?}");
    let ssot_hits = scan_dual_parsers_and_duplicate_validators(VALIDATION_SSOT_PATH, &dup_cleaned);
    assert_eq!(
        ssot_hits.len(),
        1,
        "only extract_dual_field should fail in validation SSOT: {ssot_hits:?}"
    );

    // 4. Raw OS thread spawn & Drop-impl detector
    let thread_sample = r#"
        // std::thread::spawn(|| {}) in comments is ignored.
        use std::thread::spawn;
        fn handler() {
            let _ = std::thread::spawn(|| {});
            let _ = thread::Builder::new().spawn(|| {});
        }
        impl Drop for BadDrop {
            fn drop(&mut self) {
                let _ = std::thread::spawn(|| {});
            }
        }
        #[cfg(test)]
        fn ok_in_test() { let _ = std::thread::spawn(|| {}); }
    "#;
    let thread_cleaned = strip_rust_comments(&extract_production_lines(thread_sample));
    let scan = scan_raw_thread_spawns("apps/demo/src/handler.rs", &thread_cleaned, false);
    assert!(scan.matched_spawn);
    assert_eq!(
        scan.outside_allowlist.len(),
        4,
        "unexpected outside_allowlist: {:?}",
        scan.outside_allowlist
    );
    assert_eq!(
        scan.drop_impl_spawns.len(),
        1,
        "unexpected drop_impl_spawns: {:?}",
        scan.drop_impl_spawns
    );
}

// ---------------------------------------------------------------------------
// Wave 18 — Permanent Constitutional Lockdown Meta-Guards (Item 18-10)
// ---------------------------------------------------------------------------

/// Required constitutional law & Hard-Cut Gate markers across repository skills, `AGENTS.md`,
/// and `.github/pull_request_template.md`.
const CONSTITUTIONAL_DOC_MARKERS: &[(&str, &[&str])] = &[
    (
        "AGENTS.md",
        &[
            "Structural Hard-Cut & Anti-Regression Constitution",
            "Law 1",
            "Law 2",
            "Law 3",
            "Law 4",
            "Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)",
        ],
    ),
    (
        ".agents/skills/gamja-architecture/SKILL.md",
        &[
            "## 5. Structural Hard-Cut & Anti-Regression Constitution",
            "Law 1",
            "Law 2",
            "Law 3",
            "Law 4",
            "TableScanPort",
            "KvDurabilityPort",
            "Exact Zero Residual",
        ],
    ),
    (
        ".agents/skills/github-flow/SKILL.md",
        &[
            "Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)",
            "4 Constitutional Laws",
        ],
    ),
    (
        ".github/pull_request_template.md",
        &[
            "### Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)",
            "Zero Additive Layering / Dual-Backend Residue",
            "Capability Sealing & SSOT Reuse",
            "Multi-Shard (`K >= 4`), Failover & Zero-Residual Proof",
        ],
    ),
];

/// Narrow allowlist for symbolic/duration enum shorthand `#[serde(alias = "...")]` attributes
/// (NOT legacy field-rename compat shims). Every allowlisted file may use ONLY the exact
/// enumerated shorthand literals listed here.
const SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST: &[(&str, &[&str])] = &[
    (
        "crates/autopilot/src/decision/rules/eval.rs",
        &[">=", ">", "<=", "<", "=="],
    ),
    ("crates/contracts/src/ops/telemetry.rs", &["1m", "5m", "1h"]),
];

/// Extract all double-quoted string literal contents from a single line of Rust code
/// (handling standard `"..."` with backslash escapes and raw `r#"..."#` / `br#"..."#` forms).
fn extract_quoted_string_literals(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len {
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        let is_raw_start = (bytes[i] == b'r'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            || (bytes[i] == b'b'
                && i + 1 < len
                && bytes[i + 1] == b'r'
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
        if is_raw_start {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let start = j + 1;
                let mut k = start;
                let mut closed = false;
                while k < len {
                    if bytes[k] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && k + 1 + h < len && bytes[k + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            out.push(line[start..k].to_owned());
                            i = k + 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    k += 1;
                }
                if closed {
                    continue;
                }
                break;
            }
        }

        if bytes[i] == b'"' {
            let start = i + 1;
            let mut k = start;
            let mut val = String::new();
            while k < len {
                if bytes[k] == b'\\' && k + 1 < len {
                    val.push(bytes[k] as char);
                    val.push(bytes[k + 1] as char);
                    k += 2;
                    continue;
                }
                if bytes[k] == b'"' {
                    out.push(val);
                    i = k + 1;
                    break;
                }
                val.push(bytes[k] as char);
                k += 1;
            }
            if k >= len {
                break;
            }
            continue;
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RustTokenKind {
    Ident(String),
    StringLit(String),
    Punct(char),
}

struct RustToken {
    kind: RustTokenKind,
    line_idx: usize,
}

fn detect_raw_string_prefix(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let start =
        if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
            i + 2
        } else if bytes[i] == b'r' {
            i + 1
        } else {
            return None;
        };
    let mut k = start;
    while k < bytes.len() && bytes[k] == b'#' {
        k += 1;
    }
    if k < bytes.len() && bytes[k] == b'"' {
        Some((k + 1 - i, k - start))
    } else {
        None
    }
}

fn detect_char_lit_len(code: &str, i: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    let quote_idx = if bytes.get(i) == Some(&b'b') && bytes.get(i + 1) == Some(&b'\'') {
        i + 1
    } else if bytes.get(i) == Some(&b'\'') {
        i
    } else {
        return None;
    };
    let rest = &code[quote_idx + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        let (_, _) = chars.next()?;
        let mut count = 0usize;
        for (offset, ch) in chars {
            count += 1;
            if ch == '\'' {
                return Some((quote_idx + 1 - i) + offset + 1);
            }
            if count > 12 {
                return None;
            }
        }
        None
    } else if first != '\'' && first != '\n' && first != '\r' {
        let (offset, next) = chars.next()?;
        if next == '\'' {
            Some((quote_idx + 1 - i) + offset + 1)
        } else {
            None
        }
    } else {
        None
    }
}

/// Tokenize comment-stripped Rust lines into identifiers, string literals, and punctuation
/// while preserving multiline and raw string literal state across line boundaries and always
/// advancing on UTF-8 character boundaries.
fn tokenize_rust_lines(cleaned_lines: &[(usize, String)]) -> Vec<RustToken> {
    enum LitState {
        Code,
        NormalString {
            start_line_idx: usize,
            value: String,
        },
        RawString {
            start_line_idx: usize,
            hashes: usize,
            value: String,
        },
    }

    let mut tokens = Vec::new();
    let mut state = LitState::Code;

    for (line_idx, (_, code)) in cleaned_lines.iter().enumerate() {
        match &mut state {
            LitState::NormalString {
                start_line_idx,
                value,
            } if *start_line_idx != line_idx => value.push('\n'),
            LitState::RawString {
                start_line_idx,
                value,
                ..
            } if *start_line_idx != line_idx => value.push('\n'),
            _ => {}
        }

        let bytes = code.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;

        while i < len {
            match &mut state {
                LitState::RawString {
                    start_line_idx,
                    hashes,
                    value,
                } => {
                    let ch = code[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                    if ch == '"'
                        && i + *hashes <= len
                        && bytes[i..i + *hashes].iter().all(|&b| b == b'#')
                    {
                        i += *hashes;
                        let lit_line = *start_line_idx;
                        let lit_val = std::mem::take(value);
                        tokens.push(RustToken {
                            kind: RustTokenKind::StringLit(lit_val),
                            line_idx: lit_line,
                        });
                        state = LitState::Code;
                    } else {
                        value.push(ch);
                    }
                    continue;
                }
                LitState::NormalString {
                    start_line_idx,
                    value,
                } => {
                    let ch = code[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                    if ch == '\\' {
                        if i < len {
                            let next = code[i..].chars().next().unwrap_or('\0');
                            i += next.len_utf8();
                            value.push('\\');
                            value.push(next);
                        }
                    } else if ch == '"' {
                        let lit_line = *start_line_idx;
                        let lit_val = std::mem::take(value);
                        tokens.push(RustToken {
                            kind: RustTokenKind::StringLit(lit_val),
                            line_idx: lit_line,
                        });
                        state = LitState::Code;
                    } else {
                        value.push(ch);
                    }
                    continue;
                }
                LitState::Code => {}
            }

            let ch = code[i..].chars().next().unwrap_or('\0');
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }

            if let Some((prefix_len, hashes)) = detect_raw_string_prefix(bytes, i) {
                i += prefix_len;
                state = LitState::RawString {
                    start_line_idx: line_idx,
                    hashes,
                    value: String::new(),
                };
                continue;
            }

            if (bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < len
                && bytes[i + 1] == b'"'
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                i += 2;
                state = LitState::NormalString {
                    start_line_idx: line_idx,
                    value: String::new(),
                };
                continue;
            }

            if bytes[i] == b'"' {
                i += 1;
                state = LitState::NormalString {
                    start_line_idx: line_idx,
                    value: String::new(),
                };
                continue;
            }

            if let Some(char_len) = detect_char_lit_len(code, i) {
                i += char_len;
                continue;
            }

            if bytes[i] == b'r'
                && i + 1 < len
                && bytes[i + 1] == b'#'
                && code[i + 2..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_')
            {
                i += 2;
                let start = i;
                while i < len {
                    let c = code[i..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(RustToken {
                    kind: RustTokenKind::Ident(code[start..i].to_owned()),
                    line_idx,
                });
                continue;
            }

            if ch.is_alphabetic() || ch == '_' {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    let c = code[i..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(RustToken {
                    kind: RustTokenKind::Ident(code[start..i].to_owned()),
                    line_idx,
                });
                continue;
            }

            tokens.push(RustToken {
                kind: RustTokenKind::Punct(ch),
                line_idx,
            });
            i += ch.len_utf8();
        }
    }

    tokens
}

/// Find all `alias = ...` entries inside any `#[serde(...)]` attribute (single-line or multiline,
/// including split attribute openers and split assignments, regardless of option order or
/// whitespace). Returns `(line_no, trimmed_line, extracted_literal)`.
fn extract_serde_aliases(
    cleaned_lines: &[(usize, String)],
) -> Vec<(usize, String, Option<String>)> {
    let tokens = tokenize_rust_lines(cleaned_lines);
    let mut hits = Vec::new();
    let mut idx = 0usize;

    while idx < tokens.len() {
        if matches!(tokens[idx].kind, RustTokenKind::Punct('#')) {
            let mut cursor = idx + 1;
            if cursor < tokens.len() && matches!(tokens[cursor].kind, RustTokenKind::Punct('!')) {
                cursor += 1;
            }
            if cursor + 2 < tokens.len()
                && matches!(tokens[cursor].kind, RustTokenKind::Punct('['))
                && matches!(&tokens[cursor + 1].kind, RustTokenKind::Ident(id) if id == "serde")
                && matches!(tokens[cursor + 2].kind, RustTokenKind::Punct('('))
            {
                let mut depth = 1usize;
                let mut k = cursor + 3;
                while k < tokens.len() && depth > 0 {
                    match &tokens[k].kind {
                        RustTokenKind::Punct('(') => {
                            depth += 1;
                            k += 1;
                        }
                        RustTokenKind::Punct(')') => {
                            depth -= 1;
                            k += 1;
                        }
                        RustTokenKind::Ident(id)
                            if depth == 1
                                && id == "alias"
                                && k + 1 < tokens.len()
                                && matches!(tokens[k + 1].kind, RustTokenKind::Punct('=')) =>
                        {
                            let (line_no, ref code) = cleaned_lines[tokens[k].line_idx];
                            let literal = match tokens.get(k + 2).map(|t| &t.kind) {
                                Some(RustTokenKind::StringLit(val)) => {
                                    k += 3;
                                    Some(val.clone())
                                }
                                _ => {
                                    k += 2;
                                    None
                                }
                            };
                            hits.push((line_no, code.trim().to_owned(), literal));
                        }
                        _ => {
                            k += 1;
                        }
                    }
                }
                idx = k;
                continue;
            }
        }
        idx += 1;
    }

    hits
}

/// Return true if a string literal contains a forbidden `"__*"` reserved-sentinel key
/// (allowing only AWS DynamoDB/SQS/IdP wire `"__type"` and `id-vault`'s canonical `SYSTEM_TENANT`).
fn is_forbidden_dunder_sentinel(rel: &str, literal: &str) -> bool {
    // Allow AWS wire `"__type"` standalone or inside static JSON error templates.
    if literal == "__type" {
        return false;
    }
    if let Some(rest) = literal.strip_prefix("{\"__type\":") {
        return rest.contains("\"__");
    }
    // Canonical Wave 13B envelope-encryption DEK tenant identifier in `crates/id-vault/src/tables.rs`.
    if rel == "crates/id-vault/src/tables.rs" && literal == "__system__" {
        return false;
    }
    // Any `"__<ident>..."` sentinel constant (length > 2) is forbidden.
    // Exact 2-byte prefix `"__"` is permitted for fail-closed engine validators (`starts_with("__")`).
    if literal.starts_with("__")
        && literal.len() > 2
        && literal
            .as_bytes()
            .get(2)
            .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

const BANNED_LOCAL_TRANSPORT: &str = concat!("Local", "Transport");
const BANNED_SLAB_META_WAL: &str = concat!("slab_meta", ".wal");
const BANNED_OVERLAY_WAL: &str = concat!(".overlay", ".wal");
const BANNED_OFFLINE_POOL: &str = concat!("Offline", "Pool");
const TABLE_PORTS_REL: &str = "crates/contracts/src/table/ports.rs";

/// Scan a production Rust file for Wave 18 Phase 1 banned legacy residue:
/// - legacy external slab transport, external meta-WAL, and external overlay-WAL sidecars
/// - `#[serde(alias` compat shims (outside exact enum shorthand allowlist)
/// - `"__*"` reserved-sentinel key constants (except AWS wire `"__type"` & `id-vault` `SYSTEM_TENANT`)
fn scan_wave18_legacy_residue(rel: &str, cleaned_lines: &[(usize, String)]) -> (Vec<String>, bool) {
    let mut violations = Vec::new();
    let mut matched_serde_allowlist = false;
    let allowed_aliases = SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST
        .iter()
        .find(|(path, _)| *path == rel)
        .map(|(_, aliases)| *aliases);

    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        for ident in rust_identifiers(&masked) {
            if ident == BANNED_LOCAL_TRANSPORT {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_LOCAL_TRANSPORT}` reference (Law 1 — embedded `BlockTransport` only)"
                ));
            }
        }
        for lit in extract_quoted_string_literals(code) {
            if lit.contains(BANNED_SLAB_META_WAL) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_SLAB_META_WAL}` sidecar reference (Law 1 — embedded `RingLane::MetaWal` only)"
                ));
            }
            if lit.contains(BANNED_OVERLAY_WAL) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_OVERLAY_WAL}` sidecar reference (Law 1 — embedded `RingLane::OverlayWal` only)"
                ));
            }
            if is_forbidden_dunder_sentinel(rel, &lit) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `\"__*\"` reserved-sentinel constant `\"{lit}\"` (Law 3 — use dedicated typed schema/field)"
                ));
            }
        }
    }
    for (line_no, snippet, alias_val) in extract_serde_aliases(cleaned_lines) {
        let permitted = allowed_aliases
            .is_some_and(|allowed| alias_val.as_deref().is_some_and(|v| allowed.contains(&v)));
        if permitted {
            matched_serde_allowlist = true;
        } else {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `#[serde(... alias = ...)]` compat shim `{snippet}` (Law 1 — delete legacy aliases in the same PR)"
            ));
        }
    }
    (violations, matched_serde_allowlist)
}

/// Phase 2 constitutional lock helper (activated once Wave 18A merges):
/// proves `pub trait TablePort` in `crates/contracts/src/table/ports.rs` has no `fn scan(` method.
fn scan_table_port_no_scan(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_table_port = false;
    let mut waiting_brace = false;
    let mut brace_depth: i32 = 0;

    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_table_port && !waiting_brace {
            let idents = rust_identifiers(trimmed);
            if idents.windows(2).any(|w| w == ["trait", "TablePort"]) {
                if trimmed.contains('{') {
                    in_table_port = true;
                    brace_depth = 0;
                } else {
                    waiting_brace = true;
                }
            }
        } else if waiting_brace && trimmed.contains('{') {
            waiting_brace = false;
            in_table_port = true;
            brace_depth = 0;
        }

        if in_table_port {
            let idents = rust_identifiers(trimmed);
            if idents.windows(2).any(|w| w == ["fn", "scan"]) {
                violations.push(format!(
                    "{rel}:{line_no}: `TablePort` must NOT expose `fn scan(` (Law 2 — full-table scan is sealed in `TableScanPort`)"
                ));
            }
            for ch in trimmed.chars() {
                match ch {
                    '{' => brace_depth += 1,
                    '}' => brace_depth -= 1,
                    _ => {}
                }
            }
            if brace_depth <= 0 {
                in_table_port = false;
                brace_depth = 0;
            }
        }
    }
    violations
}

/// Phase 2 constitutional lock helper (activated once Wave 18B merges):
/// proves `apps/*/src/**` (excluding `apps/bench/`) contains zero raw `volume::Store` mutation
/// bypasses (`.raw_store(`, `.commit_kv_ops(`, `.transaction(`, `.transaction_wait(`).
fn scan_apps_no_raw_store_bypass(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    if !rel.starts_with("apps/") || rel.starts_with("apps/bench/") {
        return Vec::new();
    }
    const BANNED_CALLS: &[(&str, &str)] = &[
        (".raw_store(", "raw `volume::Store` handle extraction"),
        (".commit_kv_ops(", "direct `Store::commit_kv_ops` bypass"),
        (".transaction(", "direct `Store::transaction` bypass"),
        (
            ".transaction_wait(",
            "direct `Store::transaction_wait` bypass",
        ),
    ];
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        for &(needle, reason) in BANNED_CALLS {
            if masked.contains(needle) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden {reason} `{needle}` in application binary (Law 2 — route durable KV writes via replicated `KvDurabilityPort`)"
                ));
            }
        }
    }
    violations
}

/// Constitutional Law 1 lock:
/// proves zero purged offline-pool references exist anywhere in production code (zero directory exceptions).
fn scan_zero_offline_pool(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        if rust_identifiers(&masked).contains(&BANNED_OFFLINE_POOL) {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `{BANNED_OFFLINE_POOL}` reference (Law 1 — permanently deleted with zero exceptions; use `:7000` mTLS `AgentAdmin`)"
            ));
        }
    }
    violations
}

#[test]
fn wave18_constitutional_lockdown_meta_guards() {
    let root = workspace_root();
    let mut violations = Vec::new();

    // 1. Doc parity: all 4 constitutional documents carry the 4 Laws & Hard-Cut Gate markers.
    for &(rel, markers) in CONSTITUTIONAL_DOC_MARKERS {
        let path = root.join(rel);
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read constitutional doc {rel}: {e}"));
        for &marker in markers {
            if !content.contains(marker) {
                violations.push(format!(
                    "{rel}: missing required Wave 18 constitutional marker `{marker}`"
                ));
            }
        }
    }

    // 2. Workspace-wide scan enforcing all Wave 18 constitutional locks (Laws 1, 2, 3).
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production Rust files, found {}",
        files.len()
    );
    let mut seen_serde_allowlist = BTreeSet::new();
    let mut saw_table_ports = false;

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);

        let (file_violations, matched_alias_allow) = scan_wave18_legacy_residue(rel, &cleaned);
        if matched_alias_allow {
            seen_serde_allowlist.insert(rel.as_str());
        }
        violations.extend(file_violations);

        if rel == TABLE_PORTS_REL {
            saw_table_ports = true;
            violations.extend(scan_table_port_no_scan(rel, &cleaned));
        }
        violations.extend(scan_apps_no_raw_store_bypass(rel, &cleaned));
        violations.extend(scan_zero_offline_pool(rel, &cleaned));
    }

    assert!(
        saw_table_ports,
        "expected `{TABLE_PORTS_REL}` to exist in production Rust files"
    );

    for &(entry, _) in SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST {
        if !seen_serde_allowlist.contains(entry) {
            violations.push(format!(
                "stale SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST entry `{entry}` has no matching `#[serde(alias` — remove it"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Wave 18 constitutional lockdown meta-guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave18_meta_guard_detectors_catch_synthetic_violations() {
    // 1. Phase 1 legacy residue & `"__*"` sentinel detector.
    let legacy_sample = format!(
        r####"
        // {BANNED_LOCAL_TRANSPORT}, "{BANNED_SLAB_META_WAL}", "{BANNED_OVERLAY_WAL}", "__quota__" in comments are ignored.
        use replication::{BANNED_LOCAL_TRANSPORT};
        const WAL_A: &str = "dir/{BANNED_SLAB_META_WAL}";
        const WAL_B: &str = "pool.img{BANNED_OVERLAY_WAL}";
        const BAD_SENTINEL_1: &str = "__quota__";
        const BAD_SENTINEL_2: &str = "__demo_sentinel_key";
        const OK_AWS_WIRE: &str = "__type";
        const OK_AWS_JSON: &[u8] = br#"{{"__type":"InternalServerError"}}"#;
        const OK_PREFIX_CHECK: &str = "__";
        #[derive(Deserialize)]
        struct CompatShim {{
            #[serde(alias = "old_field")]
            new_field: String,
            #[serde(default = "default_bind", alias = "pg_addr")]
            bind: String,
            #[serde(
                default = "default_api",
                alias = "data_api_addr"
            )]
            data_api_bind: String,
            #
            [
                serde
                (
                    alias = "split_opener_alias"
                )
            ]
            split_opener_field: String,
            #[serde(
                alias // comment after alias survives rustfmt
                =
                "split_assign_alias"
            )]
            split_assign_field: String,
            #[serde(rename = r#"quote: " café"#)]
            unicode_raw_rename: String,
            #[serde(default)]
            alias: String,
        }}
        const NOT_AN_ATTR: &str = "#[serde(default, alias = \"ignored_string\")]";
        const RAW_NOT_AN_ATTR: &str = r###"quote: " #[serde(alias = "ignored_raw")]"###;
        const MULTILINE_RAW_NOT_AN_ATTR: &str = r###"
            #[serde(alias = "ignored_multiline_raw")]
        "###;
        const MULTILINE_STR_NOT_AN_ATTR: &str = "line 1
            #[serde(alias = \"ignored_multiline_str\")]
        ";
        const CHAR_QUOTE: char = '"';
        #[serde(alias = "after_char_quote")]
        struct AfterCharQuote;
        #[cfg(test)]
        const TEST_ONLY_SENTINEL: &str = "__gc__";
    "####
    );
    let legacy_cleaned = strip_rust_comments(&extract_production_lines(&legacy_sample));
    let (legacy_hits, matched_allow) =
        scan_wave18_legacy_residue("crates/demo/src/lib.rs", &legacy_cleaned);
    assert!(!matched_allow);
    assert_eq!(
        legacy_hits.len(),
        11,
        "expected 11 legacy residue hits (legacy transport, meta-WAL, overlay-WAL, 2 __* sentinels, 6 serde aliases): {legacy_hits:?}"
    );

    // 1b. Verify allowlisted enum shorthand aliases match their exact values across line breaks
    //     while rejecting mixed disallowed aliases in the same attribute.
    let allowlist_sample = r#"
        #[derive(Deserialize)]
        enum Op {
            #[serde(
                alias // comment
                =
                ">=",
                alias = "=="
            )]
            Gte,
        }
    "#;
    let allowlist_cleaned = strip_rust_comments(&extract_production_lines(allowlist_sample));
    let (allow_hits, allow_matched) = scan_wave18_legacy_residue(
        "crates/autopilot/src/decision/rules/eval.rs",
        &allowlist_cleaned,
    );
    assert!(
        allow_matched,
        "expected allowlist match for split shorthand aliases"
    );
    assert!(
        allow_hits.is_empty(),
        "expected no violations for allowlisted split shorthand aliases: {allow_hits:?}"
    );

    let mixed_sample = r#"
        #[derive(Deserialize)]
        enum Op {
            #[serde(alias = ">=", alias = "legacy_gte")]
            Gte,
        }
    "#;
    let mixed_cleaned = strip_rust_comments(&extract_production_lines(mixed_sample));
    let (mixed_hits, mixed_matched) = scan_wave18_legacy_residue(
        "crates/autopilot/src/decision/rules/eval.rs",
        &mixed_cleaned,
    );
    assert!(mixed_matched);
    assert_eq!(
        mixed_hits.len(),
        1,
        "only the non-allowlisted alias in a multi-alias attribute should fail: {mixed_hits:?}"
    );

    // 2. Phase 2 helper: TablePort scan-ban detector.
    let port_sample = r#"
        pub trait TablePort: Send + Sync {
            fn get_item(&self) -> Result<()>;
            fn scan(&self, req: &ScanReq) -> Result<ScanResp>;
        }
        pub trait TableScanPort: Send + Sync {
            fn scan(&self, req: &ScanReq) -> Result<ScanResp>;
        }
    "#;
    let port_cleaned = strip_rust_comments(&extract_production_lines(port_sample));
    let port_hits = scan_table_port_no_scan("crates/contracts/src/table/ports.rs", &port_cleaned);
    assert_eq!(
        port_hits.len(),
        1,
        "only `TablePort::scan` should fail, not `TableScanPort::scan`: {port_hits:?}"
    );

    // 3. Phase 2 helper: apps/* raw-store bypass detector (excluding apps/bench).
    let app_sample = r#"
        fn bad(pool: &Pool, store: &Store) {
            let s = pool.raw_store();
            let _ = s.commit_kv_ops(&[]);
            let _ = store.transaction(|_| Ok(()));
            let _ = store.transaction_wait(dur, |_| Ok(()));
        }
    "#;
    let app_cleaned = strip_rust_comments(&extract_production_lines(app_sample));
    let app_hits = scan_apps_no_raw_store_bypass("apps/agent/src/bad.rs", &app_cleaned);
    assert_eq!(
        app_hits.len(),
        4,
        "expected 4 raw-store bypass hits in apps/agent: {app_hits:?}"
    );
    assert!(
        scan_apps_no_raw_store_bypass("apps/bench/src/main.rs", &app_cleaned).is_empty(),
        "apps/bench must remain excluded"
    );

    // 4. Phase 2 lock: zero-exception offline-pool detector.
    let offline_sample = format!(
        r#"
        // {BANNED_OFFLINE_POOL} in comments is ignored.
        use pool::{BANNED_OFFLINE_POOL};
        fn open() {{ let _ = {BANNED_OFFLINE_POOL}::open(); }}
    "#
    );
    let offline_cleaned = strip_rust_comments(&extract_production_lines(&offline_sample));
    let offline_hits = scan_zero_offline_pool("apps/cli/src/storage/mod.rs", &offline_cleaned);
    assert_eq!(
        offline_hits.len(),
        2,
        "expected 2 purged offline-pool hits: {offline_hits:?}"
    );
}
