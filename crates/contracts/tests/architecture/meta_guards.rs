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
    "apps/agent/src/lifecycle/promote/types.rs",
    "apps/controller/src/consensus/dispatcher.rs",
    "apps/gw-nfs/src/gateway.rs",
    "crates/gateway-kit/src/supervisor.rs",
    "crates/model/src/exec.rs",
    "crates/model/src/io/trace/tail.rs",
    "crates/nfs/src/server/mod.rs",
    "crates/nfs/src/server/reads.rs",
    "crates/replication/src/quorum/coordinator.rs",
    "crates/transport/src/bootstrap/strategy.rs",
    "crates/transport/src/metrics/server.rs",
    "crates/transport/src/server/listener/accept.rs",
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
