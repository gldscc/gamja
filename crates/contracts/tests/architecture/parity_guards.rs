//! Cross-boundary SSOT parity CI meta-guards:
//! 2. Web <-> Rust `x-gamja-*` HTTP header parity (`crates/dashboard/web/src` <-> `crates/contracts/src/headers.rs`)
//! 5. Agent `__gamja_*` state namespace <-> mTLS Transport RBAC parity (`apps/agent` <-> `crates/transport/src/server/rbac.rs`)

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, rust_identifiers, strip_rust_comments, workspace_root,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const HEADERS_SSOT_REL: &str = "crates/contracts/src/headers.rs";
const WEB_SRC_REL: &str = "crates/dashboard/web/src";
const AGENT_SERVICES_REL: &str = "apps/agent/src/runtime/start/services.rs";
const TRANSPORT_RBAC_REL: &str = "crates/transport/src/server/rbac.rs";
const LEGACY_DUMMY_NAMESPACES: &[&str] = &["branches", "projections", "autorag"];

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

/// Extract the brace-delimited body of `fn <fn_name>(...)` from cleaned production lines.
fn extract_fn_body(cleaned_lines: &[(usize, String)], fn_name: &str) -> String {
    let needle = format!("fn {fn_name}");
    let mut start_idx = None;
    for (idx, (_, line)) in cleaned_lines.iter().enumerate() {
        let masked = mask_rust_string_literals(line);
        if let Some(pos) = masked.find(&needle) {
            let after = &masked[pos + needle.len()..];
            if after.starts_with('(') || after.starts_with('<') || after.starts_with(' ') {
                start_idx = Some(idx);
                break;
            }
        }
    }
    let start = start_idx.unwrap_or_else(|| panic!("could not locate `fn {fn_name}`"));
    let mut body = String::new();
    let mut depth: i32 = 0;
    let mut saw_open = false;

    for (_, line) in &cleaned_lines[start..] {
        body.push_str(line);
        body.push('\n');
        let masked = mask_rust_string_literals(line);
        for ch in masked.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    saw_open = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if saw_open && depth <= 0 {
            break;
        }
    }
    assert!(saw_open, "fn {fn_name} body had no opening brace");
    body
}

/// Collect all `const <IDENT>: &str = "__gamja_...";` declarations from production Rust sources.
fn collect_gamja_namespace_consts(
    files: &[(String, PathBuf)],
    prefix_filter: &str,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (rel, path) in files {
        if !rel.starts_with(prefix_filter) {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod);
        let joined: String = cleaned
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for stmt in joined.split(';') {
            let s = stmt.trim();
            if !s.contains("const ") || !s.contains("\"__gamja_") {
                continue;
            }
            let Some((_, after_const)) = s.split_once("const ") else {
                continue;
            };
            let Some(ident) = rust_identifiers(after_const).into_iter().next() else {
                continue;
            };
            let Some((_, rhs)) = s.split_once('=') else {
                continue;
            };
            if let Some(ns) = extract_first_double_quoted(rhs)
                && ns.starts_with("__gamja_")
            {
                map.insert(ident.to_owned(), ns);
            }
        }
    }
    map
}

/// Extract every `"__gamja_*"` namespace registered in `apps/agent`'s `build_state_services`.
fn parse_agent_registered_gamja_namespaces(
    fn_body: &str,
    const_to_ns: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut registered = BTreeSet::new();
    let masked = mask_rust_string_literals(fn_body);

    for ident in rust_identifiers(&masked) {
        if let Some(ns) = const_to_ns.get(ident) {
            registered.insert(ns.clone());
        }
    }
    for lit in extract_all_double_quoted(fn_body) {
        if lit.starts_with("__gamja_") {
            registered.insert(lit);
        }
    }
    registered
}

fn extract_all_double_quoted(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        i = start;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                out.push(text[start..i].to_owned());
                i += 1;
                break;
            }
            i += 1;
        }
    }
    out
}

/// Parse local `const <ALIAS>: &str = <PATH_OR_LITERAL>;` bindings inside `state_namespace_access`.
fn parse_local_ns_aliases(
    fn_body: &str,
    const_to_ns: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut aliases = const_to_ns.clone();
    for stmt in fn_body.split(';') {
        let s = stmt.trim();
        let Some((_, after_const)) = s.split_once("const ") else {
            continue;
        };
        let Some(alias) = rust_identifiers(after_const).into_iter().next() else {
            continue;
        };
        let Some((_, rhs)) = s.split_once('=') else {
            continue;
        };
        if let Some(lit) = extract_first_double_quoted(rhs)
            && lit.starts_with("__gamja_")
        {
            aliases.insert(alias.to_owned(), lit);
        } else if let Some(target_ident) = rust_identifiers(rhs).last()
            && let Some(ns) = const_to_ns.get(*target_ident)
        {
            aliases.insert(alias.to_owned(), ns.clone());
        }
    }
    aliases
}

/// Extract the brace-delimited `match role { ... }` block inside `state_namespace_access`.
fn extract_match_role_block(fn_body: &str) -> String {
    let start = fn_body
        .find("match role")
        .unwrap_or_else(|| panic!("state_namespace_access must contain `match role`"));
    let rest = &fn_body[start..];
    let open = rest
        .find('{')
        .unwrap_or_else(|| panic!("`match role` must have opening brace"));
    let mut depth: i32 = 0;
    for (idx, ch) in rest[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return rest[open + 1..open + idx].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unclosed `match role` block in state_namespace_access");
}

struct RbacMatrixAudit {
    /// `__gamja_*` namespace -> non-Controller `PeerRole` names explicitly granting `Some(...)`.
    non_controller_grants: BTreeMap<String, BTreeSet<String>>,
    /// Any legacy dummy namespace (`"branches"`, `"projections"`, `"autorag"`) found in `match role`.
    legacy_dummy_grants: Vec<String>,
}

fn audit_state_namespace_access_matrix(
    fn_body: &str,
    const_to_ns: &BTreeMap<String, String>,
) -> RbacMatrixAudit {
    let aliases = parse_local_ns_aliases(fn_body, const_to_ns);
    let match_role_body = extract_match_role_block(fn_body);

    let mut non_controller_grants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut legacy_dummy_grants = Vec::new();

    // Verify ZERO legacy dummy namespaces appear anywhere in `match role { ... }` grant arms.
    for lit in extract_all_double_quoted(&match_role_body) {
        if LEGACY_DUMMY_NAMESPACES.contains(&lit.as_str()) {
            legacy_dummy_grants.push(format!(
                "legacy dummy namespace `{lit}` must not appear in `state_namespace_access` role arms"
            ));
        }
    }

    // Split `match role` into per-role top-level arms (`PeerRole::<Name> => ...`).
    let mut current_role: Option<String> = None;
    let mut arm_buf = String::new();
    let mut depth: i32 = 0;

    let flush_role_arm =
        |role: &str,
         body: &str,
         aliases: &BTreeMap<String, String>,
         grants: &mut BTreeMap<String, BTreeSet<String>>| {
            if role == "Controller" {
                return;
            }
            // Inspect every sub-arm (`<pat> => <expr>`) inside this role's `match ns { ... }`.
            // Split on `,` at inner brace depth 0 after entering `match ns {`.
            let sub_body = if let Some(pos) = body.find("match ns") {
                let after = &body[pos..];
                if let Some(open) = after.find('{')
                    && let Some(close) = after.rfind('}')
                    && close > open
                {
                    &after[open + 1..close]
                } else {
                    body
                }
            } else {
                body
            };

            for sub_arm in split_top_level_arms(sub_body) {
                let Some((pat, rhs)) = sub_arm.split_once("=>") else {
                    continue;
                };
                if !rhs.contains("Some(") {
                    continue;
                }
                let masked_pat = mask_rust_string_literals(pat);
                for ident in rust_identifiers(&masked_pat) {
                    if let Some(ns) = aliases.get(ident) {
                        grants
                            .entry(ns.clone())
                            .or_default()
                            .insert(role.to_owned());
                    }
                }
                for lit in extract_all_double_quoted(pat) {
                    if lit.starts_with("__gamja_") {
                        grants.entry(lit).or_default().insert(role.to_owned());
                    }
                }
            }
        };

    for line in match_role_body.lines() {
        let trimmed = line.trim();
        if depth == 0
            && let Some(after_peer) = trimmed.strip_prefix("PeerRole::")
            && let Some((lhs, rhs)) = after_peer.split_once("=>")
        {
            if let Some(prev_role) = current_role.take() {
                flush_role_arm(&prev_role, &arm_buf, &aliases, &mut non_controller_grants);
                arm_buf.clear();
            }
            let role_name = rust_identifiers(lhs)
                .into_iter()
                .next()
                .unwrap_or("Unknown")
                .to_owned();
            current_role = Some(role_name);
            arm_buf.push_str(rhs);
            arm_buf.push('\n');
        } else if current_role.is_some() {
            arm_buf.push_str(trimmed);
            arm_buf.push('\n');
        }

        let masked = mask_rust_string_literals(trimmed);
        for ch in masked.chars() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        }
    }
    if let Some(last_role) = current_role.take() {
        flush_role_arm(&last_role, &arm_buf, &aliases, &mut non_controller_grants);
    }

    RbacMatrixAudit {
        non_controller_grants,
        legacy_dummy_grants,
    }
}

fn split_top_level_arms(block: &str) -> Vec<String> {
    let mut arms = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut in_str = false;

    for ch in block.chars() {
        if in_str {
            cur.push(ch);
            if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                paren += 1;
                cur.push(ch);
            }
            ')' => {
                paren -= 1;
                cur.push(ch);
            }
            '{' => {
                brace += 1;
                cur.push(ch);
            }
            '}' => {
                brace -= 1;
                cur.push(ch);
            }
            ',' if paren == 0 && brace == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    arms.push(t.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        arms.push(t.to_owned());
    }
    arms
}

#[test]
fn agent_internal_state_namespace_rbac_parity() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);

    let contracts_ns = collect_gamja_namespace_consts(&files, "crates/contracts/src/");
    let mut all_ns_consts = contracts_ns.clone();
    all_ns_consts.extend(collect_gamja_namespace_consts(&files, "apps/agent/src/"));
    assert!(
        contracts_ns.len() >= 5,
        "expected >= 5 __gamja_* state namespace constants in crates/contracts/src/, found {contracts_ns:?}"
    );

    let agent_src = model::fs::read_text(&root.join(AGENT_SERVICES_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {AGENT_SERVICES_REL}: {e}"));
    let agent_cleaned = strip_rust_comments(&extract_production_lines(&agent_src));
    let build_state_body = extract_fn_body(&agent_cleaned, "build_state_services");
    let registered = parse_agent_registered_gamja_namespaces(&build_state_body, &all_ns_consts);
    assert!(
        registered.len() >= 5,
        "expected >= 5 registered __gamja_* namespaces in {AGENT_SERVICES_REL}, found {registered:?}"
    );

    let rbac_src = model::fs::read_text(&root.join(TRANSPORT_RBAC_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {TRANSPORT_RBAC_REL}: {e}"));
    let rbac_cleaned = strip_rust_comments(&extract_production_lines(&rbac_src));
    let rbac_body = extract_fn_body(&rbac_cleaned, "state_namespace_access");
    let audit = audit_state_namespace_access_matrix(&rbac_body, &all_ns_consts);

    let mut violations = audit.legacy_dummy_grants;

    // Every contracts `__gamja_*` constant must be wired in Agent `build_state_services`.
    for (ident, ns) in &contracts_ns {
        if !registered.contains(ns) {
            violations.push(format!(
                "contracts namespace `{ident}` ({ns:?}) is not registered in {AGENT_SERVICES_REL}::build_state_services"
            ));
        }
    }

    // Every Agent-registered `__gamja_*` namespace must be mapped in `rbac.rs::state_namespace_access`
    // for at least one non-Controller PeerRole.
    for ns in &registered {
        let granted_roles = audit.non_controller_grants.get(ns);
        if granted_roles.is_none_or(BTreeSet::is_empty) {
            violations.push(format!(
                "Agent state namespace {ns:?} registered in {AGENT_SERVICES_REL} has ZERO non-Controller PeerRole grants in {TRANSPORT_RBAC_REL}::state_namespace_access"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Agent __gamja_* <-> mTLS Transport RBAC parity violations ({}):\n  - {}",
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

    // Agent <-> Transport RBAC parity detector
    let mut consts = BTreeMap::new();
    consts.insert("BRANCH_STATE_NS".to_owned(), "__gamja_branch".to_owned());
    consts.insert("NEW_STATE_NS".to_owned(), "__gamja_new".to_owned());

    let synthetic_rbac = r#"
        fn state_namespace_access(role: PeerRole, ns: &str) -> Option<bool> {
            const BRANCH_NS: &str = contracts::branch::BRANCH_STATE_NS;
            match role {
                PeerRole::Console => match ns {
                    BRANCH_NS | "branches" => Some(false),
                    _ => None,
                },
                PeerRole::Controller => Some(false),
                _ => None,
            }
        }
    "#;
    let rbac_cleaned = strip_rust_comments(&extract_production_lines(synthetic_rbac));
    let body = extract_fn_body(&rbac_cleaned, "state_namespace_access");
    let audit = audit_state_namespace_access_matrix(&body, &consts);
    assert!(
        audit
            .non_controller_grants
            .get("__gamja_branch")
            .is_some_and(|roles| roles.contains("Console"))
    );
    assert!(!audit.non_controller_grants.contains_key("__gamja_new"));
    assert_eq!(audit.legacy_dummy_grants.len(), 1);
}
