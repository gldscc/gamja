//! Executable Architecture Constitution for the Gamja workspace.
//!
//! Enforces Clean Architecture layer boundaries, domain isolation invariants,
//! workspace dependency SSOT, banned crates, Magic registry centralization,
//! and production hygiene rules on every `cargo nextest run`.
#![forbid(unsafe_code)]

use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROD_FILE_LOC: usize = 620;

/// Strict Clean Architecture layer hierarchy.
///
/// Normal workspace dependencies must flow downward (`member.layer >= dep.layer`).
/// `L6Binaries` must strictly depend on lower layers (`member.layer > dep.layer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    L0Foundation = 0,
    L1Contracts = 1,
    L2CoreAndTransport = 2,
    L3StorageFabric = 3,
    L4PoolAndControl = 4,
    L5Protocols = 5,
    L6Binaries = 6,
}

/// Complete declarative classification of every workspace member.
///
/// Adding a new crate without classifying it here fails the constitution test.
const WORKSPACE_LAYERS: &[(&str, Layer)] = &[
    // L0: Zero-business-logic foundation primitives
    ("model", Layer::L0Foundation),
    // L1: Boundary contracts, crypto/PKI, erasure, SIMD vector kernels, streaming framing
    ("contracts", Layer::L1Contracts),
    ("pki", Layer::L1Contracts),
    ("erasure", Layer::L1Contracts),
    ("vector", Layer::L1Contracts),
    ("streaming", Layer::L1Contracts),
    // L2: Single-node storage core & wire transport (cross-isolated via domain rules)
    ("volume", Layer::L2CoreAndTransport),
    ("kv", Layer::L2CoreAndTransport),
    ("metadata", Layer::L2CoreAndTransport),
    ("placement", Layer::L2CoreAndTransport),
    ("transport", Layer::L2CoreAndTransport),
    // L3: Storage fabric engines
    ("branch", Layer::L3StorageFabric),
    ("replication", Layer::L3StorageFabric),
    ("filesystem", Layer::L3StorageFabric),
    ("objects", Layer::L3StorageFabric),
    ("table", Layer::L3StorageFabric),
    // L4: Multi-device pool & control-plane services
    ("pool", Layer::L4PoolAndControl),
    ("auth", Layer::L4PoolAndControl),
    ("autopilot", Layer::L4PoolAndControl),
    ("gateway-kit", Layer::L4PoolAndControl),
    ("dashboard", Layer::L4PoolAndControl),
    ("hooks", Layer::L4PoolAndControl),
    // L5: Stateless protocol wire adapters
    ("s3", Layer::L5Protocols),
    ("nfs", Layer::L5Protocols),
    ("registry", Layer::L5Protocols),
    ("webdav", Layer::L5Protocols),
    // L6: MSA binaries & benchmark CLI
    ("gamja", Layer::L6Binaries),
    ("gamja-agent", Layer::L6Binaries),
    ("gamja-autopilot", Layer::L6Binaries),
    ("gamja-console", Layer::L6Binaries),
    ("gamja-controller", Layer::L6Binaries),
    ("gamja-csi", Layer::L6Binaries),
    ("gamja-gw-nfs", Layer::L6Binaries),
    ("gamja-gw-registry", Layer::L6Binaries),
    ("gamja-gw-s3", Layer::L6Binaries),
    ("gamja-gw-table", Layer::L6Binaries),
    ("gamja-gw-webdav", Layer::L6Binaries),
    ("bench", Layer::L6Binaries),
];

const STORAGE_ENGINES: &[&str] = &[
    "volume",
    "kv",
    "metadata",
    "placement",
    "branch",
    "replication",
    "filesystem",
    "objects",
    "table",
    "pool",
];

const STORAGE_CORE_NO_JSON: &[&str] = &[
    "volume",
    "kv",
    "metadata",
    "branch",
    "replication",
    "filesystem",
    "objects",
    "table",
    "vector",
    "erasure",
];

const PROTOCOL_AND_CONTROL: &[&str] = &[
    "transport",
    "gateway-kit",
    "hooks",
    "auth",
    "autopilot",
    "dashboard",
    "s3",
    "nfs",
    "registry",
    "webdav",
];

const PROTOCOL_GATEWAYS: &[&str] = &[
    "s3",
    "nfs",
    "registry",
    "webdav",
    "gamja-gw-s3",
    "gamja-gw-nfs",
    "gamja-gw-registry",
    "gamja-gw-webdav",
    "gamja-gw-table",
];

const BANNED_CRATES: &[&str] = &["reqwest", "percent-encoding"];

/// Narrow explicit allowlist for SIMD kernel dispatch/intrinsics exceeding 620 LOC.
const PROD_LOC_ALLOWLIST: &[&str] = &[
    "crates/vector/src/simd/mod.rs",
    "crates/vector/src/simd/avx2.rs",
    "crates/vector/src/simd/avx512.rs",
    "crates/vector/src/simd/neon.rs",
];

struct MemberMeta {
    name: String,
    manifest_path: PathBuf,
    normal_deps: Vec<String>,
    all_deps: Vec<(String, String)>,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|e| panic!("workspace root must resolve: {e}"))
}

fn load_workspace_members(root: &Path) -> BTreeMap<String, MemberMeta> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version=1"])
        .output()
        .unwrap_or_else(|e| panic!("failed to execute cargo metadata: {e}"));
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("cargo metadata stdout must be valid JSON: {e}"));
    let packages = json["packages"]
        .as_array()
        .unwrap_or_else(|| panic!("cargo metadata must include packages array"));

    let mut members = BTreeMap::new();
    for pkg in packages {
        let name = pkg["name"]
            .as_str()
            .unwrap_or_else(|| panic!("package name must be string"))
            .to_owned();
        let manifest_path = PathBuf::from(
            pkg["manifest_path"]
                .as_str()
                .unwrap_or_else(|| panic!("manifest_path must be string")),
        );
        let mut normal_deps = Vec::new();
        let mut all_deps = Vec::new();
        for dep in pkg["dependencies"]
            .as_array()
            .unwrap_or_else(|| panic!("dependencies must be array"))
        {
            let dep_name = dep["name"]
                .as_str()
                .unwrap_or_else(|| panic!("dependency name must be string"))
                .to_owned();
            let kind = dep["kind"].as_str().unwrap_or("normal").to_owned();
            if kind == "normal" {
                normal_deps.push(dep_name.clone());
            }
            all_deps.push((dep_name, kind));
        }
        members.insert(
            name.clone(),
            MemberMeta {
                name,
                manifest_path,
                normal_deps,
                all_deps,
            },
        );
    }
    members
}

fn transitive_workspace_deps(
    start: &str,
    members: &BTreeMap<String, MemberMeta>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(pkg) = members.get(start) {
        for dep in &pkg.normal_deps {
            if members.contains_key(dep) && visited.insert(dep.clone()) {
                queue.push_back(dep.clone());
            }
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(pkg) = members.get(&curr) {
            for dep in &pkg.normal_deps {
                if members.contains_key(dep) && visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited
}

fn assert_forbidden_deps(
    crate_name: &str,
    deps: &BTreeSet<String>,
    forbidden: &[&str],
    violations: &mut Vec<String>,
) {
    for &ban in forbidden {
        if deps.contains(ban) {
            violations.push(format!(
                "domain isolation violation: `{crate_name}` transitively depends on forbidden `{ban}`"
            ));
        }
    }
}

#[test]
fn layer_constitution_and_domain_isolation() {
    let root = workspace_root();
    let members = load_workspace_members(&root);

    let mut layer_map = BTreeMap::new();
    for &(name, layer) in WORKSPACE_LAYERS {
        assert!(
            layer_map.insert(name, layer).is_none(),
            "duplicate crate `{name}` in WORKSPACE_LAYERS"
        );
    }

    let mut violations = Vec::new();

    // 1. Every workspace member must be explicitly classified (and no stale entries).
    for name in members.keys() {
        if !layer_map.contains_key(name.as_str()) {
            violations.push(format!(
                "unclassified workspace member `{name}` — classify it in WORKSPACE_LAYERS"
            ));
        }
    }
    for &name in layer_map.keys() {
        if !members.contains_key(name) {
            violations.push(format!(
                "stale classification `{name}` in WORKSPACE_LAYERS (not in workspace)"
            ));
        }
    }

    // 2. Strict downward-only normal dependency DAG.
    for pkg in members.values() {
        let Some(&member_layer) = layer_map.get(pkg.name.as_str()) else {
            continue;
        };
        for dep in &pkg.normal_deps {
            let Some(&dep_layer) = layer_map.get(dep.as_str()) else {
                continue;
            };
            if member_layer < dep_layer {
                violations.push(format!(
                    "upward layer violation: `{}` ({member_layer:?}) depends on `{dep}` ({dep_layer:?})",
                    pkg.name
                ));
            }
            if member_layer == Layer::L6Binaries && dep_layer == Layer::L6Binaries {
                violations.push(format!(
                    "binary-to-binary violation: `{}` depends on `{dep}`",
                    pkg.name
                ));
            }
        }
    }

    // 3. Domain isolation invariants on transitive normal dependency graph.
    let branch_deps = transitive_workspace_deps("branch", &members);
    let branch_allowed: BTreeSet<&str> = ["model", "contracts", "volume"].into_iter().collect();
    for dep in &branch_deps {
        if !branch_allowed.contains(dep.as_str()) {
            violations.push(format!(
                "branch isolation violation: `branch` depends on `{dep}` (allowed: {branch_allowed:?})"
            ));
        }
    }

    let repl_deps = transitive_workspace_deps("replication", &members);
    assert_forbidden_deps(
        "replication",
        &repl_deps,
        &[
            "pool",
            "branch",
            "filesystem",
            "objects",
            "table",
            "transport",
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    let table_deps = transitive_workspace_deps("table", &members);
    assert_forbidden_deps(
        "table",
        &table_deps,
        &[
            "pool",
            "replication",
            "filesystem",
            "objects",
            "transport",
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    let pki_deps = transitive_workspace_deps("pki", &members);
    assert_forbidden_deps(
        "pki",
        &pki_deps,
        &["transport", "gateway-kit"],
        &mut violations,
    );

    let transport_deps = transitive_workspace_deps("transport", &members);
    assert_forbidden_deps(
        "transport",
        &transport_deps,
        STORAGE_ENGINES,
        &mut violations,
    );
    assert_forbidden_deps(
        "transport",
        &transport_deps,
        &[
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    for &engine in STORAGE_ENGINES {
        let deps = transitive_workspace_deps(engine, &members);
        assert_forbidden_deps(engine, &deps, PROTOCOL_AND_CONTROL, &mut violations);
    }

    let gateway_forbidden_storage: &[&str] = &[
        "pool",
        "replication",
        "volume",
        "kv",
        "metadata",
        "filesystem",
        "objects",
        "branch",
        "erasure",
        "table",
        "vector",
    ];
    for &gw in PROTOCOL_GATEWAYS {
        let deps = transitive_workspace_deps(gw, &members);
        assert_forbidden_deps(gw, &deps, gateway_forbidden_storage, &mut violations);
    }

    assert!(
        violations.is_empty(),
        "Architecture layer/isolation violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

fn is_dependency_section(section: &str) -> bool {
    let trimmed = section.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    matches!(
        inner,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    ) || inner.ends_with(".dependencies")
        || inner.ends_with(".dev-dependencies")
        || inner.ends_with(".build-dependencies")
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

#[test]
fn workspace_dependency_ssot_and_banned_crates() {
    let root = workspace_root();
    let members = load_workspace_members(&root);
    let mut violations = Vec::new();

    // 1. Every external dependency in every member Cargo.toml must use `workspace = true`.
    for pkg in members.values() {
        let content = model::fs::read_text(&pkg.manifest_path, MAX_MANIFEST_BYTES)
            .expect("member Cargo.toml must be readable UTF-8");
        let rel = pkg
            .manifest_path
            .strip_prefix(&root)
            .unwrap_or(&pkg.manifest_path);
        let mut in_dep_section = false;
        let mut sub_dep_table = false;
        let mut brace_depth: i32 = 0;

        for (idx, raw_line) in content.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if brace_depth == 0 && line.starts_with('[') && line.ends_with(']') {
                in_dep_section = is_dependency_section(line);
                // Detect sub-table entries like `[dependencies.foo]`
                sub_dep_table = !in_dep_section
                    && (line.starts_with("[dependencies.")
                        || line.starts_with("[dev-dependencies.")
                        || line.starts_with("[build-dependencies."));
                continue;
            }

            if sub_dep_table {
                if let Some((k, _)) = line.split_once('=')
                    && matches!(k.trim(), "version" | "git")
                {
                    violations.push(format!(
                        "{}:{}: pinned dependency `{line}` must use `workspace = true`",
                        rel.display(),
                        idx + 1
                    ));
                }
                continue;
            }

            if !in_dep_section {
                continue;
            }

            if brace_depth == 0
                && let Some((lhs, rhs)) = line.split_once('=')
            {
                let key = lhs.trim();
                let val = rhs.trim();
                let is_workspace = key.ends_with(".workspace") || val.contains("workspace = true");
                let is_path = val.contains("path =");
                if !is_workspace
                    && !is_path
                    && (val.starts_with('"') || val.contains("version =") || val.contains("git ="))
                {
                    violations.push(format!(
                        "{}:{}: external dependency `{key}` must use `workspace = true` (found `{val}`)",
                        rel.display(),
                        idx + 1
                    ));
                }
            }

            for ch in line.chars() {
                match ch {
                    '{' => brace_depth += 1,
                    '}' => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
            }
        }
    }

    // 2. Zero banned crates (`reqwest`, `percent-encoding`) anywhere in workspace metadata.
    for pkg in members.values() {
        for (dep_name, kind) in &pkg.all_deps {
            if BANNED_CRATES.contains(&dep_name.as_str()) {
                violations.push(format!(
                    "banned crate `{dep_name}` found in `{}` ({kind} dependencies)",
                    pkg.name
                ));
            }
        }
    }

    // Also verify deny.toml locks the same banned crates.
    let deny_toml = model::fs::read_text(&root.join("deny.toml"), MAX_MANIFEST_BYTES)
        .expect("deny.toml must be readable");
    for &banned in BANNED_CRATES {
        let needle = format!("crate = \"{banned}\"");
        if !deny_toml.contains(&needle) {
            violations.push(format!(
                "deny.toml must explicitly ban `{banned}` with `{needle}`"
            ));
        }
    }

    // 3. Zero `serde_json` in storage-core `[dependencies]` (pool's external backup
    //    manifest verification is the only documented storage exception).
    for &core_crate in STORAGE_CORE_NO_JSON {
        let pkg = members
            .get(core_crate)
            .unwrap_or_else(|| panic!("expected storage-core crate `{core_crate}` in workspace"));
        if pkg.normal_deps.iter().any(|d| d == "serde_json") {
            violations.push(format!(
                "storage-core JSON ban violation: `{core_crate}` has `serde_json` in [dependencies]"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Workspace dependency SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_test_only_file(rel: &str) -> bool {
    let file_name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    rel.contains("/tests/")
        || rel.contains("/benches/")
        || rel.contains("/test_support/")
        || rel.contains("/test_helpers/")
        || file_name == "tests.rs"
        || file_name.ends_with("_tests.rs")
        || file_name == "test_support.rs"
        || file_name == "test_helpers.rs"
}

fn is_cfg_test_attr(trimmed: &str) -> bool {
    trimmed.starts_with("#[cfg(test)]")
        || (trimmed.starts_with("#[cfg(all(") && trimmed.contains("test"))
}

/// Extract production lines `(1-based line_no, text)` by stripping `#[cfg(test)]` items/blocks.
fn extract_production_lines(content: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = content.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if is_cfg_test_attr(trimmed) {
            // Skip sibling attributes, blank lines, and comments attached to the cfg(test) item.
            let mut j = i + 1;
            while j < lines.len() {
                let t = lines[j].trim();
                if t.is_empty() || t.starts_with("#[") || t.starts_with("//") {
                    j += 1;
                } else {
                    break;
                }
            }
            // Skip until the end of the item (`;` for single-line declarations or matching `}`).
            let mut depth: i32 = 0;
            let mut saw_brace = false;
            let mut k = j;
            while k < lines.len() {
                let l = lines[k];
                for ch in l.chars() {
                    match ch {
                        '{' => {
                            depth += 1;
                            saw_brace = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if !saw_brace && l.contains(';') {
                    k += 1;
                    break;
                }
                k += 1;
                if saw_brace && depth <= 0 {
                    break;
                }
            }
            i = k;
            continue;
        }
        out.push((i + 1, lines[i]));
        i += 1;
    }
    out
}

fn contains_raw_gamja_magic_decl(lines: &[&str], idx: usize) -> bool {
    let trimmed = lines[idx].trim();
    if trimmed.starts_with("//") || !trimmed.contains("const ") || !trimmed.contains("MAGIC") {
        return false;
    }
    // Check that an identifier ending in or containing MAGIC is declared as a const.
    let Some(after_const) = trimmed.split("const ").nth(1) else {
        return false;
    };
    let ident: String = after_const
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if !ident.contains("MAGIC") {
        return false;
    }
    // Inspect this line and up to 2 continuation lines for a raw b"GJ..." / b"GAMJA..." literal.
    let end = (idx + 3).min(lines.len());
    let mut stmt = String::new();
    for line in &lines[idx..end] {
        stmt.push_str(line);
        if line.contains(';') {
            break;
        }
    }
    stmt.contains("b\"GJ") || stmt.contains("b\"GAMJA")
}

fn contains_forbidden_prod_allow(trimmed: &str) -> Option<&'static str> {
    if trimmed.starts_with("//") || !trimmed.contains("allow(") {
        return None;
    }
    if trimmed.contains("dead_code") {
        return Some("#[allow(dead_code)]");
    }
    if trimmed.contains("clippy::too_many_arguments") {
        return Some("#[allow(clippy::too_many_arguments)]");
    }
    None
}

#[test]
fn magic_registry_and_production_hygiene() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();

    let loc_allowlist: BTreeSet<&str> = PROD_LOC_ALLOWLIST.iter().copied().collect();
    let mut violations = Vec::new();

    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let all_lines: Vec<&str> = content.lines().collect();

        // 1. Magic Registry SSOT: zero raw `const *_MAGIC = b"GJ..." / b"GAMJA..."`
        //    outside `crates/model/src/binary/magic.rs`.
        if rel != "crates/model/src/binary/magic.rs" {
            for idx in 0..all_lines.len() {
                if contains_raw_gamja_magic_decl(&all_lines, idx) {
                    violations.push(format!(
                        "{}:{}: raw Gamja magic constant outside crates/model/src/binary/magic.rs: {}",
                        rel,
                        idx + 1,
                        all_lines[idx].trim()
                    ));
                }
            }
        }

        if is_test_only_file(&rel) {
            continue;
        }

        let prod_lines = extract_production_lines(&content);

        // 2. Zero prod `#[allow(dead_code)]` or `#[allow(clippy::too_many_arguments)]`.
        for &(line_no, line) in &prod_lines {
            if let Some(attr) = contains_forbidden_prod_allow(line.trim()) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production lint suppression `{attr}`"
                ));
            }
        }

        // 3. Production runtime files <= 620 prod LOC (excluding benchmark harness apps/bench/
        //    and explicit SIMD kernel allowlist).
        if !rel.starts_with("apps/bench/")
            && !loc_allowlist.contains(rel.as_str())
            && prod_lines.len() > MAX_PROD_FILE_LOC
        {
            violations.push(format!(
                "{rel}: {} production LOC exceeds {MAX_PROD_FILE_LOC}-LOC budget",
                prod_lines.len()
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Magic registry / production hygiene violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}
