//! #893: the agent container catalog has exactly one durable write path,
//! `CatalogKv::commit`, which advances `control.epoch` in the same atomic batch as every
//! record mutation. A write that bypasses it lets a Follower cache an epoch without the
//! record, which strands buckets on the next Primary after a Tier 1 failover.

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, strip_rust_comments, workspace_root,
};

const CATALOG_PREFIX: &str = "apps/agent/src/catalog/";
const CATALOG_KV_REL: &str = "apps/agent/src/catalog/kv_store.rs";

/// Raw catalog write primitives that only `CatalogKv::{commit, init_control}` may reach.
const RAW_WRITE_TOKENS: &[&str] = &[
    "apply_locked",
    "commit_replicated_batch",
    "commit_kv_ops",
    "records.apply(",
    "records.save(",
];

fn scan_catalog_epoch_bypass(rel: &str, content: &str) -> Vec<String> {
    let prod = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod);
    let mut violations = Vec::new();
    for (line_no, raw) in &cleaned {
        let code = mask_rust_string_literals(raw);
        if rel != CATALOG_KV_REL {
            for token in RAW_WRITE_TOKENS {
                if code.contains(token) {
                    violations.push(format!(
                        "{rel}:{line_no}: `{token}` bypasses the epoch-advancing `CatalogKv::commit`"
                    ));
                }
            }
            if raw.contains("put_kv(CONTROL_KEY")
                || raw.contains("put_kv(kv_store::CONTROL_KEY")
                || raw.contains("put_kv(\"control\"")
            {
                violations.push(format!(
                    "{rel}:{line_no}: the catalog `control` row is owned by `CatalogKv::commit`"
                ));
            }
        } else if code.contains("pub") && (code.contains("fn apply") || code.contains("fn save")) {
            violations.push(format!(
                "{rel}:{line_no}: `CatalogKv` must expose no raw `apply`/`save` writer"
            ));
        }
    }
    violations
}

fn catalog_kv_commit_bumps_epoch(content: &str) -> bool {
    let prod = extract_production_lines(content);
    let body: String = strip_rust_comments(&prod)
        .into_iter()
        .map(|(_, line)| line)
        .skip_while(|line| !line.contains("pub(super) fn commit("))
        .take_while(|line| !line.contains("fn apply_locked("))
        .collect::<Vec<_>>()
        .join("\n");
    body.contains("control.epoch")
        && body.contains("checked_add(1)")
        && body.contains("apply_locked")
}

#[test]
fn agent_catalog_writes_advance_control_epoch_through_catalog_kv_commit() {
    let root = workspace_root();
    let mut saw_kv = false;
    let mut violations = Vec::new();
    for (rel, path) in collect_production_rs_files(&root) {
        if !rel.starts_with(CATALOG_PREFIX) {
            continue;
        }
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel == CATALOG_KV_REL {
            saw_kv = true;
            assert!(
                catalog_kv_commit_bumps_epoch(&content),
                "{CATALOG_KV_REL}: `CatalogKv::commit` must advance `control.epoch` and apply it in the same batch"
            );
        }
        violations.extend(scan_catalog_epoch_bypass(&rel, &content));
    }
    assert!(saw_kv, "missing `{CATALOG_KV_REL}`");
    assert!(
        violations.is_empty(),
        "catalog writes bypassing the epoch-advancing commit ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn catalog_epoch_guard_detector_catches_synthetic_bypasses_and_ignores_tests() {
    let sample = r#"
fn create(&self) -> Result<()> {
    // self.records.save(k, &bytes)?; comments are ignored
    self.records.save(&k, &bytes)?;
    self.records.apply(&[put_kv("control".into(), bytes)])?;
    let _ = changes.push(put_kv(CONTROL_KEY.into(), bytes));
    Ok(())
}

#[cfg(test)]
mod tests {
    fn seeds() { catalog.records.apply(&[]).unwrap(); }
}
"#;
    let hits = scan_catalog_epoch_bypass("apps/agent/src/catalog/directory.rs", sample);
    assert_eq!(hits.len(), 4, "{hits:#?}");
    assert!(hits.iter().all(|hit| !hit.contains(":3:")));

    let kv = "pub(super) fn save(&self) {}\npub(super) fn commit(&self) { control.epoch.checked_add(1); self.apply_locked(&c) }\nfn apply_locked(&self) {}\n";
    assert_eq!(scan_catalog_epoch_bypass(CATALOG_KV_REL, kv).len(), 1);
    assert!(catalog_kv_commit_bumps_epoch(kv));
    assert!(!catalog_kv_commit_bumps_epoch(
        "pub(super) fn commit(&self) { self.apply_locked(&c) }\nfn apply_locked(&self) {}\n"
    ));
}
