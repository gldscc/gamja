//! #889: `TableIdCatalog` is the single `TableId` allocator in every topology. Production code
//! mints ids only through the controller catalog (`apps/controller/src/store/queries.rs`) or the
//! embedded direct-mode catalog (`crates/contracts/src/table/id_authority.rs`); agents and routers
//! ask a `TableIdAuthorityPort` and never derive `max + 1` locally.

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, strip_rust_comments, workspace_root,
};

/// The only production files allowed to call the catalog's id minting functions.
const ALLOCATOR_OWNERS: &[&str] = &[
    "apps/controller/src/store/queries.rs",
    "crates/contracts/src/table/id_authority.rs",
];

const MINT_TOKENS: &[&str] = &["TableIdCatalog::next_id", "TableIdCatalog::next_user_id"];

/// Removed agent-local allocators (#889 part 3 tombstones), banned in tests too.
const TOMBSTONES: &[&str] = &["next_local_platform_id"];

fn scan_table_id_allocators(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let all: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    for (line_no, raw) in strip_rust_comments(&all) {
        let code = mask_rust_string_literals(&raw);
        for token in TOMBSTONES {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: removed allocator `{token}` (#889)"
                ));
            }
        }
    }
    let prod = extract_production_lines(content);
    for (line_no, raw) in strip_rust_comments(&prod) {
        let code = mask_rust_string_literals(&raw);
        if !ALLOCATOR_OWNERS.contains(&rel) {
            for token in MINT_TOKENS {
                if code.contains(token) {
                    violations.push(format!(
                        "{rel}:{line_no}: `{token}` outside the catalog owners; ask a `TableIdAuthorityPort`"
                    ));
                }
            }
        }
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("TableId(") && (compact.contains("+1)") || compact.contains(".max()")) {
            violations.push(format!(
                "{rel}:{line_no}: local `max + 1` TableId derivation; ids come from `TableIdCatalog`"
            ));
        }
    }
    violations
}

#[test]
fn table_ids_are_minted_only_by_the_catalog() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in collect_production_rs_files(&root) {
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_table_id_allocators(&rel, &content));
    }
    assert!(
        violations.is_empty(),
        "TableId allocation outside TableIdCatalog ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn table_id_guard_detector_catches_synthetic_allocators_and_ignores_tests() {
    let sample = r#"
fn ensure(&self) -> Result<TableId> {
    // TableIdCatalog::next_id(0, 1) in a comment is fine
    let id = TableIdCatalog::next_id(0, max)?;
    let other = TableId(held.iter().max().unwrap() + 1);
    let gone = TableIdCatalog::next_local_platform_id(held)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    fn fixture() { let _ = TableIdCatalog::next_user_id(0, 0); }
}
"#;
    let hits = scan_table_id_allocators("apps/agent/src/runtime/demo.rs", sample);
    assert_eq!(hits.len(), 3, "{hits:#?}");
    assert!(
        hits.iter()
            .all(|hit| !hit.contains(":3:") && !hit.contains(":12:"))
    );
    let owner = "fn allocate(&self) { TableIdCatalog::next_id(w, m) }";
    assert!(scan_table_id_allocators(ALLOCATOR_OWNERS[0], owner).is_empty());
}
