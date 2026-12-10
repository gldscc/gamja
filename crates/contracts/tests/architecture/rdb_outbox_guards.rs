//! #899: `OutboxDelivery::claim_and_dispatch` (`crates/rdb/src/mvcc/outbox/delivery.rs`) is the
//! single rdb outbox delivery authority. Only it sends SQS messages, owns the durable claim keys,
//! and deletes delivered entries; the `COMMIT` fast path and the periodic drain both call it.

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, strip_rust_comments, workspace_root,
};

const DELIVERY_OWNER: &str = "crates/rdb/src/mvcc/outbox/delivery.rs";
const OUTBOX_CODEC_OWNER: &str = "crates/rdb/src/mvcc/outbox/mod.rs";
const AUTOCOMMIT_OWNER: &str = "crates/rdb/src/exec/query/mod.rs";

/// `(token, owners)`: tokens only the delivery authority (and its declared co-owners) may use in
/// `crates/rdb` production code.
const DELIVERY_ONLY_TOKENS: &[(&str, &[&str])] = &[
    (".send_message(", &[DELIVERY_OWNER]),
    (".send_message_batch(", &[DELIVERY_OWNER]),
    (".send_autocommit(", &[DELIVERY_OWNER, AUTOCOMMIT_OWNER]),
    (
        "RDB_OUTBOX_CLAIM_PREFIX",
        &[DELIVERY_OWNER, OUTBOX_CODEC_OWNER],
    ),
];

/// Removed unclaimed dispatch/delete paths (#899 tombstones), banned in tests too.
const TOMBSTONES: &[&str] = &[
    "dispatch_outbox_message",
    "drain_outbox_for_store",
    "delete_outbox_key",
];

/// Production files allowed to call `claim_and_dispatch` (the commit fast path and the drain).
const CLAIM_CALLERS: &[&str] = &[DELIVERY_OWNER, "crates/rdb/src/mvcc/mod.rs"];

/// Production files allowed to name the outbox entry keyspace (codec, staging, delivery).
const ENTRY_KEY_OWNERS: &[&str] = &[
    OUTBOX_CODEC_OWNER,
    DELIVERY_OWNER,
    "crates/rdb/src/mvcc/conflicts.rs",
];

fn scan_rdb_outbox_dispatch(rel: &str, content: &str) -> Vec<String> {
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
                    "{rel}:{line_no}: removed unclaimed outbox path `{token}` (#899)"
                ));
            }
        }
    }
    if !rel.starts_with("crates/rdb/") {
        return violations;
    }
    let prod = extract_production_lines(content);
    for (line_no, raw) in strip_rust_comments(&prod) {
        let code = mask_rust_string_literals(&raw);
        for (token, owners) in DELIVERY_ONLY_TOKENS {
            if !owners.contains(&rel) && code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: `{token}` outside `OutboxDelivery`; dispatch only via `claim_and_dispatch`"
                ));
            }
        }
        if code.contains(".claim_and_dispatch(") && !CLAIM_CALLERS.contains(&rel) {
            violations.push(format!(
                "{rel}:{line_no}: new `claim_and_dispatch` caller; route through the commit path or the drain"
            ));
        }
        let names_entries =
            code.contains("RDB_OUTBOX_PREFIX") || code.contains("encode_outbox_key");
        if names_entries && !ENTRY_KEY_OWNERS.contains(&rel) {
            violations.push(format!(
                "{rel}:{line_no}: rdb outbox entry keys touched outside the outbox owners"
            ));
        }
    }
    violations
}

#[test]
fn rdb_outbox_dispatches_only_through_claim_and_dispatch() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in collect_production_rs_files(&root) {
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_rdb_outbox_dispatch(&rel, &content));
    }
    assert!(
        violations.is_empty(),
        "rdb outbox dispatch outside OutboxDelivery::claim_and_dispatch ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn rdb_outbox_guard_detector_catches_synthetic_dispatch_and_ignores_tests() {
    let sample = r#"
async fn commit(&self, sqs: &dyn SqsPort, msg: &RdbOutboxMessage) {
    // sqs.send_message(&req) in a comment is fine
    let _ = sqs.send_message(&req).await;
    let _ = sqs.send_message_batch(&req).await;
    let _ = delivery.send_autocommit(msg).await;
    let _ = dispatch_outbox_message(sqs, msg).await;
    let _ = delivery.claim_and_dispatch(&store, d, &keys).await;
    let k = encode_outbox_key(1, 2, 3);
}

#[cfg(test)]
mod tests {
    fn fixture() { let _ = sqs.send_message(&req); }
}
"#;
    let hits = scan_rdb_outbox_dispatch("crates/rdb/src/exec/demo.rs", sample);
    assert_eq!(hits.len(), 6, "{hits:#?}");
    assert!(hits.iter().all(|hit| !hit.contains(":3:")));
    assert!(hits.iter().any(|hit| hit.contains(".send_autocommit(")));
    assert!(hits.iter().any(|hit| hit.contains(".send_message_batch(")));
    let owner = "async fn send(&self) { self.sqs.send_message(&req).await; self.sqs.send_message_batch(&req).await }";
    assert!(scan_rdb_outbox_dispatch(DELIVERY_OWNER, owner).is_empty());
    let autocommit_owner = "async fn run(&self) { self.delivery.send_autocommit(msg).await }";
    assert!(scan_rdb_outbox_dispatch(AUTOCOMMIT_OWNER, autocommit_owner).is_empty());
    let other_crate = "fn f() { sqs.send_message(&req); }";
    assert!(scan_rdb_outbox_dispatch("crates/sqs/src/engine/mod.rs", other_crate).is_empty());
}
