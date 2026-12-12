//! Generation table catalog binding, hidden table invisibility from `list_tables`,
//! atomic CAS swap, per-branch COW isolation, generation-keyed Auto-RAG manifests,
//! and zero-residual retired generation/manifest cleanup tests.

use crate::{
    auto_rag::{AutoRagWorker, ChunkEmbedder, default_rag_table_schema},
    keys,
    test_support::{create_branch_meta, put, simple_schema, temp_engine, tkey},
};
use contracts::{
    auto_rag::{AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, EmbedEndpointConfig},
    branch::BranchSelector,
    table::{AttributeValue, GetItemReq, TableGeneration, TableId, TableName, TablePort},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

struct FixedDimEmbedder(usize);

impl ChunkEmbedder for FixedDimEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|_| {
                let mut v = vec![0.0f32; self.0];
                if !v.is_empty() {
                    v[0] = 1.0;
                }
                v
            })
            .collect())
    }
}

fn count_store_keys_with_prefix(store: &volume::Store, prefix: &[u8]) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut total = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(prefix, cursor.as_deref(), 128)?;
        total += page.entries.len();
        if let Some(next) = page.next_cursor.clone() {
            cursor = Some(next);
        } else {
            return Ok(total);
        }
    }
}

fn prefixed_bytes(prefix: &[u8], suffix: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + suffix.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix.as_bytes());
    out
}

#[test]
fn hidden_generation_swap_branch_isolation_and_zero_residual_drop() -> Result<()> {
    let (_dir, store, engine) = temp_engine("gen-binding.img")?;

    let gen0_id = TableId(100);
    let gen1_id = TableId(101);
    let s0 = simple_schema(gen0_id, "docs_rag", "pk", false);
    let s1 = simple_schema(gen1_id, "docs_rag", "pk", false);

    let g0 = TableGeneration {
        n: 0,
        provider_fingerprint: "fp-gen-0".into(),
        activated_at_ms: Some(1_000),
    };
    let g1 = TableGeneration {
        n: 1,
        provider_fingerprint: "fp-gen-1".into(),
        activated_at_ms: None,
    };

    engine.create_table_with_generation(
        &s0,
        &TableGeneration {
            activated_at_ms: None,
            ..g0.clone()
        },
        &|| 1_000,
    )?;
    put(
        &engine,
        gen0_id,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("doc-1".into())),
            ("val".into(), AttributeValue::S("from-gen-0".into())),
        ]),
    )?;

    // Create hidden generation 1 table under the same logical name.
    engine.create_hidden_generation_table(&s1, &g1)?;
    put(
        &engine,
        gen1_id,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("doc-1".into())),
            ("val".into(), AttributeValue::S("from-gen-1".into())),
        ]),
    )?;

    // Extra AC4: `list_tables()` MUST NEVER show the hidden generation table.
    let listed = engine.list_tables()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, gen0_id);

    // Resolving by TableId still works for hidden generation table.
    assert_eq!(engine.get_table_schema(gen1_id)?.id, gen1_id);
    assert_eq!(engine.get_table_generation(gen0_id)?, Some(g0.clone()));
    assert_eq!(engine.get_table_generation(gen1_id)?, Some(g1.clone()));

    // Fork a catalog branch BEFORE the swap on `main`.
    let snap_gen = store.generation()?;
    let bid = create_branch_meta(&store, "pre-swap", None, "docs_rag", Some(snap_gen), 1_000);

    let tname = TableName::parse("docs_rag")?;
    // CAS mismatch fails closed without mutating the binding or generation activation timestamp.
    let bad = engine.swap_table_name_binding(&tname, TableId(999), gen1_id, &|| 1_500);
    assert!(matches!(bad, Err(Error::Conflict(_))));
    assert_eq!(engine.get_table_schema_by_name(&tname)?.id, gen0_id);
    assert_eq!(engine.get_table_generation(gen1_id)?, Some(g1.clone()));

    // Atomic CAS swap on `main` succeeds and persists `activated_at_ms` in the same commit.
    let swapped = engine.swap_table_name_binding(&tname, gen0_id, gen1_id, &|| 1_500)?;
    assert_eq!(swapped.id, gen1_id);
    assert_eq!(engine.get_table_schema_by_name(&tname)?.id, gen1_id);
    assert_eq!(
        engine
            .get_table_generation(gen1_id)?
            .and_then(|g| g.activated_at_ms),
        Some(1_500)
    );

    // `list_tables()` still returns exactly 1 table, now gen1.
    let listed_after = engine.list_tables()?;
    assert_eq!(listed_after.len(), 1);
    assert_eq!(listed_after[0].id, gen1_id);

    // Branch COW isolation: forked branch still resolves `docs_rag -> gen0_id`, while `main` resolves `gen1_id`.
    let main_resolved = engine.get_table_schema_by_name_selector(&tname, None)?;
    assert_eq!(main_resolved.id, gen1_id);
    let branch_resolved = engine.get_table_schema_by_name_selector(
        &tname,
        Some(&BranchSelector {
            branch_name: Some(bid.as_str().to_owned()),
            as_of_ms: None,
        }),
    )?;
    assert_eq!(branch_resolved.id, gen0_id);

    // Active generation cannot be dropped via `delete_hidden_generation_table`.
    let active_drop = engine.delete_hidden_generation_table(gen1_id);
    assert!(matches!(active_drop, Err(Error::Conflict(_))));

    // Retired generation `gen0_id` drops cleanly with ZERO orphaned KV keys and active `gen1_id` intact.
    engine.delete_hidden_generation_table(gen0_id)?;
    assert!(matches!(
        engine.get_table_schema(gen0_id),
        Err(Error::NotFound)
    ));
    assert_eq!(engine.get_table_generation(gen0_id)?, None);

    let gen0_item_prefix = keys::table_prefix(gen0_id)?;
    assert_eq!(count_store_keys_with_prefix(&store, &gen0_item_prefix)?, 0);

    // Active generation `gen1_id` item is untouched.
    let got = engine.get_item(&GetItemReq {
        table_id: gen1_id,
        key: tkey("doc-1", None),
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
    })?;
    assert_eq!(
        got.item.unwrap().get("val"),
        Some(&AttributeValue::S("from-gen-1".into()))
    );
    Ok(())
}

#[test]
fn generation_manifest_keys_and_zero_residual_cleanup() -> Result<()> {
    let (_dir, store, engine) = temp_engine("gen-manifests.img")?;

    let policy_id = "bucket.docs".to_owned();
    let policy0 = AutoRagPolicy {
        policy_id: policy_id.clone(),
        source_bucket: "docs".into(),
        prefix_filter: String::new(),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        target_table: "docs_rag".into(),
        provider_id: Some("prov-a".into()),
        vector_index_name: Some("vec_idx".into()),
        sparse_index_name: Some("bm25_idx".into()),
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        dense_embed: Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example/v1".into(),
            model: "m-4".into(),
            api_key: None,
            dimensions: 4,
            allow_local_loopback: false,
        }),
        max_object_bytes: 1024 * 1024,
        enabled: true,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    let mut policy1 = policy0.clone();
    policy1.provider_id = Some("prov-b".into());
    policy1.dense_embed.as_mut().unwrap().dimensions = 8;

    let g0_id = TableId(200);
    let g1_id = TableId(201);
    let schema0 = default_rag_table_schema(g0_id, &policy0)?;
    let schema1 = default_rag_table_schema(g1_id, &policy1)?;
    engine.create_table_with_generation(
        &schema0,
        &TableGeneration {
            n: 0,
            provider_fingerprint: policy0.provider_fingerprint(),
            activated_at_ms: None,
        },
        &|| 1_000,
    )?;
    engine.create_hidden_generation_table(
        &schema1,
        &TableGeneration {
            n: 1,
            provider_fingerprint: policy1.provider_fingerprint(),
            activated_at_ms: None,
        },
    )?;

    let w0 = AutoRagWorker::new(engine.clone(), Arc::new(FixedDimEmbedder(4)));
    let w1 = AutoRagWorker::new(engine.clone(), Arc::new(FixedDimEmbedder(8)));
    w0.upsert_policy(&policy0)?;

    let evt = AutoRagObjectEvent {
        event_id: "evt-1".into(),
        kind: AutoRagEventKind::Put,
        bucket: "docs".into(),
        object_key: "a.txt".into(),
        etag: Some("etag-1".into()),
        content_type: Some("text/plain".into()),
        timestamp_ms: 10,
        payload: Some(b"hello world from auto rag generation test".to_vec()),
        source_chunks: None,
    };
    w0.process_event_for_generation(&policy0, &evt, Some(g0_id), 0, true)?;
    w1.process_event_for_generation(&policy1, &evt, Some(g1_id), 1, true)?;

    // Gen 0 keeps legacy `\x82rag_idx/<policy_id>/<digest>` (no `/g0/` segment),
    // Gen 1 uses `\x82rag_idx/<policy_id>/g1/<digest>`.
    let g0_rec = w0
        .get_index_record_for_generation(&policy_id, 0, "docs", "a.txt")?
        .expect("gen 0 manifest");
    assert_eq!(g0_rec.source_etag.as_deref(), Some("etag-1"));
    let g1_rec = w1
        .get_index_record_for_generation(&policy_id, 1, "docs", "a.txt")?
        .expect("gen 1 manifest");
    assert_eq!(g1_rec.source_etag.as_deref(), Some("etag-1"));

    let gen1_prefix = prefixed_bytes(b"\x82rag_idx/", &format!("{policy_id}/g1/"));
    assert_eq!(count_store_keys_with_prefix(&store, &gen1_prefix)?, 1);
    let total_idx_prefix = prefixed_bytes(b"\x82rag_idx/", &format!("{policy_id}/"));
    assert_eq!(count_store_keys_with_prefix(&store, &total_idx_prefix)?, 2);

    // Dropping generation 0 manifests removes ONLY gen 0 manifest + gen 0 doc metadata, leaving gen 1 intact.
    let deleted = w0.delete_generation_manifests(&policy_id, 0)?;
    assert!(deleted >= 1);
    assert!(
        w0.get_index_record_for_generation(&policy_id, 0, "docs", "a.txt")?
            .is_none()
    );
    assert!(
        w1.get_index_record_for_generation(&policy_id, 1, "docs", "a.txt")?
            .is_some()
    );
    assert_eq!(count_store_keys_with_prefix(&store, &total_idx_prefix)?, 1);
    let doc_g0_prefix = prefixed_bytes(b"\x82rag_doc/", &format!("{policy_id}/g0/"));
    let doc_g1_prefix = prefixed_bytes(b"\x82rag_doc/", &format!("{policy_id}/g1/"));
    assert_eq!(count_store_keys_with_prefix(&store, &doc_g0_prefix)?, 0);
    assert_eq!(count_store_keys_with_prefix(&store, &doc_g1_prefix)?, 1);

    // Dropping generation 1 manifests leaves ZERO residual manifest or doc keys.
    w1.delete_generation_manifests(&policy_id, 1)?;
    assert_eq!(count_store_keys_with_prefix(&store, &total_idx_prefix)?, 0);
    let doc_all_prefix = prefixed_bytes(b"\x82rag_doc/", &format!("{policy_id}/"));
    assert_eq!(count_store_keys_with_prefix(&store, &doc_all_prefix)?, 0);
    Ok(())
}
