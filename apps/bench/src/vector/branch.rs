use super::data::{
    DIM_DENSE, DenseCorpus, LatencySummary, NPROBE, NUM_DENSE_DOCS, OVERSAMPLE, Rng, TOP_K, nanos,
    summarize_series,
};
use crate::{Result, metrics::Series};
use branch::{
    codec::encode_ref,
    keys::{branch_meta_key, branch_pin_key},
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus},
    table::{
        AttributeValue, DeleteItemReq, FusionStrategy, HybridQueryReq, KeyScalar, PutItemReq,
        ReturnValues, TableBranchContext, TableId, TableKey, VectorQueryReq, VectorSearchPort,
    },
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use table::engine::TableEngine;
use volume::Store;

/// Changed rows on the benchmark branch (`<= 10_000` budget target from #1485;
/// 25% of the 2,048-doc `ann_hybrid` benchmark corpus).
pub const BRANCH_CHANGED_ROWS: usize = 512;

#[derive(Serialize)]
pub struct BranchVectorReport {
    pub corpus_docs: usize,
    pub changed_rows: usize,
    pub queries: usize,
    pub main_dense_latency: LatencySummary,
    pub branch_dense_latency: LatencySummary,
    pub dense_p95_ratio: f64,
    pub main_hybrid_latency: LatencySummary,
    pub branch_hybrid_latency: LatencySummary,
    pub hybrid_p95_ratio: f64,
}

fn create_bench_branch(store: &Store, name: &str, table_name: &str) -> Result<BranchId> {
    let bid = BranchId::parse(name)?;
    store.transaction_wait(Duration::from_secs(5), |tx| {
        let base_generation = tx.generation();
        let meta = BranchRef {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Table(table_name.to_owned()),
            base_generation,
            base_timestamp_ms: 1_000,
            created_at_ms: 1_000,
            overlay_key_count: 0,
            status: BranchStatus::Active,
        };
        tx.put(&branch_meta_key(&bid), &encode_ref(&meta)?)?;
        tx.put(
            &branch_pin_key(base_generation, &bid),
            &base_generation.to_be_bytes(),
        )?;
        Ok(())
    })?;
    Ok(bid)
}

pub fn bench_branch_vector_search(
    store: &Arc<Store>,
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
    seed: u64,
) -> Result<BranchVectorReport> {
    let bid = create_bench_branch(store, "bench-a5", "ann_hybrid")?;
    let ctx = TableBranchContext {
        branch_name: Some(bid.as_str().to_owned()),
        as_of_ms: None,
    };
    let sel = BranchSelector {
        branch_name: Some(bid.as_str().to_owned()),
        as_of_ms: None,
    };

    // Apply BRANCH_CHANGED_ROWS (updates + tombstones + inserts) on the branch overlay.
    let mut rng = Rng::new(seed ^ 0xA5A5_1485);
    let n_updates = (BRANCH_CHANGED_ROWS / 4).min(NUM_DENSE_DOCS / 2);
    let n_tombstones = (BRANCH_CHANGED_ROWS / 4).min(NUM_DENSE_DOCS / 4);
    let n_inserts = BRANCH_CHANGED_ROWS.saturating_sub(n_updates + n_tombstones);

    for i in 0..n_updates {
        let v = rng.next_unit_vec(DIM_DENSE);
        let item = BTreeMap::from([
            ("pk".into(), AttributeValue::S("doc".into())),
            ("sk".into(), AttributeValue::N(i.to_string())),
            ("emb".into(), AttributeValue::V(v)),
            (
                "body".into(),
                AttributeValue::S("branch updated rust storage vector".into()),
            ),
            ("tier".into(), AttributeValue::S("haystack".into())),
        ]);
        engine.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )?;
    }

    for i in n_updates..(n_updates + n_tombstones) {
        engine.delete_item_branch(
            &DeleteItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("doc".into()),
                    sk: Some(KeyScalar::Number(i.to_string())),
                },
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )?;
    }

    for k in 0..n_inserts {
        let id = NUM_DENSE_DOCS + k;
        let v = rng.next_unit_vec(DIM_DENSE);
        let item = BTreeMap::from([
            ("pk".into(), AttributeValue::S("doc".into())),
            ("sk".into(), AttributeValue::N(id.to_string())),
            ("emb".into(), AttributeValue::V(v)),
            (
                "body".into(),
                AttributeValue::S("branch inserted consensus raft bm25".into()),
            ),
            ("tier".into(), AttributeValue::S("haystack".into())),
        ]);
        engine.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )?;
    }

    let nq = corpus.queries.len();
    let warm_dense = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        partition_key: None,
        filter: None,
        consistent_read: false,
        include_item: false,
        include_vector: false,
    };
    let _ = engine.vector_query(&warm_dense)?;
    let _ = engine.vector_query_selector(&warm_dense, Some(&sel))?;

    let mut main_d_series = Series::new(nq);
    let main_d_wall = Instant::now();
    for q in &corpus.queries {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm_dense.clone()
        };
        let t0 = Instant::now();
        let ok = engine.vector_query(&req).is_ok();
        main_d_series.push(nanos(t0), 0, ok);
    }
    let main_dense_latency = summarize_series(main_d_series, nanos(main_d_wall));

    let mut branch_d_series = Series::new(nq);
    let branch_d_wall = Instant::now();
    for q in &corpus.queries {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm_dense.clone()
        };
        let t0 = Instant::now();
        let ok = engine.vector_query_selector(&req, Some(&sel)).is_ok();
        branch_d_series.push(nanos(t0), 0, ok);
    }
    let branch_dense_latency = summarize_series(branch_d_series, nanos(branch_d_wall));

    let warm_hybrid = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(corpus.queries[0].clone()),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some(corpus.query_texts[0].clone()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    let _ = engine.hybrid_query(&warm_hybrid)?;
    let _ = engine.hybrid_query_selector(&warm_hybrid, Some(&sel))?;

    let mut main_h_series = Series::new(nq);
    let main_h_wall = Instant::now();
    for (q, txt) in corpus.queries.iter().zip(corpus.query_texts.iter()) {
        let req = HybridQueryReq {
            dense_vector: Some(q.clone()),
            text_query: Some(txt.clone()),
            ..warm_hybrid.clone()
        };
        let t0 = Instant::now();
        let ok = engine.hybrid_query(&req).is_ok();
        main_h_series.push(nanos(t0), 0, ok);
    }
    let main_hybrid_latency = summarize_series(main_h_series, nanos(main_h_wall));

    let mut branch_h_series = Series::new(nq);
    let branch_h_wall = Instant::now();
    for (q, txt) in corpus.queries.iter().zip(corpus.query_texts.iter()) {
        let req = HybridQueryReq {
            dense_vector: Some(q.clone()),
            text_query: Some(txt.clone()),
            ..warm_hybrid.clone()
        };
        let t0 = Instant::now();
        let ok = engine.hybrid_query_selector(&req, Some(&sel)).is_ok();
        branch_h_series.push(nanos(t0), 0, ok);
    }
    let branch_hybrid_latency = summarize_series(branch_h_series, nanos(branch_h_wall));

    let dense_p95_ratio =
        (branch_dense_latency.p95_ns as f64) / (main_dense_latency.p95_ns.max(1) as f64);
    let hybrid_p95_ratio =
        (branch_hybrid_latency.p95_ns as f64) / (main_hybrid_latency.p95_ns.max(1) as f64);

    Ok(BranchVectorReport {
        corpus_docs: NUM_DENSE_DOCS,
        changed_rows: BRANCH_CHANGED_ROWS,
        queries: nq,
        main_dense_latency,
        branch_dense_latency,
        dense_p95_ratio,
        main_hybrid_latency,
        branch_hybrid_latency,
        hybrid_p95_ratio,
    })
}

pub fn human(b: &BranchVectorReport) {
    println!(
        "[8] Branch-Aware Vector ({} changed rows): Dense p95={:.3} ms vs Main {:.3} ms ({:.2}x) | Hybrid p95={:.3} ms vs Main {:.3} ms ({:.2}x)",
        b.changed_rows,
        b.branch_dense_latency.p95_ns as f64 / 1e6,
        b.main_dense_latency.p95_ns as f64 / 1e6,
        b.dense_p95_ratio,
        b.branch_hybrid_latency.p95_ns as f64 / 1e6,
        b.main_hybrid_latency.p95_ns as f64 / 1e6,
        b.hybrid_p95_ratio
    );
}
