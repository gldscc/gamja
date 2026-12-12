use super::*;
use crate::{
    test_support::{hybrid_schema, make_hybrid_item, put, temp_engine, tkey},
    workers::{SpfreshMaintainer, TtlReaper},
};
use contracts::table::{AttributeValue, MAX_VECTOR_DIMENSION, TableId, TtlSpec};

#[test]
fn exact_batch_bounds() -> Result<()> {
    assert!(exact_batch_size(0).is_err());
    assert!(exact_batch_size(usize::MAX).is_err());
    assert_eq!(exact_batch_size(1)?, MAX_BATCH_IDS);
    for dim in [1536, MAX_VECTOR_DIMENSION as usize] {
        let stride = dim * size_of::<f32>();
        let count = exact_batch_size(dim)?;
        assert!(count * stride <= RAW_BATCH_BYTES);
        assert!((count + 1) * stride > RAW_BATCH_BYTES);
    }
    Ok(())
}

#[test]
fn exact_batches_match_exhaustive_with_overrides_and_expiry() -> Result<()> {
    let (_dir, store, engine) = temp_engine("exact-batches.img")?;
    let tid = TableId(1649);
    let mut schema = hybrid_schema(tid, "exact-batches");
    schema.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    schema.sparse_indexes.clear();
    schema.multi_vector_indexes.clear();
    schema.vector_indexes[0].dimension = 1536;
    engine.create_table(&schema)?;
    let spec = &schema.vector_indexes[0];
    let mut query = [0.; 1536];
    query[0] = 1.;
    let mut other = [0.; 1536];
    other[1] = 1.;
    let item = |i, v: &[f32]| {
        let mut row = make_hybrid_item(
            "p",
            i,
            [1., 0., 0., 0.],
            "text",
            vec![(1, 1.)],
            "cat",
            i,
            true,
            &["tag"],
        );
        row.insert("emb".into(), AttributeValue::V(v.to_vec()));
        row
    };
    let batch = exact_batch_size(query.len())?;
    let n = batch as i64 + 5;
    for i in 0..n {
        put(&engine, tid, item(i, if i == 0 { &query } else { &other }))?;
    }
    SpfreshMaintainer::new(&engine).maintain_once(tid, &spec.name)?;
    // Demote a perfect match, promote another, and hide an expired perfect match.
    put(&engine, tid, item(0, &other))?;
    put(&engine, tid, item(1, &query))?;
    let mut expired = item(2, &query);
    expired.insert("expires_at".into(), AttributeValue::N("1".into()));
    put(&engine, tid, expired)?;
    let snap = store.snapshot()?;
    let (cache, ()) = engine.with_payload_index(&snap, &schema, |_| Ok(()))?;
    let mut ids = Vec::new();
    let mut expected = Vec::new();
    for i in (0..n).rev() {
        let key = tkey("p", Some(i)).encode_composite_key()?;
        let id = cache.state.read().key_to_doc[&key];
        ids.push(id);
        if i != 2 {
            let v = if i == 1 { query } else { other };
            expected.push((u64::from(id), spec.metric.distance(&query, &v)));
        }
    }
    assert_eq!(TtlReaper::new(&engine).reap_expired_once(tid, 2, 4)?, 1);
    let snap = store.snapshot()?;
    let (cache, ()) = engine.with_payload_index(&snap, &schema, |_| Ok(()))?;
    ids.push(u32::MAX);
    expected.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
    for cap in [1, 7, 0, usize::MAX] {
        RAW_PEAK.set((0, 0));
        let hits = score_dense_prefilter_exact_for_ids(
            &engine,
            &snap,
            DensePrefilterRequest {
                table_id: tid,
                vidx: spec,
                query: &query,
                matched_ids: &ids,
                p_cache: &cache,
                cap,
            },
            &mut Vec::new(),
        )?;
        assert_eq!(hits, expected[..cap.min(expected.len())]);
        let (targets, bytes) = RAW_PEAK.get();
        assert_eq!(targets, batch);
        assert_eq!(bytes, batch * size_of_val(&query));
        assert!(bytes <= RAW_BATCH_BYTES);
    }
    Ok(())
}
