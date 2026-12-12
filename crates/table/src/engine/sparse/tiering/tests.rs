use super::*;
use crate::{
    engine::hybrid::codec::SparseDocRecord,
    test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
        del, get, hybrid_schema, make_item, put, slab_live_extent_count, tkey,
    },
    workers::TtlReaper,
};
use contracts::table::{AttributeValue, TtlSpec};

const INDEX: &str = "splade_idx";
const TERM: u32 = 1;
const TABLE: TableId = TableId(1644);

fn write_doc(engine: &TableEngine, sk: i64, weight: f32, ttl: Option<u64>) -> Result<()> {
    let mut item = make_item("pk", sk, 1, "tag", "title", ttl, None);
    item.insert(
        "sv".into(),
        AttributeValue::SparseVector(vec![(TERM, weight)]),
    );
    put(engine, TABLE, item)
}

fn check_postings(engine: &TableEngine, expected: &[f32], cold: bool) -> Result<()> {
    let snap = engine.store.snapshot()?;
    let slab = engine.slab_port().as_ref();
    let index = keys::deterministic_index_id(INDEX);
    let bucket = keys::sparse_bucket_id(TERM);
    let manifest = load_cold_sparse_manifest_snap(&snap, slab, TABLE, index)?;
    let hot = snap.get(&keys::sparse_extent_key(TABLE, index, bucket)?)?;
    let lists = if cold {
        assert!(hot.is_none());
        load_cold_sparse_bucket_direct(slab, &manifest.unwrap(), bucket)?.0
    } else {
        assert!(manifest.is_none());
        decode_sparse_bucket(&decode_raw_or_slab(slab, &hot.unwrap())?)?
    };
    let mut docs = Vec::new();
    let prefix = keys::sparse_doc_prefix(TABLE, index)?;
    store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |key, raw| {
        assert_eq!(SparseDocRecord::decode(raw)?.term_ids, [TERM]);
        docs.push(u64::from(keys::decode_sparse_doc_id(TABLE, index, key)?));
        Ok(true)
    })?;
    let blocks = &lists[&TERM].blocks;
    assert_eq!(
        blocks
            .iter()
            .flat_map(|b| &b.doc_ids)
            .copied()
            .collect::<Vec<_>>(),
        docs
    );
    assert_eq!(
        blocks
            .iter()
            .flat_map(|b| &b.weights)
            .copied()
            .collect::<Vec<_>>(),
        expected
    );
    Ok(())
}

#[test]
fn sparse_seal_conflicts_preserve_postings_and_release_staging() -> Result<()> {
    let mut cluster = K4TableCluster::new("sparse-seal")?;
    let mut schema = hybrid_schema(TABLE, "sparse-seal");
    schema.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    let mut survivors = Vec::new();
    let expected: [&[f32]; 4] = [&[1., 2.], &[1., 3.], &[1.], &[1.]];
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        write_doc(engine, 1, 1., None)?;
        if shard != 0 {
            write_doc(engine, 2, 2., (shard == 3).then_some(500))?;
        }
        // Force a committed projection between the last slab put and shard acquisition.
        let result = engine.seal_cold_sparse_lists_inner(TABLE, INDEX, None, || {
            assert_eq!(slab_live_extent_count(&cluster.slab), 1);
            match shard {
                0 => write_doc(engine, 2, 2., None)?,
                1 => write_doc(engine, 2, 3., None)?,
                2 => del(engine, TABLE, tkey("pk", Some(2)))?,
                3 => assert_eq!(
                    TtlReaper::new(engine).reap_expired_once(TABLE, 1000, 16)?,
                    1
                ),
                _ => unreachable!(),
            }
            Ok(())
        });
        assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
        check_postings(engine, expected[shard], false)?;
        let mut keys = vec![tkey("pk", Some(1))];
        if shard < 2 {
            keys.push(tkey("pk", Some(2)));
        } else {
            assert!(get(engine, TABLE, tkey("pk", Some(2)), true)?.is_none());
        }
        survivors.push(keys);
    }
    assert_primary_to_follower_failover_parity(&mut cluster, TABLE, &survivors)?;
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        check_postings(&cluster.follower_engines[shard], expected[shard], false)?;
        let report = engine.seal_cold_sparse_lists(TABLE, INDEX, None)?;
        assert_eq!(report.sealed_lists, 1);
        assert!(report.deleted_hot_bytes > 0);
    }
    cluster.restart();
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        check_postings(engine, expected[shard], true)?;
        check_postings(&cluster.follower_engines[shard], expected[shard], true)?;
        engine.delete_table(TABLE)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[TABLE], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TABLE], &cluster.slab)
}
