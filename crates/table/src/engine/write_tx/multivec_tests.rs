use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind, hybrid::proj::project_hybrid_indexes_tx},
    test_support::{hybrid_schema, open_store, simple_schema, tkey},
};
use contracts::table::{AttributeValue, Item, TableId, TableSchema};
use model::{Error, Result};

fn schema() -> TableSchema {
    let mut schema = simple_schema(TableId(1656), "tokens", "pk", false);
    schema.multi_vector_indexes = hybrid_schema(schema.id, "indexes").multi_vector_indexes;
    schema
}

fn item(score: f32) -> Item {
    Item::from([(
        "mv_exact".into(),
        AttributeValue::MultiVector(vec![vec![score, 0., 0., 0.], vec![0., 1., 0., 0.]]),
    )])
}

fn search(engine: &TableEngine, schema: &TableSchema) -> Result<Vec<(u64, f32)>> {
    engine.with_multivec_index(
        &engine.store.snapshot()?,
        schema.id,
        &schema.multi_vector_indexes[0],
        |index| index.search(&[&[1., 0., 0., 0.]], 2, None),
    )
}

#[test]
fn cold_projection_skips_tokens_even_when_an_old_reader_opens_before_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold.img");
    let schema = schema();
    let ctx = WriteContext {
        table_id: schema.id,
        kind: WriteOpKind::PutItem,
    };
    let key = tkey("doc", None);
    let engine = TableEngine::new_for_test(open_store(&path));
    engine.execute_write_tx(schema.id, &ctx, |tx| {
        project_hybrid_indexes_tx(tx, &schema, &key, Some(&item(1.)))?;
        assert!(tx.multivec_deltas.is_empty());
        // Deterministically interleave a reader after projection and before commit.
        assert!(search(&engine, &schema)?.is_empty());
        Ok(())
    })?;
    engine.execute_write_tx(schema.id, &ctx, |tx| {
        project_hybrid_indexes_tx(tx, &schema, &key, Some(&item(2.)))?;
        assert!(
            tx.multivec_deltas.is_empty(),
            "stale cache cannot consume this delta"
        );
        Ok(())
    })?;
    let hits = search(&engine, &schema)?;
    assert_eq!(hits, [(1, 2.)]);
    assert_eq!(engine.vector_registry.hybrid_rebuild_counts().1, 2);
    drop(engine);
    let reopened = TableEngine::new_for_test(open_store(&path));
    assert_eq!(search(&reopened, &schema)?, hits);
    Ok(())
}

#[test]
fn warm_batch_retains_only_committed_deltas_and_removes_incrementally() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let engine = TableEngine::new_for_test(open_store(&dir.path().join("warm.img")));
    let schema = schema();
    let ctx = WriteContext {
        table_id: schema.id,
        kind: WriteOpKind::PutItem,
    };
    let key = tkey("doc", None);
    assert!(search(&engine, &schema)?.is_empty());
    engine.execute_write_tx(schema.id, &ctx, |tx| {
        project_hybrid_indexes_tx(tx, &schema, &key, Some(&item(1.)))?;
        let result = tx.with_savepoint(|tx| {
            project_hybrid_indexes_tx(tx, &schema, &key, Some(&item(9.)))?;
            assert_eq!(tx.multivec_deltas.len(), 2);
            Err::<(), _>(Error::NotFound)
        });
        assert!(matches!(result, Err(Error::NotFound)));
        assert_eq!(tx.multivec_deltas.len(), 1);
        project_hybrid_indexes_tx(tx, &schema, &tkey("other", None), Some(&item(2.)))?;
        assert_eq!(tx.multivec_deltas.len(), 2);
        Ok(())
    })?;
    assert_eq!(search(&engine, &schema)?, [(2, 2.), (1, 1.)]);
    engine.execute_write_tx(schema.id, &ctx, |tx| {
        project_hybrid_indexes_tx(tx, &schema, &key, None)
    })?;
    assert_eq!(search(&engine, &schema)?, [(2, 2.)]);
    assert_eq!(engine.vector_registry.hybrid_rebuild_counts().1, 1);
    Ok(())
}
