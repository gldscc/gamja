#![allow(clippy::unwrap_used)]
//! Schema path cache regressions: cached opens must match uncached opens on every retained
//! immutable view (WAL-only commits share a CoW generation), and residency stays bounded.

use super::{Database, TABLE_PATH_CACHE_CAPACITY};
use crate::{Error, TableDefinition, encoding};
use std::sync::Arc;
use volume::{Limits, Snapshot, Store, device::Group};

const NS: &[u8] = b"native";
const SEED: TableDefinition<&str, u64> = TableDefinition::new("seed");
const LATE: TableDefinition<&str, u64> = TableDefinition::new("late");
const LATE_WRONG: TableDefinition<&str, &str> = TableDefinition::new("late");

fn open_db(dir: &tempfile::TempDir) -> (Database, Arc<Store>) {
    let store = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("volume.img"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    (Database::raw(store.clone(), NS).unwrap(), store)
}

fn insert(db: &Database, table: TableDefinition<'_, &'static str, u64>, key: &str, value: u64) {
    let tx = db.begin_write().unwrap();
    tx.open_table(table).unwrap().insert(key, value).unwrap();
    tx.commit().unwrap();
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Rows(u64),
    Corruption,
}

fn classify<V: crate::Value + 'static>(
    tx: &crate::ReadTransaction,
    table: TableDefinition<'_, &'static str, V>,
) -> Outcome {
    match tx.open_table(table) {
        Ok(table) => Outcome::Rows(table.len().unwrap()),
        Err(Error::Corruption(_)) => Outcome::Corruption,
        Err(other) => panic!("unexpected open error: {other:?}"),
    }
}

/// Opens `table` through the owner's shared path cache and through an uncached reader on the
/// exact same immutable view, asserting both agree and returning the common outcome.
fn agree<V: crate::Value + 'static>(
    db: &Database,
    view: &Snapshot,
    table: TableDefinition<'_, &'static str, V>,
) -> Outcome {
    let cached = db.begin_read_at(view.try_clone().unwrap()).unwrap();
    let uncached = Database::read_from_snapshot(view.try_clone().unwrap(), NS).unwrap();
    let cached = classify(&cached, table);
    assert_eq!(
        cached,
        classify(&uncached, table),
        "cached vs uncached view"
    );
    cached
}

#[test]
fn cached_opens_match_uncached_across_wal_only_commits_and_cow_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = open_db(&dir);
    insert(&db, SEED, "a", 1);
    let before_create = store.snapshot().unwrap();

    // WAL-only table creation: same CoW generation, different logical view.
    insert(&db, LATE, "x", 7);
    let after_create = store.snapshot().unwrap();
    assert_eq!(before_create.generation(), after_create.generation());
    // Warm the shared cache from the newest view before probing the older one.
    assert_eq!(agree(&db, &after_create, LATE), Outcome::Rows(1));
    assert_eq!(agree(&db, &before_create, LATE), Outcome::Corruption);
    assert_eq!(agree(&db, &before_create, SEED), Outcome::Rows(1));

    // A second WAL-only commit at the same generation changes row counts per view.
    insert(&db, LATE, "y", 8);
    let after_second = store.snapshot().unwrap();
    assert_eq!(after_second.generation(), after_create.generation());
    assert_eq!(agree(&db, &after_second, LATE), Outcome::Rows(2));
    assert_eq!(agree(&db, &after_create, LATE), Outcome::Rows(1));

    // CoW checkpoint advances the physical generation; every retained view still agrees.
    store.flush_delta_overlay().unwrap();
    let checkpoint = store.snapshot().unwrap();
    assert!(checkpoint.generation() > before_create.generation());
    assert_eq!(agree(&db, &checkpoint, LATE), Outcome::Rows(2));
    assert_eq!(agree(&db, &before_create, LATE), Outcome::Corruption);
    assert_eq!(agree(&db, &after_create, LATE), Outcome::Rows(1));
    assert_eq!(agree(&db, &after_second, LATE), Outcome::Rows(2));
}

#[test]
fn cached_opens_keep_registry_type_and_corruption_checks_per_view() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = open_db(&dir);
    insert(&db, LATE, "x", 7);
    let healthy = store.snapshot().unwrap();
    assert_eq!(agree(&db, &healthy, LATE), Outcome::Rows(1));
    assert_eq!(agree(&db, &healthy, LATE_WRONG), Outcome::Corruption);

    // Writer opens re-verify the persisted registry even when paths are cached.
    let tx = db.begin_write().unwrap();
    assert!(matches!(
        tx.open_table(LATE_WRONG),
        Err(Error::Corruption(_))
    ));
    drop(tx);

    // Corrupt the registry in a WAL-only commit; only views that observe it must fail.
    let registry_key = encoding::table_prefix(&db.namespace, LATE.name(), true).unwrap();
    let tx = db.begin_write().unwrap();
    tx.with_raw_kv(|kv| kv.put(&registry_key, b"not a registry"))
        .unwrap();
    tx.commit().unwrap();
    let corrupted = store.snapshot().unwrap();
    assert_eq!(corrupted.generation(), healthy.generation());
    assert_eq!(agree(&db, &corrupted, LATE), Outcome::Corruption);
    assert_eq!(agree(&db, &healthy, LATE), Outcome::Rows(1));
    let tx = db.begin_write().unwrap();
    assert!(matches!(tx.open_table(LATE), Err(Error::Corruption(_))));
}

#[test]
fn table_path_cache_residency_is_bounded_across_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = open_db(&dir);
    assert!(db.table_paths.capacity() <= TABLE_PATH_CACHE_CAPACITY);
    let names: Vec<String> = (0..TABLE_PATH_CACHE_CAPACITY * 2)
        .map(|i| format!("t-{i}"))
        .collect();
    // Writers: many transactions, each within the per-transaction table limit.
    for chunk in names[..encoding::MAX_TABLES * 3].chunks(encoding::MAX_TABLES) {
        let tx = db.begin_write().unwrap();
        for name in chunk {
            let def: TableDefinition<&str, u64> = TableDefinition::new(name);
            tx.open_table(def).unwrap().insert("k", 1).unwrap();
        }
        tx.commit().unwrap();
    }
    // Readers: distinct names, existing or not, never grow residency past the bound.
    let view = store.snapshot().unwrap();
    for name in &names {
        let def: TableDefinition<&str, u64> = TableDefinition::new(name);
        agree(&db, &view, def);
        assert!(db.table_paths.len() <= TABLE_PATH_CACHE_CAPACITY);
    }
    assert!(!db.table_paths.is_empty());
}
