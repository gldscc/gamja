use kv::{Database, Error, TableDefinition};
use std::sync::Arc;
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

const TABLE: TableDefinition<&str, u64> = TableDefinition::new("table");
fn raw(path: &std::path::Path) -> (Database, Arc<Store>) {
    let group = Group::create_image(path, 64 * 1024 * 1024).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    (Database::raw(store.clone(), b"native").unwrap(), store)
}

#[test]
fn native_hook_and_typed_rows_publish_in_exactly_the_same_root() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = raw(&root.path().join("volume.img"));
    assert!(db.is_native());
    assert!(db.raw_store().is_some());
    let initial = store.generation().unwrap();
    let tx = db.begin_write().unwrap();
    {
        let mut table = tx.open_table(TABLE).unwrap();
        table.insert("key", 1).unwrap();
        let old = table.get("key").unwrap().unwrap();
        tx.with_native(|raw| {
            raw.put(b"\x80pool/blob/v1/example", b"native payload")?;
            assert_eq!(
                raw.get(b"\x80pool/blob/v1/example")?.unwrap().as_slice(),
                b"native payload"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(old.value(), 1);
    }
    let staged = tx.with_native(|raw| Ok(raw.write_cost())).unwrap();
    let (commit, limit) = tx.native_commit_budget().unwrap();
    assert_eq!(commit.operations, staged.operations + 1);
    assert!(commit.bytes > staged.bytes && commit.fits(limit));
    tx.commit().unwrap();
    assert_eq!(store.generation().unwrap(), initial + 1);
    assert_eq!(
        store
            .get(b"\x80pool/blob/v1/example")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"native payload"
    );
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TABLE)
            .unwrap()
            .get("key")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
}

#[test]
fn staged_native_writer_preserves_both_namespace_registries_in_one_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.img");
    let (left, store) = raw(&path);
    let right = Database::raw(store.clone(), b"another-namespace").unwrap();
    let generation = store.generation().unwrap();

    let tx = left.begin_write().unwrap();
    {
        let mut table = tx.open_table(TABLE).unwrap();
        table.insert("shared", 11).unwrap();
        table.insert("left-only", 13).unwrap();
    }
    let tx = right
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    tx.open_table(TABLE).unwrap().insert("shared", 22).unwrap();
    let tx = left
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    assert_eq!(tx.open_table(TABLE).unwrap().len().unwrap(), 2);
    for db in [&left, &right] {
        assert!(db.begin_read().unwrap().open_table(TABLE).is_err());
    }
    tx.into_staged_native().unwrap().commit().unwrap();
    assert_eq!(store.generation().unwrap(), generation + 1);

    let read_left = left.begin_read().unwrap();
    let read_right = right.begin_read().unwrap();
    let table_left = read_left.open_table(TABLE).unwrap();
    let table_right = read_right.open_table(TABLE).unwrap();
    assert_eq!(table_left.len().unwrap(), 2);
    assert_eq!(table_right.len().unwrap(), 1);
    assert_eq!(table_left.get("shared").unwrap().unwrap().value(), 11);
    assert_eq!(table_left.get("left-only").unwrap().unwrap().value(), 13);
    assert_eq!(table_right.get("shared").unwrap().unwrap().value(), 22);
    assert!(table_right.get("left-only").unwrap().is_none());

    let stamp = left.native_read_stamp(&read_left, 0).unwrap();
    assert!(right.native_read_stamp(&read_left, 0).is_none());
    let tx = right.begin_write().unwrap();
    assert!(!tx.can_reuse_native_read(&stamp));
    tx.open_table(TABLE)
        .unwrap()
        .insert("unrelated", 23)
        .unwrap();
    let tx = left
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    assert!(tx.can_reuse_native_read(&stamp));
    let prefix = Database::native_namespace_prefix(b"native").unwrap();
    tx.with_native(|raw| raw.delete(&prefix)).unwrap();
    assert!(!tx.can_reuse_native_read(&stamp));
    drop(tx);

    let clone = dir.path().join("same-uuid.img");
    std::fs::copy(&path, &clone).unwrap();
    let other = Arc::new(Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap());
    assert_eq!(other.id(), store.id());
    let copied_db = Database::raw(other.clone(), b"native").unwrap();
    let copied = copied_db.begin_write().unwrap();
    assert!(!copied.can_reuse_native_read(&stamp));
    drop(copied);
    let mut foreign = other.begin_write().unwrap();
    foreign.put(b"unpublished", b"foreign").unwrap();
    assert!(matches!(
        left.adopt_native_write(foreign),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(other.generation().unwrap(), generation + 1);
    assert_eq!(other.activity().transactions, 0);
    assert!(other.get(b"unpublished").unwrap().is_none());
}

#[test]
fn stamped_replacement_skips_the_old_row_read_without_changing_row_count() {
    const OTHER: TableDefinition<&str, u64> = TableDefinition::new("other");
    const BYTES: TableDefinition<&str, &[u8]> = TableDefinition::new("bytes");
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("volume.img"));
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("present", 1).unwrap();
    tx.open_table(OTHER).unwrap().insert("present", 4).unwrap();
    tx.open_table(BYTES)
        .unwrap()
        .insert("present", b"old".as_slice())
        .unwrap();
    tx.commit().unwrap();

    let read = db.begin_read().unwrap();
    let stamp = db.native_read_stamp(&read, 0).unwrap();
    let table = read.open_table(TABLE).unwrap();
    assert!(table.get_stamped("missing", &stamp).unwrap().is_none());
    let (value, row) = table.get_stamped("present", &stamp).unwrap().unwrap();
    assert_eq!(value.value(), 1);
    let (_, bytes_row) = read
        .open_table(BYTES)
        .unwrap()
        .get_stamped("present", &stamp)
        .unwrap()
        .unwrap();
    drop((read, table, value));

    let tx = db.begin_write().unwrap();
    {
        let mut bytes = tx.open_table(BYTES).unwrap();
        let oversized = vec![0; volume::tree::MAX_VALUE_BYTES + 1];
        assert!(matches!(
            bytes.replace_stamped(&bytes_row, oversized.as_slice()),
            Err(Error::InvalidArgument(_))
        ));
        assert!(
            bytes
                .replace_stamped(&bytes_row, b"new".as_slice())
                .unwrap()
        );
    }
    {
        let mut other = tx.open_table(OTHER).unwrap();
        other.insert("unrelated", 5).unwrap();
        assert!(!other.replace_stamped(&row, 9).unwrap());
    }
    let mut table = tx.open_table(TABLE).unwrap();
    let before = tx.with_native(|raw| Ok(raw.operations())).unwrap();
    assert!(table.replace_stamped(&row, 2).unwrap());
    assert_eq!(
        tx.with_native(|raw| Ok(raw.operations())).unwrap(),
        before + 1
    );
    assert_eq!(table.len().unwrap(), 1);
    assert!(!table.replace_stamped(&row, 9).unwrap());
    assert_eq!(table.get("present").unwrap().unwrap().value(), 2);
    drop(table);
    tx.commit().unwrap();

    let tx = db.begin_write().unwrap();
    let mut table = tx.open_table(TABLE).unwrap();
    assert!(!table.replace_stamped(&row, 9).unwrap());
    drop(table);
    drop(tx);

    let read = db.begin_read().unwrap();
    let stamp = db.native_read_stamp(&read, 0).unwrap();
    let (_, row) = read
        .open_table(TABLE)
        .unwrap()
        .get_stamped("present", &stamp)
        .unwrap()
        .unwrap();
    let before = store.generation().unwrap();
    let tx = db.begin_write().unwrap();
    let mut table = tx.open_table(TABLE).unwrap();
    table.remove("present").unwrap();
    assert!(!table.replace_stamped(&row, 9).unwrap());
    assert_eq!(table.len().unwrap(), 0);
    drop(table);
    drop(tx);
    assert_eq!(store.generation().unwrap(), before);
}

#[test]
fn native_hook_error_poisons_the_facade_and_rolls_back_all_participants() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = raw(&root.path().join("volume.img"));
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let generation = store.generation().unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
    let failed: kv::Result<()> = tx.with_native(|raw| {
        raw.put(b"\x80pool/blob/v1/unpublished", b"not committed")?;
        Err(Error::Conflict("injected participant failure".into()))
    });
    assert!(failed.is_err());
    assert!(tx.commit().is_err());
    assert_eq!(store.generation().unwrap(), generation);
    assert!(
        store
            .get(b"\x80pool/blob/v1/unpublished")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TABLE)
            .unwrap()
            .get("key")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
}

#[test]
fn nested_native_borrow_is_rejected_without_panicking() {
    let root = tempfile::tempdir().unwrap();
    let (db, _store) = raw(&root.path().join("volume.img"));
    let tx = db.begin_write().unwrap();
    tx.with_native(|_| {
        assert!(matches!(
            tx.with_native(|_| Ok(())),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    })
    .unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let file = Database::create(root.path().join("reference.redb")).unwrap();
    assert!(!file.is_native());
    assert!(file.raw_store().is_none());
    assert!(matches!(
        file.begin_write().unwrap().with_native(|_| Ok(())),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn ambiguous_native_publication_error_is_preserved_and_reopen_resolves_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("volume.img");
    let (db, store) = raw(&path);
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
    tx.with_native(|native| {
        native.inject_fault(Some(FaultInjection {
            // Leaf write, candidate root write, payload flush, witness write, witness flush.
            event: 5,
            action: FaultAction::FailAfter,
        }))
    })
    .unwrap();
    assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))));
    assert!(store.is_fenced());
    drop(db);
    drop(store);
    let store = Arc::new(
        Store::new(
            Group::open(std::slice::from_ref(&path)).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let db = Database::raw(store, b"native").unwrap();
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TABLE)
            .unwrap()
            .get("key")
            .unwrap()
            .unwrap()
            .value(),
        2
    );
}

#[test]
fn u128_keys_sort_numerically_on_both_backends() {
    for native in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let db = if native {
            raw(&root.path().join("volume.img")).0
        } else {
            Database::create(root.path().join("reference.redb")).unwrap()
        };
        const LARGE: TableDefinition<u128, u64> = TableDefinition::new("large");
        let keys = [0, 1, 1u128 << 63, 1u128 << 64, 1u128 << 127, u128::MAX];
        let tx = db.begin_write().unwrap();
        {
            let mut table = tx.open_table(LARGE).unwrap();
            for key in keys.into_iter().rev() {
                table.insert(key, 1).unwrap();
            }
        }
        tx.commit().unwrap();
        let read = db.begin_read().unwrap();
        let table = read.open_table(LARGE).unwrap();
        let actual: Vec<_> = table
            .iter()
            .unwrap()
            .map(|row| row.unwrap().0.value())
            .collect();
        assert_eq!(actual, keys);
    }
}

#[test]
fn caught_native_callback_panic_cannot_publish_partial_writes() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = raw(&root.path().join("volume.img"));
    let generation = store.generation().unwrap();
    let tx = db.begin_write().unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: kv::Result<()> = tx.with_native(|native| {
            native.put(b"\x80pool/blob/v1/panicked", b"partial")?;
            panic!("injected participant panic")
        });
    }));
    assert!(panic.is_err());
    assert!(tx.commit().is_err());
    assert_eq!(store.generation().unwrap(), generation);
    assert!(store.get(b"\x80pool/blob/v1/panicked").unwrap().is_none());
}

#[test]
fn supplied_snapshot_factory_keeps_old_rows_after_ordinary_admission_closes() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("volume.img"));
    {
        let tx = db.begin_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
        tx.commit().unwrap();
    }
    let source = store.snapshot().unwrap();
    {
        let tx = db.begin_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
        tx.commit().unwrap();
    }
    assert!(store.drain(std::time::Duration::from_millis(1)).is_err());
    assert!(db.begin_read().is_err());
    let tx = Database::read_from_snapshot(source, b"native").unwrap();
    assert_eq!(
        tx.open_table(TABLE)
            .unwrap()
            .get("key")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    assert!(
        tx.open_table(TableDefinition::<&str, &[u8]>::new("table"))
            .is_err()
    );
}

#[test]
fn consumed_snapshot_keeps_one_view_and_rejects_other_owner_even_with_same_group_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source.img");
    let (db, store) = raw(&path);
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let snapshot = store.snapshot().unwrap();
    let generation = snapshot.generation();
    let read = db.begin_read_at(snapshot).unwrap();
    assert_eq!(store.activity().read_views, 1);
    let table = read.open_table(TABLE).unwrap();
    assert_eq!(table.get("key").unwrap().unwrap().value(), 1);
    assert!(matches!(read.into_snapshot(), Err(Error::Conflict(_))));
    assert_eq!(store.activity().read_views, 1);
    drop(table);
    assert_eq!(store.activity().read_views, 0);
    let read = db.begin_read_at(store.snapshot().unwrap()).unwrap();
    let snapshot = read.into_snapshot().unwrap();
    assert_eq!(snapshot.generation(), generation);
    assert_eq!(store.activity().read_views, 1);
    drop(snapshot);
    let clone = directory.path().join("same-uuid.img");
    std::fs::copy(&path, &clone).unwrap();
    let other = Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap();
    assert_eq!(store.id(), other.id());
    let foreign = other.snapshot().unwrap();
    assert!(!foreign.belongs_to(&store));
    assert!(matches!(
        db.begin_read_at(foreign),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(other.activity().read_views, 0);
    assert_eq!(store.activity().read_views, 0);
}
