use kv::{Database, Error, TableDefinition};
use std::sync::Arc;
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

const TABLE: TableDefinition<&str, u64> = TableDefinition::new("table");

fn raw(path: &std::path::Path) -> (Database, Arc<Store>) {
    let store = Arc::new(
        Store::new(
            Group::create_image(path, 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    (Database::raw(store.clone(), b"native").unwrap(), store)
}

fn get_val(db: &Database, key: &str) -> u64 {
    db.begin_read()
        .unwrap()
        .open_table(TABLE)
        .unwrap()
        .get(key)
        .unwrap()
        .unwrap()
        .value()
}

#[test]
fn native_hook_typed_rows_and_staged_writer_publish_in_one_root() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("volume.img"));
    assert!(Arc::ptr_eq(&db.raw_store(), &store));
    let init = store.generation().unwrap();

    let tx = db.begin_write().unwrap();
    {
        let mut t = tx.open_table(TABLE).unwrap();
        t.insert("key", 1).unwrap();
        let old = t.get("key").unwrap().unwrap();
        tx.with_native(|r| {
            r.put(b"\x80pool/blob/v1/example", b"native payload")?;
            assert_eq!(
                r.get(b"\x80pool/blob/v1/example")?.unwrap().as_slice(),
                b"native payload"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(old.value(), 1);
    }
    let staged = tx.with_native(|r| Ok(r.write_cost())).unwrap();
    let (commit, limit) = tx.native_commit_budget().unwrap();
    assert!(
        commit.operations == staged.operations + 1
            && commit.bytes > staged.bytes
            && commit.fits(limit)
    );
    tx.commit().unwrap();
    assert_eq!(store.generation().unwrap(), init + 1);
    assert_eq!(
        store
            .get(b"\x80pool/blob/v1/example")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"native payload"
    );
    assert_eq!(get_val(&db, "key"), 1);

    // Nested borrow fails without panicking; u128 keys keep numeric order.
    const LARGE: TableDefinition<u128, u64> = TableDefinition::new("large");
    let keys = [0, 1, 1u128 << 63, 1u128 << 64, 1u128 << 127, u128::MAX];
    let tx = db.begin_write().unwrap();
    tx.with_native(|_| {
        assert!(matches!(
            tx.with_native(|_| Ok(())),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    })
    .unwrap();
    {
        let mut t = tx.open_table(LARGE).unwrap();
        for k in keys.into_iter().rev() {
            t.insert(k, 1).unwrap();
        }
    }
    tx.commit().unwrap();
    let act: Vec<_> = db
        .begin_read()
        .unwrap()
        .open_table(LARGE)
        .unwrap()
        .iter()
        .unwrap()
        .map(|r| r.unwrap().0.value())
        .collect();
    assert_eq!(act, keys);

    // Staged native writer preserves both namespace registries & read stamp checks.
    let spath = dir.path().join("staged.img");
    let (left, st) = raw(&spath);
    let right = Database::raw(st.clone(), b"another-namespace").unwrap();
    let g0 = st.generation().unwrap();
    let tx = left.begin_write().unwrap();
    {
        let mut t = tx.open_table(TABLE).unwrap();
        t.insert("shared", 11).unwrap();
        t.insert("left-only", 13).unwrap();
    }
    let tx = right
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    tx.open_table(TABLE).unwrap().insert("shared", 22).unwrap();
    let tx = left
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    assert_eq!(tx.open_table(TABLE).unwrap().len().unwrap(), 2);
    assert!(
        left.begin_read().unwrap().open_table(TABLE).is_err()
            && right.begin_read().unwrap().open_table(TABLE).is_err()
    );
    tx.into_staged_native().unwrap().commit().unwrap();
    assert_eq!(st.generation().unwrap(), g0 + 1);

    let (rl, rr) = (left.begin_read().unwrap(), right.begin_read().unwrap());
    let (tl, tr) = (rl.open_table(TABLE).unwrap(), rr.open_table(TABLE).unwrap());
    assert_eq!((tl.len().unwrap(), tr.len().unwrap()), (2, 1));
    assert_eq!(
        (
            tl.get("shared").unwrap().unwrap().value(),
            tl.get("left-only").unwrap().unwrap().value()
        ),
        (11, 13)
    );
    assert_eq!(tr.get("shared").unwrap().unwrap().value(), 22);
    assert!(tr.get("left-only").unwrap().is_none());

    let stamp = left.native_read_stamp(&rl, 0).unwrap();
    assert!(right.native_read_stamp(&rl, 0).is_none());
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
    let pfx = Database::native_namespace_prefix(b"native").unwrap();
    tx.with_native(|r| r.delete(&pfx)).unwrap();
    assert!(!tx.can_reuse_native_read(&stamp));
    drop(tx);

    let clone = dir.path().join("same-uuid.img");
    std::fs::copy(&spath, &clone).unwrap();
    let other = Arc::new(Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap());
    assert_eq!(other.id(), st.id());
    assert!(
        !Database::raw(other.clone(), b"native")
            .unwrap()
            .begin_write()
            .unwrap()
            .can_reuse_native_read(&stamp)
    );
    let mut foreign = other.begin_write().unwrap();
    foreign.put(b"unpublished", b"foreign").unwrap();
    assert!(matches!(
        left.adopt_native_write(foreign),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        (other.generation().unwrap(), other.activity().transactions),
        (g0 + 1, 0)
    );
    assert!(other.get(b"unpublished").unwrap().is_none());
}

#[test]
fn native_hook_errors_fault_fencing_and_snapshot_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("err.img");
    let (db, st) = raw(&path);
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let g = st.generation().unwrap();

    // Participant error and caught panic both poison and roll back.
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
    assert!(
        tx.with_native(|r| {
            r.put(b"\x80pool/blob/v1/unpublished", b"no")?;
            Err::<(), _>(Error::Conflict("fail".into()))
        })
        .is_err()
    );
    assert!(
        tx.commit().is_err()
            && st.generation().unwrap() == g
            && st.get(b"\x80pool/blob/v1/unpublished").unwrap().is_none()
    );
    assert_eq!(get_val(&db, "key"), 1);

    let tx = db.begin_write().unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: kv::Result<()> = tx.with_native(|r| {
                r.put(b"\x80pool/blob/v1/panicked", b"no")?;
                panic!("boom")
            });
        }))
        .is_err()
    );
    assert!(
        tx.commit().is_err()
            && st.generation().unwrap() == g
            && st.get(b"\x80pool/blob/v1/panicked").unwrap().is_none()
    );

    // Ambiguous publication fences writer and resolves on reopen.
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
    tx.with_native(|r| {
        r.inject_fault(Some(FaultInjection {
            event: 5,
            action: FaultAction::FailAfter,
        }))
    })
    .unwrap();
    assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))) && st.is_fenced());
    drop((db, st));
    let st = Arc::new(
        Store::new(
            Group::open(std::slice::from_ref(&path)).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let db = Database::raw(st, b"native").unwrap();
    assert_eq!(get_val(&db, "key"), 2);

    // Supplied/consumed snapshots preserve isolation, reject foreign store, survive drain.
    let spath = dir.path().join("snap.img");
    let (db, st) = raw(&spath);
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
    tx.commit().unwrap();
    let snap = st.snapshot().unwrap();
    let sg = snap.generation();
    let rd = db.begin_read_at(snap).unwrap();
    assert_eq!(st.activity().read_views, 1);
    let tbl = rd.open_table(TABLE).unwrap();
    assert_eq!(tbl.get("key").unwrap().unwrap().value(), 1);
    assert!(matches!(rd.into_snapshot(), Err(Error::Conflict(_))));
    drop(tbl);
    assert_eq!(st.activity().read_views, 0);
    let snap2 = db
        .begin_read_at(st.snapshot().unwrap())
        .unwrap()
        .into_snapshot()
        .unwrap();
    assert_eq!(snap2.generation(), sg);
    drop(snap2);

    let clone = dir.path().join("snap-same-uuid.img");
    std::fs::copy(&spath, &clone).unwrap();
    let other = Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap();
    let foreign = other.snapshot().unwrap();
    assert!(st.id() == other.id() && !foreign.belongs_to(&st));
    assert!(matches!(
        db.begin_read_at(foreign),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(other.activity().read_views, 0);

    let src = st.snapshot().unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
    tx.commit().unwrap();
    assert!(st.drain(std::time::Duration::from_millis(1)).is_err() && db.begin_read().is_err());
    let srx = Database::read_from_snapshot(src, b"native").unwrap();
    assert_eq!(
        srx.open_table(TABLE)
            .unwrap()
            .get("key")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    assert!(
        srx.open_table(TableDefinition::<&str, &[u8]>::new("table"))
            .is_err()
    );
}
