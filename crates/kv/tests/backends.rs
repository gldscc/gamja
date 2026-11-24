use kv::{Database, Error, TableDefinition, Value};
use std::{ops::Bound, sync::Arc};
use volume::{Limits, Store, device::Group};

const NUMBERS: TableDefinition<u64, u128> = TableDefinition::new("numbers");
const TEXT: TableDefinition<&str, u64> = TableDefinition::new("text");
const BYTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bytes");
const SMALL: TableDefinition<u32, &str> = TableDefinition::new("small");

fn database(root: &std::path::Path) -> (Database, Arc<Store>) {
    let group = Group::create_image(root.join("volume.img"), 64 * 1024 * 1024).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    (Database::raw(store.clone(), b"test").unwrap(), store)
}

fn reopen(root: &std::path::Path) -> Database {
    let group = Group::open(&[root.join("volume.img")]).unwrap();
    Database::raw(
        Arc::new(Store::new(group, Limits::default()).unwrap()),
        b"test",
    )
    .unwrap()
}

#[test]
fn multiple_tables_commit_atomically_and_numeric_ranges_keep_logical_order() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = database(root.path());
    let write = db.begin_write().unwrap();
    {
        let mut numbers = write.open_table(NUMBERS).unwrap();
        let mut text = write.open_table(TEXT).unwrap();
        assert!(write.open_table(NUMBERS).is_err());
        for key in [u64::MAX, 65536, 256, 0, 255, 65535, 1, 2] {
            numbers.insert(key, key as u128 + 17).unwrap();
        }
        text.insert("ready", 42).unwrap();
        assert_eq!(numbers.len().unwrap(), 8);
        assert_eq!(text.len().unwrap(), 1);
        let keys: Vec<_> = numbers
            .range(1..=65536)
            .unwrap()
            .map(|row| row.unwrap().0.value())
            .collect();
        assert_eq!(keys, [1, 2, 255, 256, 65535, 65536]);
    }
    write.commit().unwrap();
    let read = db.begin_read().unwrap();
    let numbers = read.open_table(NUMBERS).unwrap();
    assert_eq!(numbers.len().unwrap(), 8);
    let mut range = numbers
        .range((Bound::Included(1), Bound::Excluded(u64::MAX)))
        .unwrap();
    assert_eq!(range.next().unwrap().unwrap().0.value(), 1);
    assert_eq!(range.next_back().unwrap().unwrap().0.value(), 65536);
    assert_eq!(range.next().unwrap().unwrap().0.value(), 2);
    assert_eq!(range.next_back().unwrap().unwrap().0.value(), 65535);
    let rest: Vec<_> = range.map(|row| row.unwrap().0.value()).collect();
    assert_eq!(rest, [255, 256]);
    assert_eq!(
        read.open_table(TEXT)
            .unwrap()
            .get("ready")
            .unwrap()
            .unwrap()
            .value(),
        42
    );
    drop(numbers);
    drop(read);
    drop(db);
    drop(store);
    let db = reopen(root.path());
    let read = db.begin_read().unwrap();
    assert_eq!(read.open_table(NUMBERS).unwrap().len().unwrap(), 8);
    assert_eq!(
        read.open_table(NUMBERS)
            .unwrap()
            .get(u64::MAX)
            .unwrap()
            .unwrap()
            .value(),
        u64::MAX as u128 + 17
    );
}

#[test]
fn rollback_schema_checks_row_counts_and_snapshot_visibility_match() {
    let root = tempfile::tempdir().unwrap();
    let (db, _store) = database(root.path());
    {
        let write = db.begin_write().unwrap();
        write.open_table(TEXT).unwrap().insert("stable", 1).unwrap();
        write.commit().unwrap();
    }
    let old = db.begin_read().unwrap();
    {
        let write = db.begin_write().unwrap();
        let mut text = write.open_table(TEXT).unwrap();
        text.insert("stable", 2).unwrap();
        text.insert("discarded", 3).unwrap();
        assert_eq!(text.len().unwrap(), 2);
    }
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TEXT)
            .unwrap()
            .len()
            .unwrap(),
        1
    );
    {
        let write = db.begin_write().unwrap();
        let mut text = write.open_table(TEXT).unwrap();
        assert_eq!(text.insert("stable", 4).unwrap().unwrap().value(), 1);
        assert_eq!(text.len().unwrap(), 1);
        assert!(text.remove("missing").unwrap().is_none());
        text.insert("new", 5).unwrap();
        assert_eq!(text.remove("stable").unwrap().unwrap().value(), 4);
        assert_eq!(text.len().unwrap(), 1);
        drop(text);
        write.commit().unwrap();
    }
    assert_eq!(
        old.open_table(TEXT)
            .unwrap()
            .get("stable")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    let current = db.begin_read().unwrap();
    let table = current.open_table(TEXT).unwrap();
    assert!(table.get("stable").unwrap().is_none());
    assert_eq!(table.get("new").unwrap().unwrap().value(), 5);
    assert_eq!(table.len().unwrap(), 1);
    const WRONG: TableDefinition<&str, u32> = TableDefinition::new("text");
    assert!(matches!(
        current.open_table(WRONG),
        Err(Error::Corruption(_))
    ));
    const MISSING: TableDefinition<u64, u64> = TableDefinition::new("missing");
    assert!(matches!(
        current.open_table(MISSING),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn binary_and_empty_keys_respect_all_bound_variants_and_reverse_iteration() {
    let root = tempfile::tempdir().unwrap();
    let (db, _store) = database(root.path());
    let keys: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![0, 0],
        vec![0, 255],
        vec![1],
        vec![255],
        vec![255, 0],
    ];
    let write = db.begin_write().unwrap();
    {
        let mut table = write.open_table(BYTES).unwrap();
        for key in &keys {
            table.insert(key.as_slice(), key.as_slice()).unwrap();
        }
    }
    write.commit().unwrap();
    let read = db.begin_read().unwrap();
    let table = read.open_table(BYTES).unwrap();
    let all: Vec<_> = table
        .iter()
        .unwrap()
        .map(|row| row.unwrap().0.value().to_vec())
        .collect();
    assert_eq!(all, keys);
    let reverse: Vec<_> = table
        .iter()
        .unwrap()
        .rev()
        .map(|row| row.unwrap().0.value().to_vec())
        .collect();
    assert_eq!(reverse, keys.iter().rev().cloned().collect::<Vec<_>>());
    let low = &[0][..];
    let high = &[255][..];
    for lower_inclusive in [false, true] {
        for upper_inclusive in [false, true] {
            let lower = if lower_inclusive {
                Bound::Included(low)
            } else {
                Bound::Excluded(low)
            };
            let upper = if upper_inclusive {
                Bound::Included(high)
            } else {
                Bound::Excluded(high)
            };
            let actual: Vec<_> = table
                .range::<&[u8]>((lower, upper))
                .unwrap()
                .map(|row| row.unwrap().0.value().to_vec())
                .collect();
            let expected: Vec<_> = keys
                .iter()
                .filter(|key| {
                    if lower_inclusive {
                        key.as_slice() >= low
                    } else {
                        key.as_slice() > low
                    }
                })
                .filter(|key| {
                    if upper_inclusive {
                        key.as_slice() <= high
                    } else {
                        key.as_slice() < high
                    }
                })
                .cloned()
                .collect();
            assert_eq!(
                actual, expected,
                "inclusive={lower_inclusive}/{upper_inclusive}"
            );
        }
    }
    let empty: &[u8] = &[];
    let mut exact = table
        .range::<&[u8]>((Bound::Included(empty), Bound::Included(empty)))
        .unwrap();
    assert_eq!(exact.next_back().unwrap().unwrap().0.value(), empty);
    assert!(exact.next().is_none());
}

#[test]
fn kvt1_registry_and_wire_codec_match_on_disk_format_for_all_types() {
    assert_eq!(u32::type_name().name(), "u32");
    assert_eq!(u64::type_name().name(), "u64");
    assert_eq!(u128::type_name().name(), "u128");
    assert_eq!(<&str>::type_name().name(), "&str");
    assert_eq!(<&[u8]>::type_name().name(), "&[u8]");

    let root = tempfile::tempdir().unwrap();
    let (db, store) = database(root.path());
    {
        let tx = db.begin_write().unwrap();
        tx.open_table(NUMBERS)
            .unwrap()
            .insert(
                0x0102_0304_0506_0708,
                0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
            )
            .unwrap();
        tx.open_table(SMALL)
            .unwrap()
            .insert(0x0a0b_0c0d, "hello")
            .unwrap();
        tx.open_table(BYTES)
            .unwrap()
            .insert(&b"\x00\xff"[..], &b"raw"[..])
            .unwrap();
        tx.commit().unwrap();
    }

    // Verify exact KVT1 registry bytes for NUMBERS (Kind::U64=1, Kind::U128=2, rows=1, "u64", "u128").
    let mut expected_numbers_reg = Vec::new();
    expected_numbers_reg.extend_from_slice(b"KVT1");
    expected_numbers_reg.extend_from_slice(&[1, 2, 0, 0]);
    expected_numbers_reg.extend_from_slice(&1u64.to_be_bytes());
    expected_numbers_reg.extend_from_slice(&3u16.to_be_bytes());
    expected_numbers_reg.extend_from_slice(b"u64");
    expected_numbers_reg.extend_from_slice(&4u16.to_be_bytes());
    expected_numbers_reg.extend_from_slice(b"u128");
    assert_eq!(
        store
            .get(&prefix(b"test", "numbers", true))
            .unwrap()
            .unwrap()
            .as_slice(),
        expected_numbers_reg.as_slice()
    );

    // Numeric keys are stored big-endian for ordered scan; numeric values are little-endian.
    let mut expected_row_key = prefix(b"test", "numbers", false);
    expected_row_key.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(
        store.get(&expected_row_key).unwrap().unwrap().as_slice(),
        &0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128.to_le_bytes()
    );

    // Verify exact KVT1 registry bytes for SMALL (Kind::U32=5, Kind::String=4, rows=1, "u32", "&str").
    let mut expected_small_reg = Vec::new();
    expected_small_reg.extend_from_slice(b"KVT1");
    expected_small_reg.extend_from_slice(&[5, 4, 0, 0]);
    expected_small_reg.extend_from_slice(&1u64.to_be_bytes());
    expected_small_reg.extend_from_slice(&3u16.to_be_bytes());
    expected_small_reg.extend_from_slice(b"u32");
    expected_small_reg.extend_from_slice(&4u16.to_be_bytes());
    expected_small_reg.extend_from_slice(b"&str");
    assert_eq!(
        store
            .get(&prefix(b"test", "small", true))
            .unwrap()
            .unwrap()
            .as_slice(),
        expected_small_reg.as_slice()
    );

    // Verify pre-existing raw KVT1 table written directly to volume::Store decodes cleanly.
    const PREEXISTING: TableDefinition<&[u8], u32> = TableDefinition::new("preexisting");
    let mut pre_reg = Vec::new();
    pre_reg.extend_from_slice(b"KVT1");
    pre_reg.extend_from_slice(&[3, 5, 0, 0]);
    pre_reg.extend_from_slice(&1u64.to_be_bytes());
    pre_reg.extend_from_slice(&5u16.to_be_bytes());
    pre_reg.extend_from_slice(b"&[u8]");
    pre_reg.extend_from_slice(&3u16.to_be_bytes());
    pre_reg.extend_from_slice(b"u32");
    let mut pre_key = prefix(b"test", "preexisting", false);
    pre_key.extend_from_slice(b"k");
    store
        .transaction(|tx| {
            tx.put(&prefix(b"test", "preexisting", true), &pre_reg)?;
            tx.put(&pre_key, &0x1234_5678u32.to_le_bytes())
        })
        .unwrap();

    let read = db.begin_read().unwrap();
    let small = read.open_table(SMALL).unwrap();
    assert_eq!(small.get(0x0a0b_0c0d).unwrap().unwrap().value(), "hello");
    let pre = read.open_table(PREEXISTING).unwrap();
    assert_eq!(pre.len().unwrap(), 1);
    assert_eq!(pre.get(&b"k"[..]).unwrap().unwrap().value(), 0x1234_5678);
}

#[test]
fn native_namespaces_are_length_delimited_and_reserved_blob_keys_are_not_rows() {
    let root = tempfile::tempdir().unwrap();
    let (_, store) = database(root.path());
    let left = Database::raw(store.clone(), b"a").unwrap();
    let right = Database::raw(store.clone(), b"ab").unwrap();
    const LEFT: TableDefinition<&str, u64> = TableDefinition::new("bc");
    const RIGHT: TableDefinition<&str, u64> = TableDefinition::new("c");
    for (db, table, value) in [(&left, LEFT, 1), (&right, RIGHT, 2)] {
        let tx = db.begin_write().unwrap();
        tx.open_table(table).unwrap().insert("same", value).unwrap();
        tx.commit().unwrap();
    }
    store
        .transaction(|tx| tx.put(b"\x80pool/blob/v1/example", b"reserved"))
        .unwrap();
    assert_eq!(
        left.begin_read()
            .unwrap()
            .open_table(LEFT)
            .unwrap()
            .get("same")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    assert_eq!(
        right
            .begin_read()
            .unwrap()
            .open_table(RIGHT)
            .unwrap()
            .get("same")
            .unwrap()
            .unwrap()
            .value(),
        2
    );
    assert_eq!(
        left.begin_read()
            .unwrap()
            .open_table(LEFT)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        1
    );
}

fn prefix(namespace: &[u8], table: &str, registry: bool) -> Vec<u8> {
    let mut p = b"KV01".to_vec();
    p.extend_from_slice(&(namespace.len() as u16).to_be_bytes());
    p.extend_from_slice(namespace);
    p.push(if registry { 0 } else { 1 });
    p.extend_from_slice(&(table.len() as u16).to_be_bytes());
    p.extend_from_slice(table.as_bytes());
    if !registry {
        p.push(0);
    }
    p
}

#[test]
fn malformed_native_values_and_registry_fail_before_typed_decode() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = database(root.path());
    let tx = db.begin_write().unwrap();
    tx.open_table(NUMBERS).unwrap().insert(1, 10).unwrap();
    tx.commit().unwrap();
    let mut key = prefix(b"test", "numbers", false);
    key.extend_from_slice(&1u64.to_be_bytes());
    store.transaction(|tx| tx.put(&key, b"bad")).unwrap();
    let read = db.begin_read().unwrap();
    let table = read.open_table(NUMBERS).unwrap();
    assert!(matches!(table.get(1), Err(Error::Corruption(_))));
    assert!(matches!(
        table.iter().unwrap().next().unwrap(),
        Err(Error::Corruption(_))
    ));
    drop(table);
    drop(read);
    store
        .transaction(|tx| tx.put(&prefix(b"test", "numbers", true), b"unknown-schema"))
        .unwrap();
    assert!(matches!(
        db.begin_read().unwrap().open_table(NUMBERS),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn native_retained_value_and_range_guards_keep_their_budget_charges() {
    let root = tempfile::tempdir().unwrap();
    let group = Group::create_image(root.path().join("raw.img"), 64 * 1024 * 1024).unwrap();
    let limits = Limits {
        memory_bytes: 8 * 1024 * 1024,
        cache_bytes: 64 * 1024,
        max_result_bytes: 4 * 1024 * 1024,
        ..Default::default()
    };
    let store = Arc::new(Store::new(group, limits).unwrap());
    let db = Database::raw(store.clone(), b"budget").unwrap();
    let tx = db.begin_write().unwrap();
    {
        let mut table = tx.open_table(BYTES).unwrap();
        table
            .insert(&b"key"[..], vec![7u8; 60_000].as_slice())
            .unwrap();
    }
    tx.commit().unwrap();
    let read = db.begin_read().unwrap();
    let table = read.open_table(BYTES).unwrap();
    let baseline = store.budget_stats().used_bytes;
    let mut values = Vec::new();
    let mut denied = false;
    for _ in 0..256 {
        match table.get(&b"key"[..]) {
            Ok(Some(value)) => values.push(value),
            Err(Error::ResourceExhausted(_)) => {
                denied = true;
                break;
            }
            _ => panic!("unexpected get result"),
        }
    }
    assert!(denied);
    let retained = store.budget_stats().used_bytes;
    assert!(retained > baseline + 60_000);
    drop(values);
    assert!(store.budget_stats().used_bytes < retained);
    assert_eq!(
        table.get(&b"key"[..]).unwrap().unwrap().value().len(),
        60_000
    );
    let mut ranges = Vec::new();
    let mut denied = false;
    for _ in 0..256 {
        let next = table.iter().and_then(|mut range| range.next().unwrap());
        match next {
            Ok(pair) => ranges.push(pair),
            Err(Error::ResourceExhausted(_)) => {
                denied = true;
                break;
            }
            _ => panic!("unexpected range result"),
        }
    }
    assert!(denied);
    let retained = store.budget_stats().used_bytes;
    drop(ranges);
    assert!(store.budget_stats().used_bytes < retained);
}
