use std::collections::BTreeMap;
use volume::{
    Limits, PAGE_BYTES, Result, Store,
    device::{FaultAction, FaultInjection, Group},
};

fn store(path: &std::path::Path, limits: Limits) -> Result<Store> {
    Store::new(Group::create_image(path, 128 * 1024 * 1024)?, limits)
}

fn values(tx: &mut volume::Transaction<'_>, reverse: bool) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut cursor = None;
    let mut result = Vec::new();
    loop {
        let page = if reverse {
            tx.scan_reverse(cursor.as_deref(), 17)?
        } else {
            tx.scan(cursor.as_deref(), 17)?
        };
        result.extend(page.entries.iter().cloned());
        match &page.next_cursor {
            Some(key) => cursor = Some(key.clone()),
            None => break,
        }
    }
    Ok(result)
}

#[test]
fn native_batch_overlay_packing_leases_minimal_pages_and_commit_fault_atomicity() -> Result<()> {
    // 1. Overlay put/delete/overwrite, bidirectional scans, and payload packing without page padding.
    {
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("pool"), Limits::default())?;
        store.transaction(|tx| {
            for n in 0u16..80 {
                tx.put(&n.to_be_bytes(), &[n as u8; 7])?;
            }
            Ok(())
        })?;
        let old = store.snapshot()?;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = (0u16..80)
            .map(|n| (n.to_be_bytes().to_vec(), vec![n as u8; 7]))
            .collect();
        let mut tx = store.begin_write()?;
        for n in 0u16..120 {
            if n.is_multiple_of(3) {
                tx.delete(&n.to_be_bytes())?;
                model.remove(n.to_be_bytes().as_slice());
            } else {
                let value = vec![n as u8; 11];
                tx.put(&n.to_be_bytes(), &value)?;
                model.insert(n.to_be_bytes().to_vec(), value);
            }
        }
        tx.put(b"repeat", b"one")?;
        let first = tx.append_bytes(b"first")?;
        tx.put(b"repeat", b"two")?;
        tx.delete(b"repeat")?;
        let second = tx.append_bytes(b"second")?;
        assert_eq!(first.device, second.device);
        assert_eq!(first.segment, second.segment);
        assert_eq!(second.offset, first.offset + 5);
        assert_eq!(tx.appended_bytes(), 11);
        tx.put(b"repeat", b"last")?;
        model.insert(b"repeat".to_vec(), b"last".to_vec());
        assert_eq!(tx.get(b"repeat")?.unwrap().as_slice(), b"last");
        assert!(tx.get(&0u16.to_be_bytes())?.is_none());
        let expected: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(values(&mut tx, false)?, expected);
        let mut reversed = expected.clone();
        reversed.reverse();
        assert_eq!(values(&mut tx, true)?, reversed);
        assert_eq!(old.get(&0u16.to_be_bytes())?.unwrap().as_slice(), &[0; 7]);
        tx.commit()?;
        assert_eq!(store.get(b"repeat")?.unwrap().as_slice(), b"last");
        assert_eq!(old.get(&0u16.to_be_bytes())?.unwrap().as_slice(), &[0; 7]);
        let mut data = [0; 11];
        store.read_bytes(first, &mut data)?;
        assert_eq!(&data, b"firstsecond");
    }

    // 2. Repeated key updates retain only the latest value and returned results own their lease.
    {
        let directory = tempfile::tempdir()?;
        let limits = Limits {
            memory_bytes: 4 * 1024 * 1024,
            cache_bytes: 0,
            max_result_bytes: 1024 * 1024,
            max_write_operations: 2048,
            max_write_bytes: 128 * 1024 * 1024,
            ..Limits::default()
        };
        let store = store(&directory.path().join("leases"), limits)?;
        let baseline = store.budget_stats().used_bytes;
        let retained = {
            let mut tx = store.begin_write()?;
            for n in 0..1000u32 {
                tx.put(b"same", &vec![n as u8; 65536])?;
            }
            assert!(store.budget_stats().used_bytes < 3 * 1024 * 1024);
            let value = tx.get(b"same")?.unwrap();
            tx.abort()?;
            value
        };
        assert_eq!(retained[0], 999u32 as u8);
        assert!(store.get(b"same")?.is_none());
        assert!(store.budget_stats().used_bytes > baseline);
        drop(retained);
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }

    // 3. Native batch appends only final metadata pages and one root publication.
    {
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("minimal"), Limits::default())?;
        for start in (0u32..5000).step_by(500) {
            store.transaction(|tx| {
                for n in start..(start + 500).min(5000) {
                    tx.put(&n.to_be_bytes(), &[n as u8; 16])?;
                }
                Ok(())
            })?;
        }
        let before = store.stats()?;
        let generation = store.generation()?;
        let mut tx = store.begin_write()?;
        for n in 10u32..138 {
            tx.put(&n.to_be_bytes(), &[5; 20])?;
        }
        assert_eq!(tx.appended_bytes(), 0);
        tx.commit()?;
        let after = store.stats()?;
        let bytes = after.devices[0].committed_tail - before.devices[0].committed_tail;
        assert!(bytes <= 5 * PAGE_BYTES as u64, "appended bytes={bytes}");
        assert_eq!(store.generation()?, generation + 1);
    }

    // 4. Commit-time COW and publication faults never expose a partially applied batch.
    for event in 1..=8 {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("fault");
        let store = store(&path, Limits::default())?;
        store.transaction(|tx| {
            tx.put(b"a", b"old")?;
            tx.put(b"b", b"old")
        })?;
        let old = store.snapshot()?;
        let mut tx = store.begin_write()?;
        tx.put(b"a", b"new")?;
        tx.put(b"b", b"new")?;
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailAfter,
        }))?;
        let result = tx.commit();
        assert_eq!(old.get(b"a")?.unwrap().as_slice(), b"old");
        drop(old);
        if result.is_err() {
            assert!(store.is_fenced());
        }
        drop(store);
        let reopened = Store::new(Group::open(std::slice::from_ref(&path))?, Limits::default())?;
        let a = reopened.get(b"a")?.unwrap();
        let b = reopened.get(b"b")?.unwrap();
        assert_eq!(a.as_slice(), b.as_slice());
        assert!(a.as_slice() == b"old" || a.as_slice() == b"new");
    }
    Ok(())
}
