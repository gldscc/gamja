use crate::tree_support::Pages;
use std::os::unix::fs::FileExt;
use volume::{
    Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    device::Group,
    format::DATA_START,
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, Tree},
};

#[test]
fn immutable_roots_upsert_delete_and_empty_values() -> Result<()> {
    let mut pages = Pages::default();
    let empty = Tree::empty();
    let first = empty.insert(&mut pages, b"", b"")?;
    let second = first.insert(&mut pages, b"key", b"value")?;
    assert_eq!(first.get(&pages, b"key")?, None);
    assert_eq!(first.get(&pages, b"")?, Some(Vec::new()));
    let third = second.insert(&mut pages, b"key", b"changed")?;
    assert_eq!(second.get(&pages, b"key")?, Some(b"value".to_vec()));
    assert_eq!(third.get(&pages, b"key")?, Some(b"changed".to_vec()));
    let count = pages.pages.len();
    assert_eq!(third.insert(&mut pages, b"key", b"changed")?, third);
    assert_eq!(third.delete(&mut pages, b"missing")?, third);
    assert_eq!(pages.pages.len(), count);
    let fourth = third.delete(&mut pages, b"key")?.delete(&mut pages, b"")?;
    assert_eq!(fourth.root(), None);
    assert_eq!(empty.root(), None);
    assert!(second.root().is_some());
    Ok(())
}

#[test]
fn forward_and_reverse_pages_use_exclusive_cursors() -> Result<()> {
    let mut pages = Pages::default();
    let mut tree = Tree::empty();
    for n in 0u32..350 {
        tree = tree.insert(&mut pages, &n.to_be_bytes(), &n.to_le_bytes())?;
    }
    let mut after = None;
    let mut seen = Vec::new();
    loop {
        let page = tree.scan(&pages, after.as_deref(), 17)?;
        seen.extend(page.entries);
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => break,
        }
    }
    assert_eq!(seen.len(), 350);
    for (n, (key, value)) in seen.iter().enumerate() {
        assert_eq!(key, &(n as u32).to_be_bytes());
        assert_eq!(value, &(n as u32).to_le_bytes());
    }
    let mut before = None;
    let mut reversed = Vec::new();
    loop {
        let page = tree.scan_reverse(&pages, before.as_deref(), 19)?;
        reversed.extend(page.entries);
        match page.next_cursor {
            Some(cursor) => before = Some(cursor),
            None => break,
        }
    }
    seen.reverse();
    assert_eq!(reversed, seen);
    let around = tree.scan_reverse(&pages, Some(&100u32.to_be_bytes()), 1)?;
    assert_eq!(around.entries[0].0, 99u32.to_be_bytes());
    assert!(matches!(
        tree.scan(&pages, None, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        tree.scan_reverse(&pages, None, 129),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn packed_pages_overflow_keys_values_and_root_collapse_preserve_snapshots() -> Result<()> {
    // 1. Packed full page stays reachable through GC and rejects payload corruption.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("packed");
        let mut group = Group::create_image(&path, 64 << 20)?;
        let value = [9; PAGE_BYTES];
        let tree = Tree::empty().insert(&mut group, b"key", &value)?;
        group.commit(tree.root())?;
        let mut marked = Vec::new();
        tree.visit_pages(&group, |at| {
            marked.push(at);
            Ok(())
        })?;
        assert_eq!(marked.len(), 2);
        let payload = marked
            .into_iter()
            .find(|at| Some(*at) != tree.root())
            .unwrap();
        group.collect_segments(|_, _| Ok(()))?;
        drop(group);

        let group = Group::open(std::slice::from_ref(&path))?;
        let tree = Tree::new(group.root());
        assert_eq!(tree.get(&group, b"key")?, Some(value.to_vec()));
        assert_eq!(
            tree.scan(&group, None, 1)?.entries,
            [(b"key".to_vec(), value.to_vec())]
        );
        drop(group);
        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.write_all_at(
            &[1],
            DATA_START + payload.segment * SEGMENT_BYTES + u64::from(payload.offset),
        )?;
        file.sync_all()?;
        let group = Group::open(&[path])?;
        assert!(matches!(
            tree.get(&group, b"key"),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            tree.visit_pages(&group, |_| Ok(())),
            Err(Error::Corruption(_))
        ));
    }

    // 2. Large indirect keys and checked overflow values roundtrip and reject oversize inputs.
    {
        let mut pages = Pages::default();
        let mut tree = Tree::empty();
        let mut key = vec![13; MAX_KEY_BYTES];
        let value: Vec<u8> = (0..MAX_VALUE_BYTES).map(|n| (n % 251) as u8).collect();
        for n in 0u8..40 {
            key[MAX_KEY_BYTES - 1] = n;
            tree = tree.insert(&mut pages, &key, &value)?;
        }
        for n in 0u8..40 {
            key[MAX_KEY_BYTES - 1] = n;
            assert_eq!(tree.get(&pages, &key)?, Some(value.clone()));
        }
        let mut cursor = tree.cursor(None)?;
        let mut count = 0;
        while let Some((k, bytes)) = cursor.next(&pages)? {
            assert_eq!(k.len(), MAX_KEY_BYTES);
            assert_eq!(bytes, value);
            count += 1;
        }
        assert_eq!(count, 40);
        assert!(matches!(
            tree.insert(&mut pages, &vec![0; MAX_KEY_BYTES + 1], b"x"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            tree.insert(&mut pages, b"x", &vec![0; MAX_VALUE_BYTES + 1]),
            Err(Error::InvalidArgument(_))
        ));
    }

    // 3. Repeated splits followed by deletions collapse root without changing old snapshot.
    let mut pages = Pages::default();
    let mut tree = Tree::empty();
    for n in 0u32..600 {
        let mut key = vec![0; 256];
        key[..4].copy_from_slice(&n.to_be_bytes());
        tree = tree.insert(&mut pages, &key, &[9; 128])?;
    }
    let original = tree;
    for n in (0u32..600).rev() {
        let mut key = vec![0; 256];
        key[..4].copy_from_slice(&n.to_be_bytes());
        tree = tree.delete(&mut pages, &key)?;
    }
    assert!(tree.root().is_none());
    assert_eq!(original.scan(&pages, None, 128)?.entries.len(), 128);
    let mut key = vec![0; 256];
    key[..4].copy_from_slice(&599u32.to_be_bytes());
    assert_eq!(original.get(&pages, &key)?, Some(vec![9; 128]));
    Ok(())
}
