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
    assert!(first.get(&pages, b"key")?.is_none() && first.get(&pages, b"")? == Some(Vec::new()));
    let third = second.insert(&mut pages, b"key", b"changed")?;
    assert_eq!(
        (second.get(&pages, b"key")?, third.get(&pages, b"key")?),
        (Some(b"value".to_vec()), Some(b"changed".to_vec()))
    );
    let count = pages.pages.len();
    assert!(
        third.insert(&mut pages, b"key", b"changed")? == third
            && third.delete(&mut pages, b"missing")? == third
            && pages.pages.len() == count
    );
    let fourth = third.delete(&mut pages, b"key")?.delete(&mut pages, b"")?;
    assert!(fourth.root().is_none() && empty.root().is_none() && second.root().is_some());
    Ok(())
}

#[test]
fn forward_and_reverse_pages_use_exclusive_cursors() -> Result<()> {
    let (mut pages, mut tree) = (Pages::default(), Tree::empty());
    for n in 0u32..350 {
        tree = tree.insert(&mut pages, &n.to_be_bytes(), &n.to_le_bytes())?;
    }
    let (mut after, mut seen) = (None, Vec::new());
    loop {
        let page = tree.scan(&pages, after.as_deref(), 17)?;
        seen.extend(page.entries);
        match page.next_cursor {
            Some(c) => after = Some(c),
            None => break,
        }
    }
    assert_eq!(seen.len(), 350);
    for (n, (k, v)) in seen.iter().enumerate() {
        assert!(*k == (n as u32).to_be_bytes() && *v == (n as u32).to_le_bytes());
    }
    let (mut before, mut reversed) = (None, Vec::new());
    loop {
        let page = tree.scan_reverse(&pages, before.as_deref(), 19)?;
        reversed.extend(page.entries);
        match page.next_cursor {
            Some(c) => before = Some(c),
            None => break,
        }
    }
    seen.reverse();
    assert_eq!(reversed, seen);
    assert_eq!(
        tree.scan_reverse(&pages, Some(&100u32.to_be_bytes()), 1)?
            .entries[0]
            .0,
        99u32.to_be_bytes()
    );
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
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("packed");
        let mut group = Group::create_image(&path, 64 << 20)?;
        let btree_base = group.block_container().btree_window().0;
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
        assert!(
            tree.get(&group, b"key")? == Some(value.to_vec())
                && tree.scan(&group, None, 1)?.entries == [(b"key".to_vec(), value.to_vec())]
        );
        drop(group);
        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.write_all_at(
            &[1],
            btree_base + DATA_START + payload.segment * SEGMENT_BYTES + u64::from(payload.offset),
        )?;
        file.sync_all()?;
        let group = Group::open(&[path])?;
        assert!(
            matches!(tree.get(&group, b"key"), Err(Error::Corruption(_)))
                && matches!(
                    tree.visit_pages(&group, |_| Ok(())),
                    Err(Error::Corruption(_))
                )
        );
    }
    {
        let (mut pages, mut tree) = (Pages::default(), Tree::empty());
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
        let (mut cursor, mut count) = (tree.cursor(None)?, 0);
        while let Some((k, bytes)) = cursor.next(&pages)? {
            assert!(k.len() == MAX_KEY_BYTES && bytes == value);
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
    let (mut pages, mut tree) = (Pages::default(), Tree::empty());
    for n in 0u32..600 {
        let mut k = vec![0; 256];
        k[..4].copy_from_slice(&n.to_be_bytes());
        tree = tree.insert(&mut pages, &k, &[9; 128])?;
    }
    let original = tree;
    for n in (0u32..600).rev() {
        let mut k = vec![0; 256];
        k[..4].copy_from_slice(&n.to_be_bytes());
        tree = tree.delete(&mut pages, &k)?;
    }
    let mut k = vec![0; 256];
    k[..4].copy_from_slice(&599u32.to_be_bytes());
    assert!(
        tree.root().is_none()
            && original.scan(&pages, None, 128)?.entries.len() == 128
            && original.get(&pages, &k)? == Some(vec![9; 128])
    );
    Ok(())
}
