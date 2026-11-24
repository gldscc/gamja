mod tree_support;
use std::collections::BTreeMap;
use tree_support::Pages;
use volume::{
    Error, Result,
    tree::{Mutation, Tree},
};

#[test]
fn shared_leaf_updates_append_shared_ancestors_once_instead_of_per_mutation() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u32..5000).map(|n| Ok((n.to_be_bytes().to_vec(), vec![n as u8; 16]))),
    )?;
    let mut sequential = Pages {
        pages: pages.pages.clone(),
        ..Pages::default()
    };
    let start = pages.pages.len();
    let keys: Vec<_> = (10u32..138).map(u32::to_be_bytes).collect();
    let values = vec![5u8; 20];
    let mutations: Vec<_> = keys
        .iter()
        .map(|key| Mutation {
            key,
            value: Some(&values),
        })
        .collect();
    let batched = tree.apply_batch(&mut pages, &mutations)?;
    let mut one = tree;
    for mutation in &mutations {
        one = one.insert(&mut sequential, mutation.key, mutation.value.unwrap())?;
    }
    let batch_pages = pages.pages.len() - start;
    let single_pages = sequential.pages.len() - start;
    eprintln!("shared-leaf metadata pages: batch={batch_pages}, point-loop={single_pages}");
    assert!(batch_pages <= 5, "batch_pages={batch_pages}");
    assert!(
        single_pages > batch_pages * 20,
        "single={single_pages},batch={batch_pages}"
    );
    let mut a = batched.cursor(None)?;
    let mut b = one.cursor(None)?;
    loop {
        let left = a.next(&pages)?;
        let right = b.next(&sequential)?;
        assert_eq!(left, right);
        if left.is_none() {
            break;
        }
    }
    assert_eq!(tree.get(&pages, &10u32.to_be_bytes())?, Some(vec![10; 16]));
    Ok(())
}

#[test]
fn randomized_batched_put_delete_noop_and_range_results_match_test_model() -> Result<()> {
    let mut pages = Pages::default();
    let mut tree = Tree::empty();
    let mut model = BTreeMap::<Vec<u8>, Vec<u8>>::new();
    let mut seed = 19u64;
    for round in 0..100 {
        let mut batch = BTreeMap::new();
        for _ in 0..50 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let key = ((seed % 1000) as u16).to_be_bytes().to_vec();
            let value = if seed.is_multiple_of(4) {
                None
            } else {
                Some(vec![
                    (seed >> 16) as u8;
                    if seed.is_multiple_of(13) {
                        700
                    } else {
                        (seed % 180) as usize
                    }
                ])
            };
            batch.insert(key, value);
        }
        let mutations: Vec<_> = batch
            .iter()
            .map(|(key, value)| Mutation {
                key,
                value: value.as_deref(),
            })
            .collect();
        let old = tree;
        tree = tree.apply_batch(&mut pages, &mutations)?;
        for (key, value) in batch {
            match value {
                Some(value) => {
                    model.insert(key, value);
                }
                None => {
                    model.remove(&key);
                }
            }
        }
        if round % 10 == 0 {
            let mut cursor = tree.cursor(None)?;
            let mut actual = BTreeMap::new();
            while let Some((key, value)) = cursor.next(&pages)? {
                actual.insert(key, value);
            }
            assert_eq!(actual, model);
            let _ = old.scan(&pages, None, 128)?;
        }
    }
    Ok(())
}

#[test]
fn a_large_single_batch_builds_all_needed_root_levels_and_deletes_back_to_empty() -> Result<()> {
    let mut pages = Pages::default();
    let entries: Vec<_> = (0u32..2000)
        .map(|n| {
            let mut key = vec![0; 256];
            key[..4].copy_from_slice(&n.to_be_bytes());
            (key, vec![n as u8; 256])
        })
        .collect();
    let mutations: Vec<_> = entries
        .iter()
        .map(|(key, value)| Mutation {
            key,
            value: Some(value),
        })
        .collect();
    let tree = Tree::empty().apply_batch(&mut pages, &mutations)?;
    assert!(pages.pages.len() < 400);
    for n in [0usize, 777, 1999] {
        assert_eq!(tree.get(&pages, &entries[n].0)?, Some(entries[n].1.clone()));
    }
    let deletes: Vec<_> = entries
        .iter()
        .map(|(key, _)| Mutation { key, value: None })
        .collect();
    let empty = tree.apply_batch(&mut pages, &deletes)?;
    assert_eq!(empty.root(), None);
    assert_eq!(tree.scan_reverse(&pages, None, 128)?.entries.len(), 128);
    Ok(())
}

#[test]
fn noops_and_bad_order_do_not_append_pages_or_change_the_root() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::empty().insert(&mut pages, b"a", b"value")?;
    let count = pages.pages.len();
    assert_eq!(
        tree.apply_batch(
            &mut pages,
            &[
                Mutation {
                    key: b"a",
                    value: Some(b"value")
                },
                Mutation {
                    key: b"missing",
                    value: None
                }
            ]
        )?,
        tree
    );
    assert_eq!(pages.pages.len(), count);
    assert!(matches!(
        tree.apply_batch(
            &mut pages,
            &[
                Mutation {
                    key: b"b",
                    value: None
                },
                Mutation {
                    key: b"a",
                    value: None
                }
            ]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Tree::batch_working_bytes(usize::MAX),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(pages.pages.len(), count);
    Ok(())
}

#[test]
fn indirect_separator_batch_reads_scale_with_fanout_instead_of_its_square() -> Result<()> {
    fn measured(count: u32) -> Result<usize> {
        let mut pages = Pages::default();
        fn key(n: u32) -> Vec<u8> {
            let mut key = n.to_be_bytes().to_vec();
            key.resize(8192, b'x');
            key
        }
        let tree = Tree::bulk_load(&mut pages, (0..count).map(|n| Ok((key(n), vec![1; 200]))))?;
        pages.reads.set(0);
        let key = key(count / 2);
        let next = tree.apply_batch(
            &mut pages,
            &[Mutation {
                key: &key,
                value: Some(b"changed"),
            }],
        )?;
        let reads = pages.reads.get();
        assert_eq!(next.get(&pages, &key)?, Some(b"changed".to_vec()));
        assert_eq!(tree.get(&pages, &key)?, Some(vec![1; 200]));
        Ok(reads)
    }
    let small = measured(300)?;
    let large = measured(600)?;
    eprintln!("indirect separator reads for one update:300keys={small},600keys={large}");
    assert!(
        large <= small * 2 + 100,
        "quadratic branch work: small={small},large={large}"
    );
    assert!(
        large < 1400,
        "one path should not reread every external separator per child: {large}"
    );
    Ok(())
}

#[test]
fn incremental_hash_and_append_splits_keep_bounded_leaf_fill_and_cow_pages() -> Result<()> {
    fn measured(keys: &[Vec<u8>], batched: bool) -> Result<(usize, usize, usize)> {
        let mut pages = Pages::default();
        let mut tree = Tree::empty();
        let value = [7; 80];
        for key in keys {
            tree = if batched {
                tree.apply_batch(
                    &mut pages,
                    &[Mutation {
                        key,
                        value: Some(&value),
                    }],
                )?
            } else {
                tree.insert(&mut pages, key, &value)?
            };
        }
        let mut leaves = 0;
        let mut branches = 0;
        tree.visit_pages(&pages, |address| {
            let page = &pages.pages[Pages::index(address)?];
            match page[10] {
                1 => leaves += 1,
                2 => branches += 1,
                _ => {}
            }
            Ok(())
        })?;
        let mut cursor = tree.cursor(None)?;
        let mut count = 0;
        while let Some((_, bytes)) = cursor.next(&pages)? {
            assert_eq!(bytes, value);
            count += 1;
        }
        assert_eq!(count, keys.len());
        Ok((leaves, branches, pages.pages.len()))
    }
    let hashes: Vec<_> = (0u32..2000)
        .map(|n| blake3::hash(&n.to_be_bytes()).as_bytes().to_vec())
        .collect();
    let append: Vec<_> = (0u32..2000)
        .map(|n| {
            let mut key = n.to_be_bytes().to_vec();
            key.resize(32, 0);
            key
        })
        .collect();
    let point = measured(&hashes, false)?;
    let batch = measured(&hashes, true)?;
    let sequential = measured(&append, true)?;
    eprintln!(
        "hash inserts leaf/branch/total COW pages: point={point:?},batch={batch:?}; append batch={sequential:?}"
    );
    assert!(
        batch.0 <= point.0 * 11 / 10 + 2,
        "random leaves fragmented: {batch:?}"
    );
    assert!(
        batch.1 <= point.1 + 1,
        "random branch spine fragmented: {batch:?}"
    );
    assert!(batch.2 <= point.2 * 11 / 10, "random COW pages: {batch:?}");
    // Preserve the existing dense append behavior, rather than imposing 50% fill on every split.
    assert_eq!((sequential.0, sequential.1), (63, 1));
    assert!(sequential.2 <= 4030);
    Ok(())
}

#[test]
fn legacy_nonroot_thin_spines_remain_readable_and_explicit_rewrite_is_dense() -> Result<()> {
    use volume::{Address, PAGE_BYTES, page::PageWrite};
    fn branch(pages: &mut Pages, level: u8, children: &[(&[u8], Address)]) -> Result<Address> {
        let mut payload = Vec::new();
        for (key, address) in children {
            payload.push(0);
            payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
            payload.extend_from_slice(key);
            payload.extend_from_slice(&address.encode());
        }
        let mut page = [0; PAGE_BYTES];
        page[..8].copy_from_slice(b"GAMJAT02");
        page[8..10].copy_from_slice(&2u16.to_le_bytes());
        page[10] = 2;
        page[11] = level;
        page[12..14].copy_from_slice(&(children.len() as u16).to_le_bytes());
        page[14..16].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        page[64..64 + payload.len()].copy_from_slice(&payload);
        let mut hash = blake3::Hasher::new();
        hash.update(&page[..16]);
        hash.update(&page[48..]);
        page[16..48].copy_from_slice(hash.finalize().as_bytes());
        pages.append_page(&page)
    }
    let mut pages = Pages::default();
    let mut left = Tree::empty()
        .insert(&mut pages, b"a", b"old")?
        .root()
        .unwrap();
    let mut right = Tree::empty()
        .insert(&mut pages, b"z", b"unchanged")?
        .root()
        .unwrap();
    for level in 1..10 {
        left = branch(&mut pages, level, &[(b"a", left)])?;
        right = branch(&mut pages, level, &[(b"z", right)])?;
    }
    let root = branch(&mut pages, 10, &[(b"a", left), (b"z", right)])?;
    let old = Tree::new(Some(root));
    assert_eq!(old.get(&pages, b"a")?, Some(b"old".to_vec()));
    let updated = old.apply_batch(
        &mut pages,
        &[Mutation {
            key: b"a",
            value: Some(b"new"),
        }],
    )?;
    assert_eq!(
        pages.pages[Pages::index(updated.root().unwrap())?][11],
        10,
        "split policy is not an automatic full-tree compaction"
    );
    assert_eq!(updated.get(&pages, b"a")?, Some(b"new".to_vec()));
    assert_eq!(updated.get(&pages, b"z")?, Some(b"unchanged".to_vec()));
    let rebuilt = updated.rewrite(&mut pages)?;
    assert_eq!(pages.pages[Pages::index(rebuilt.root().unwrap())?][11], 0);
    assert_eq!(
        rebuilt.scan(&pages, None, 128)?,
        updated.scan(&pages, None, 128)?
    );
    assert_eq!(old.get(&pages, b"a")?, Some(b"old".to_vec()));
    Ok(())
}
