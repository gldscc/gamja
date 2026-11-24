use crate::tree_support::Pages;
use std::collections::BTreeMap;
use volume::{
    Error, Result,
    tree::{Mutation, Tree},
};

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
fn batched_cow_sharing_randomized_model_noops_and_split_efficiency() -> Result<()> {
    // 1. Shared leaf batch updates append ancestors once instead of per mutation.
    {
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
        assert!(batch_pages <= 5, "batch_pages={batch_pages}");
        assert!(single_pages > batch_pages * 20);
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
    }

    // 2. Noops, bad order, and oversized working bytes do not append pages or change the root.
    {
        let mut pages = Pages::default();
        let tree = Tree::empty().insert(&mut pages, b"a", b"value")?;
        let count = pages.pages.len();
        assert_eq!(
            tree.apply_batch(
                &mut pages,
                &[
                    Mutation {
                        key: b"a",
                        value: Some(b"value"),
                    },
                    Mutation {
                        key: b"missing",
                        value: None,
                    },
                ],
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
                        value: None,
                    },
                    Mutation {
                        key: b"a",
                        value: None,
                    },
                ],
            ),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            Tree::batch_working_bytes(usize::MAX),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(pages.pages.len(), count);
    }

    // 3. Randomized batched put/delete/noop rounds match BTreeMap reference model.
    {
        let mut pages = Pages::default();
        let mut tree = Tree::empty();
        let mut model = BTreeMap::<Vec<u8>, Vec<u8>>::new();
        let mut seed = 19u64;
        for round in 0..60 {
            let mut batch = BTreeMap::new();
            for _ in 0..40 {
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
            if round % 15 == 0 {
                let mut cursor = tree.cursor(None)?;
                let mut actual = BTreeMap::new();
                while let Some((key, value)) = cursor.next(&pages)? {
                    actual.insert(key, value);
                }
                assert_eq!(actual, model);
                let _ = old.scan(&pages, None, 128)?;
            }
        }
    }

    // 4. Indirect separator batch reads scale linearly with fanout, and sequential/hash splits stay dense.
    {
        fn measured_indirect(count: u32) -> Result<usize> {
            let mut pages = Pages::default();
            let key = |n: u32| {
                let mut k = n.to_be_bytes().to_vec();
                k.resize(8192, b'x');
                k
            };
            let tree = Tree::bulk_load(&mut pages, (0..count).map(|n| Ok((key(n), vec![1; 200]))))?;
            pages.reads.set(0);
            let target = key(count / 2);
            let next = tree.apply_batch(
                &mut pages,
                &[Mutation {
                    key: &target,
                    value: Some(b"changed"),
                }],
            )?;
            let reads = pages.reads.get();
            assert_eq!(next.get(&pages, &target)?, Some(b"changed".to_vec()));
            assert_eq!(tree.get(&pages, &target)?, Some(vec![1; 200]));
            Ok(reads)
        }
        let small = measured_indirect(300)?;
        let large = measured_indirect(600)?;
        assert!(large <= small * 2 + 100 && large < 1400);

        let mut pages = Pages::default();
        let mut tree = Tree::empty();
        let value = [7; 80];
        for n in 0u32..1000 {
            let mut key = n.to_be_bytes().to_vec();
            key.resize(32, 0);
            tree = tree.apply_batch(
                &mut pages,
                &[Mutation {
                    key: &key,
                    value: Some(&value),
                }],
            )?;
        }
        let (mut leaves, mut branches) = (0, 0);
        tree.visit_pages(&pages, |address| {
            match pages.pages[Pages::index(address)?][10] {
                1 => leaves += 1,
                2 => branches += 1,
                _ => {}
            }
            Ok(())
        })?;
        assert_eq!((leaves, branches), (32, 1));
    }
    Ok(())
}
