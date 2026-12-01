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
            let mut k = vec![0; 256];
            k[..4].copy_from_slice(&n.to_be_bytes());
            (k, vec![n as u8; 256])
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
    assert_eq!(tree.apply_batch(&mut pages, &deletes)?.root(), None);
    assert_eq!(tree.scan_reverse(&pages, None, 128)?.entries.len(), 128);
    Ok(())
}

#[test]
fn batched_cow_sharing_randomized_model_noops_and_split_efficiency() -> Result<()> {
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
        for m in &mutations {
            one = one.insert(&mut sequential, m.key, m.value.unwrap())?;
        }
        let (batch_pages, single_pages) =
            (pages.pages.len() - start, sequential.pages.len() - start);
        assert!(
            batch_pages <= 5 && single_pages > batch_pages * 20,
            "batch_pages={batch_pages}"
        );
        let (mut a, mut b) = (batched.cursor(None)?, one.cursor(None)?);
        loop {
            let (left, right) = (a.next(&pages)?, b.next(&sequential)?);
            assert_eq!(left, right);
            if left.is_none() {
                break;
            }
        }
        assert_eq!(tree.get(&pages, &10u32.to_be_bytes())?, Some(vec![10; 16]));
    }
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
    }
    {
        let (mut pages, mut tree, mut model, mut seed) = (
            Pages::default(),
            Tree::empty(),
            BTreeMap::<Vec<u8>, Vec<u8>>::new(),
            19u64,
        );
        for round in 0..60 {
            let mut batch = BTreeMap::new();
            for _ in 0..40 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let key = ((seed % 1000) as u16).to_be_bytes().to_vec();
                let value = (!seed.is_multiple_of(4)).then(|| {
                    vec![
                        (seed >> 16) as u8;
                        if seed.is_multiple_of(13) {
                            700
                        } else {
                            (seed % 180) as usize
                        }
                    ]
                });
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
            for (k, v) in batch {
                match v {
                    Some(v) => {
                        model.insert(k, v);
                    }
                    None => {
                        model.remove(&k);
                    }
                }
            }
            if round % 15 == 0 {
                let (mut cursor, mut actual) = (tree.cursor(None)?, BTreeMap::new());
                while let Some((k, v)) = cursor.next(&pages)? {
                    actual.insert(k, v);
                }
                assert_eq!(actual, model);
                let _ = old.scan(&pages, None, 128)?;
            }
        }
    }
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
        assert_eq!(
            (next.get(&pages, &target)?, tree.get(&pages, &target)?),
            (Some(b"changed".to_vec()), Some(vec![1; 200]))
        );
        Ok(reads)
    }
    let (small, large) = (measured_indirect(300)?, measured_indirect(600)?);
    assert!(large <= small * 2 + 100 && large < 1400);

    let (mut pages, mut tree, value) = (Pages::default(), Tree::empty(), [7; 80]);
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
    Ok(())
}
