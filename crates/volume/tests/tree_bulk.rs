mod tree_support;
use std::collections::BTreeSet;
use tree_support::Pages;
use volume::{Error, Result, tree::Tree};

#[test]
fn sorted_bulk_load_uses_linear_packed_pages_and_supports_streaming_rewrite() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u32..5000).map(|n| Ok((n.to_be_bytes().to_vec(), vec![n as u8; 24]))),
    )?;
    assert!(pages.pages.len() < 100, "bulk pages={}", pages.pages.len());
    assert_eq!(
        tree.get(&pages, &4999u32.to_be_bytes())?,
        Some(vec![4999u32 as u8; 24])
    );
    let start = pages.pages.len();
    let rewritten = tree.rewrite(&mut pages)?;
    assert!(pages.pages.len() - start < 100);
    let mut reached = BTreeSet::new();
    rewritten.visit_pages(&pages, |address| {
        reached.insert(Pages::index(address)?);
        Ok(())
    })?;
    assert!(reached.iter().all(|index| *index >= start));
    let mut left = tree.cursor(None)?;
    let mut right = rewritten.cursor(None)?;
    loop {
        let a = left.next(&pages)?;
        let b = right.next(&pages)?;
        assert_eq!(a, b);
        if a.is_none() {
            break;
        }
    }
    Ok(())
}

#[test]
fn bulk_large_overflow_values_and_keys_are_reachable_and_old_roots_stay_independent() -> Result<()>
{
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u16..40).map(|n| {
            let mut key = vec![2; 8192];
            key[..2].copy_from_slice(&n.to_be_bytes());
            Ok((key, vec![n as u8; 65536]))
        }),
    )?;
    let mut reached = BTreeSet::new();
    tree.visit_pages(&pages, |address| {
        reached.insert(address);
        Ok(())
    })?;
    assert_eq!(reached.len(), pages.pages.len());
    let old = tree;
    let key = vec![0; 8192];
    let new = tree.insert(&mut pages, &key, b"new")?;
    assert_eq!(old.get(&pages, &key)?, None);
    assert_eq!(new.get(&pages, &key)?, Some(b"new".to_vec()));
    Ok(())
}

#[test]
fn duplicate_or_unsorted_bulk_input_is_rejected_without_publishing_a_root() -> Result<()> {
    let mut pages = Pages::default();
    assert_eq!(
        Tree::bulk_load(&mut pages, std::iter::empty())?,
        Tree::empty()
    );
    assert!(matches!(
        Tree::bulk_load(
            &mut pages,
            [(Ok((b"b".to_vec(), vec![]))), (Ok((b"a".to_vec(), vec![])))]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        Tree::bulk_load(
            &mut pages,
            [(Ok((b"a".to_vec(), vec![]))), (Ok((b"a".to_vec(), vec![])))]
        ),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn sorted_inline_lookups_share_pages_and_preserve_hits_misses_and_duplicates() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u32..4096).map(|n| Ok(((n * 2).to_be_bytes().to_vec(), vec![n as u8; 128]))),
    )?;
    let mut queries = Vec::new();
    for n in [0u32, 120, 500, 996, 2048, 2254, 3099, 5558, 8190, 9000] {
        for delta in [0, 0, 1, 2] {
            queries.push((n + delta).to_be_bytes());
        }
    }
    let keys: Vec<_> = queries.iter().map(|key| key.as_slice()).collect();
    pages.reads.set(0);
    let expected = keys
        .iter()
        .map(|key| tree.get(&pages, key))
        .collect::<Result<Vec<_>>>()?;
    let scalar_reads = pages.reads.get();
    pages.reads.set(0);
    let mut actual = Vec::new();
    tree.visit_inline_sorted(&pages, &keys, |index, value| {
        assert_eq!(index, actual.len());
        actual.push(value.map(<[u8]>::to_vec));
        Ok(())
    })?;
    assert_eq!(actual, expected);
    let batch_reads = pages.reads.get();
    println!("inline lookup page reads: scalar={scalar_reads} batch={batch_reads}");
    assert!(2 * batch_reads < scalar_reads);
    assert!(matches!(
        tree.visit_inline_sorted(&pages, &[b"b", b"a"], |_, _| Ok(())),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
