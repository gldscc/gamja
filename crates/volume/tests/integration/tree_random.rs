use crate::tree_support::Pages;
use std::collections::BTreeMap;
use volume::{Result, tree::Tree};

fn run_deterministic_random_mutations(steps: u32) -> Result<()> {
    let mut pages = Pages::default();
    let mut tree = Tree::empty();
    let mut expected = BTreeMap::<Vec<u8>, Vec<u8>>::new();
    let mut rng = 17u64;
    let mut saved = Vec::new();
    for step in 0..steps {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let key = ((rng % 500) as u16).to_be_bytes().to_vec();
        if rng.is_multiple_of(4) {
            tree = tree.delete(&mut pages, &key)?;
            expected.remove(&key);
        } else {
            let length = if rng.is_multiple_of(13) {
                700
            } else {
                (rng % 180) as usize
            };
            let value = vec![(rng >> 8) as u8; length];
            tree = tree.insert(&mut pages, &key, &value)?;
            expected.insert(key, value);
        }
        if step % 80 == 0 {
            let mut cursor = tree.cursor(None)?;
            let mut actual = BTreeMap::new();
            while let Some((key, value)) = cursor.next(&pages)? {
                actual.insert(key, value);
            }
            assert_eq!(actual, expected);
            let key = ((rng % 500) as u16).to_be_bytes();
            assert_eq!(
                tree.get(&pages, &key)?,
                expected.get(key.as_slice()).cloned()
            );
        }
        if step % 400 == 0 {
            saved.push((tree, expected.clone()));
        }
    }
    for (snapshot, expected) in saved {
        let mut cursor = snapshot.cursor(None)?;
        let mut actual = BTreeMap::new();
        while let Some((k, v)) = cursor.next(&pages)? {
            actual.insert(k, v);
        }
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[test]
fn deterministic_random_mutations_match_a_test_only_btree_map() -> Result<()> {
    run_deterministic_random_mutations(300)
}

#[test]
#[ignore = "heavy: 2400-step randomized B-tree soak test (run via mise run test:heavy)"]
fn heavy_deterministic_random_mutations_2400_steps() -> Result<()> {
    run_deterministic_random_mutations(2400)
}
