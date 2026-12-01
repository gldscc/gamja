use super::*;
use crate::{
    PAGE_BYTES,
    device::Group,
    tree::{Mutation, Tree},
};

#[test]
fn inline_key_value_borrowed_lookup_and_roundtrip() -> Result<()> {
    assert!(std::mem::size_of::<Key>() <= 72 && std::mem::size_of::<Value>() <= 64);

    let (k_compact, k_heap) = (
        KeyRef::Inline(&[b'k'; 62]).owned(),
        KeyRef::Inline(&[b'k'; 63]).owned(),
    );
    assert!(
        matches!(k_compact, Key::Inline(InlineBytes::Inline { .. }))
            && matches!(k_heap, Key::Inline(InlineBytes::Heap(_)))
            && k_compact != k_heap
    );
    assert_eq!(
        KeyRef::Inline(&[b'k'; 62]).owned(),
        Key::Inline(InlineBytes::Heap(vec![b'k'; 62]))
    );

    let (v_compact, v_heap) = (
        ValueRef::Inline(&[b'v'; 54]).owned(),
        ValueRef::Inline(&[b'v'; 55]).owned(),
    );
    assert!(
        matches!(v_compact, Value::Inline(InlineBytes::Inline { .. }))
            && matches!(v_heap, Value::Inline(InlineBytes::Heap(_)))
    );
    assert_eq!(
        ValueRef::Inline(&[b'v'; 54]).owned(),
        Value::Inline(InlineBytes::Heap(vec![b'v'; 54]))
    );

    let dir = tempfile::tempdir()?;
    let mut group = Group::create_image(dir.path().join("tree-inline"), 32 << 20)?;
    let rows: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"p/00-empty".to_vec(), Vec::new()),
        (b"p/01-v54".to_vec(), vec![1u8; 54]),
        (b"p/02-v55".to_vec(), vec![2u8; 55]),
        (vec![b'p'; 62], vec![3u8; 256]),
        (vec![b'q'; 63], vec![4u8; PAGE_BYTES]),
        (vec![b'r'; 256], vec![5u8; 6000]),
        (vec![b's'; 4096], vec![6u8; 17]),
    ];
    let mut tree = Tree::empty();
    for (k, v) in &rows {
        tree = tree.insert(&mut group, k, v)?;
    }

    let (before_copies, before_tail) = (
        Value::inline_read_copies(),
        group.stats().devices[0].append_tail,
    );
    assert_eq!(tree.insert(&mut group, b"p/01-v54", &[1u8; 54])?, tree);
    assert_eq!(
        (
            Value::inline_read_copies(),
            group.stats().devices[0].append_tail
        ),
        (before_copies, before_tail)
    );

    for (k, v) in &rows {
        assert_eq!(tree.get(&group, k)?.as_deref(), Some(v.as_slice()));
    }
    let sorted_keys: Vec<&[u8]> = vec![b"p/00-empty", b"p/01-v54", b"p/02-v55"];
    let mut visited = Vec::new();
    tree.visit_inline_sorted(&group, &sorted_keys, |idx, val| {
        visited.push((idx, val.map(<[u8]>::to_vec)));
        Ok(())
    })?;
    assert_eq!(
        visited,
        vec![
            (0, Some(Vec::new())),
            (1, Some(vec![1u8; 54])),
            (2, Some(vec![2u8; 55]))
        ]
    );

    let (mut cursor, mut filtered) = (tree.cursor(None)?, Vec::new());
    while let Some(kv) = cursor.next_where(&group, |k| k.starts_with(b"p/01"))? {
        filtered.push(kv);
    }
    assert_eq!(filtered, vec![(b"p/01-v54".to_vec(), vec![1u8; 54])]);

    let next = tree.apply_batch(
        &mut group,
        &[
            Mutation {
                key: b"p/01-v54",
                value: Some(&[9u8; 40]),
            },
            Mutation {
                key: b"p/02-v55",
                value: None,
            },
            Mutation {
                key: b"p/03-new",
                value: Some(&[8u8; 200]),
            },
        ],
    )?;
    let (mut delta, before_delta) = (Vec::new(), Value::inline_read_copies());
    tree.visit_prefix_changes(&group, &next, &group, b"p/", |k, v| {
        delta.push((k.to_vec(), v.map(<[u8]>::to_vec)));
        Ok(())
    })?;
    assert_eq!(Value::inline_read_copies(), before_delta);
    assert_eq!(
        delta,
        vec![
            (b"p/01-v54".to_vec(), Some(vec![9u8; 40])),
            (b"p/02-v55".to_vec(), None),
            (b"p/03-new".to_vec(), Some(vec![8u8; 200]))
        ]
    );
    Ok(())
}

#[test]
fn wiskey_inline_threshold_spills_8kib_to_address_and_keeps_128b_inline() -> Result<()> {
    const { assert!(crate::tree::WISK_KEY_INLINE_MAX_BYTES <= PAGE_BYTES) };
    assert_eq!(crate::tree::WISK_KEY_INLINE_MAX_BYTES, INLINE);

    let dir = tempfile::tempdir()?;
    let mut group = Group::create_image(dir.path().join("wiskey"), 32 << 20)?;
    let (small_val, large_val) = (vec![0x11u8; 128], vec![0x88u8; 8192]);
    let mut tree = Tree::empty();
    tree = tree.insert(&mut group, b"meta/small", &small_val)?;
    tree = tree.insert(&mut group, b"meta/large", &large_val)?;

    let root_page = group.read_verified_page(tree.root().expect("non-empty tree root"))?;
    let Node::Leaf(entries) = Node::decode(&group, &root_page)? else {
        panic!()
    };
    assert!(entries.len() == 2 && matches!(entries[0].value, Value::External { length: 8192, .. }));
    assert!(
        matches!(entries[1].value, Value::Inline(ref b) if b.as_slice() == small_val.as_slice())
    );

    let mut headers = Vec::new();
    tree.visit_prefix_value_headers(&group, b"meta/", |key, len, inline| {
        headers.push((key.to_vec(), len, inline.map(<[u8]>::to_vec)));
        Ok(())
    })?;
    assert_eq!(
        headers,
        vec![
            (b"meta/large".to_vec(), 8192, None),
            (b"meta/small".to_vec(), 128, Some(small_val.clone()))
        ]
    );
    assert_eq!(
        (
            tree.get(&group, b"meta/small")?,
            tree.get(&group, b"meta/large")?
        ),
        (Some(small_val), Some(large_val))
    );
    Ok(())
}
