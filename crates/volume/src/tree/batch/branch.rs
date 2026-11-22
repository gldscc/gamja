use super::super::{
    node::{Child, Key},
    path::Bounds,
};
use super::{Forest, Mutation, apply as apply_child, pack, unchanged};
use crate::{Address, Result, page::PageWrite};
use std::borrow::Cow;

pub(super) fn apply<W: PageWrite + ?Sized>(
    writer: &mut W,
    bounds: &Bounds,
    level: u8,
    original: Child,
    children: Vec<Child>,
    mutations: &[Mutation<'_>],
    ancestors: &mut Vec<Address>,
) -> Result<Forest> {
    let mut start = 0;
    let mut emitter = None::<pack::Branches>;
    let mut append_tail = false;
    for index in 0..children.len() {
        if start == mutations.len() {
            if let Some(emitter) = &mut emitter {
                for child in children[index..].iter().cloned() {
                    emitter.push(writer, child)?;
                }
            }
            break;
        }
        let child = &children[index];
        let end = if let Some(next) = children.get(index + 1) {
            let upper = match &next.min {
                Key::Inline(bytes) => Cow::Borrowed(bytes.as_slice()),
                _ => Cow::Owned(next.min.read(writer)?),
            };
            start + mutations[start..].partition_point(|mutation| mutation.key < upper.as_ref())
        } else {
            mutations.len()
        };
        if start == end {
            if let Some(emitter) = &mut emitter {
                emitter.push(writer, child.clone())?;
            }
            continue;
        }
        let result = apply_child(
            writer,
            child.address,
            bounds.child(&children, index),
            Some(child.level),
            &mutations[start..end],
            ancestors,
        )?;
        start = end;
        if result.changed {
            if emitter.is_none() {
                append_tail = index + 1 == children.len() && result.append_tail;
                let mut output = pack::Branches::with_balance(level, !append_tail);
                for previous in children.iter().take(index).cloned() {
                    output.push(writer, previous)?;
                }
                emitter = Some(output);
            }
            for child in result.children {
                emitter.as_mut().unwrap().push(writer, child)?;
            }
        } else if let Some(emitter) = &mut emitter {
            emitter.push(writer, child.clone())?;
        }
    }
    match emitter {
        Some(emitter) => {
            let (children, contracted_root) = if ancestors.len() == 1 {
                emitter.finish_root(writer)?
            } else {
                (emitter.finish(writer)?, false)
            };
            Ok(Forest {
                children,
                contracted_root,
                changed: true,
                append_tail,
            })
        }
        None => Ok(unchanged(Some(original))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        PAGE_BYTES,
        device::Group,
        page::PageRead,
        tree::{
            Mutation, Tree,
            node::{Node, Value},
        },
    };

    #[test]
    fn batch_root_contraction_keeps_the_survivor_without_appending_a_branch() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pool");
        let mut group = Group::create_image(&path, 32 << 20)?;
        let tree = Tree::bulk_load(
            &mut group,
            (0u32..5000).map(|key| Ok((key.to_be_bytes().to_vec(), vec![7; 8]))),
        )?;
        group.commit(tree.root())?;
        let old_root = tree.root().unwrap();
        let old = group.snapshot_reader()?;
        let page = group.read_verified_page(old_root)?;
        let Node::Branch { children, .. } = Node::decode(&group, &page)? else {
            panic!("fixture must have a branch root")
        };
        let survivor = children.last().unwrap();
        assert_eq!(survivor.level, 0);
        let first = survivor.min.read(&group)?;
        let keys: Vec<_> = (0..u32::from_be_bytes(first.as_slice().try_into().unwrap()))
            .map(u32::to_be_bytes)
            .collect();
        let delete: Vec<_> = keys
            .iter()
            .map(|key| Mutation { key, value: None })
            .collect();
        let tail = group.stats().devices[0].append_tail;
        let changed = tree.apply_batch(&mut group, &delete)?;
        assert_eq!(changed.root(), Some(survivor.address));
        assert_eq!(group.stats().devices[0].append_tail, tail);
        group.commit(changed.root())?;
        assert!(
            Tree::new(Some(old_root))
                .get(&old, &0u32.to_be_bytes())?
                .is_some()
        );
        drop((old, group));
        let group = Group::open(&[path])?;
        assert_eq!(group.root(), changed.root());
        assert!(changed.get(&group, &0u32.to_be_bytes())?.is_none());
        assert_eq!(changed.get(&group, &first)?.unwrap(), [7; 8]);
        Ok(())
    }

    #[test]
    fn inline_bounds_and_values_avoid_actual_vec_copy_sites_without_extra_reads_or_pages() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("inline"), 32 << 20).unwrap();
        let tree = Tree::bulk_load(
            &mut group,
            (0u32..5000).map(|key| Ok((key.to_be_bytes().to_vec(), vec![7; 8]))),
        )
        .unwrap();
        let page = group.read_verified_page(tree.root().unwrap()).unwrap();
        let Node::Branch { children, .. } = Node::decode(&group, &page).unwrap() else {
            panic!("expected branch")
        };
        let before = Key::inline_read_copies();
        // These are the actual Vec::to_vec calls used by the previous boundary path.
        for child in children.iter().skip(1) {
            std::hint::black_box(child.min.read(&group).unwrap());
        }
        assert_eq!(Key::inline_read_copies() - before, children.len() - 1);
        let value = Value::Inline(vec![7; 8]);
        let before = Value::inline_read_copies();
        std::hint::black_box(value.read(&group).unwrap());
        assert_eq!(Value::inline_read_copies() - before, 1);
        let keys_before = Key::inline_read_copies();
        let values_before = Value::inline_read_copies();
        let reads_before = crate::device::read_syscalls();
        let tail = group.stats().devices[0].append_tail;
        let changed = tree
            .apply_batch(
                &mut group,
                &[Mutation {
                    key: &1u32.to_be_bytes(),
                    value: Some(&[9; 8]),
                }],
            )
            .unwrap();
        assert_eq!(Key::inline_read_copies() - keys_before, 0);
        assert_eq!(Value::inline_read_copies() - values_before, 0);
        assert_eq!(crate::device::read_syscalls() - reads_before, 3);
        assert_eq!(
            group.stats().devices[0].append_tail - tail,
            2 * PAGE_BYTES as u64
        );
        assert_eq!(
            tree.get(&group, &1u32.to_be_bytes()).unwrap(),
            Some(vec![7; 8])
        );
        assert_eq!(
            changed.get(&group, &1u32.to_be_bytes()).unwrap(),
            Some(vec![9; 8])
        );
    }

    #[test]
    fn equal_external_key_is_compared_once_and_overflow_value_errors_are_preserved() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("external"), 32 << 20).unwrap();
        let key = vec![b'x'; 8192];
        let tree = Tree::empty().insert(&mut group, &key, b"same").unwrap();
        group.read_page(tree.root().unwrap()).unwrap(); // Prime the fixed allocation/header cache.
        let reads = crate::device::read_syscalls();
        let tail = group.stats().devices[0].append_tail;
        assert_eq!(
            tree.apply_batch(
                &mut group,
                &[Mutation {
                    key: &key,
                    value: Some(b"same")
                }]
            )
            .unwrap(),
            tree
        );
        // One leaf + two three-page key walks (append-boundary and the one merge comparison).
        // The prior loop performed a third three-page key walk for its equality check.
        assert_eq!(crate::device::read_syscalls() - reads, 7);
        assert_eq!(group.stats().devices[0].append_tail, tail);
        struct Fail;
        impl PageRead for Fail {
            fn read_page(&self, _: crate::Address) -> crate::Result<[u8; PAGE_BYTES]> {
                Err(crate::Error::Corruption("sentinel overflow failure".into()))
            }
        }
        let external = Value::External {
            length: 300,
            first: crate::Address {
                device: 0,
                segment: 0,
                generation: 1,
                offset: PAGE_BYTES as u32,
            },
        };
        assert!(matches!(
            external.equals(&Fail, b"different length"),
            Err(crate::Error::Corruption(_))
        ));
    }
}
