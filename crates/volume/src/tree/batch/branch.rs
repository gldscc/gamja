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
            let out = match emitter.as_mut() {
                Some(out) => out,
                None => {
                    append_tail = index + 1 == children.len() && result.append_tail;
                    let mut output = pack::Branches::with_balance(level, !append_tail);
                    for previous in children.iter().take(index).cloned() {
                        output.push(writer, previous)?;
                    }
                    emitter.insert(output)
                }
            };
            for child in result.children {
                out.push(writer, child)?;
            }
        } else if let Some(emitter) = &mut emitter {
            emitter.push(writer, child.clone())?;
        }
    }
    match emitter {
        Some(emitter) => Ok(Forest {
            children: emitter.finish(writer)?,
            changed: true,
            append_tail,
        }),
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
    fn batch_branch_avoids_inline_copies_and_repeated_external_key_reads() {
        // 1. Inline bounds & values avoid extra Vec copies, reads, and pages during apply_batch.
        {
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
            for child in children.iter().skip(1) {
                std::hint::black_box(child.min.read(&group).unwrap());
            }
            assert_eq!(Key::inline_read_copies() - before, children.len() - 1);
            let value = Value::Inline(vec![7; 8].into());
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

        // 2. Equal external key is compared once and overflow value read errors are preserved.
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("external"), 32 << 20).unwrap();
        let key = vec![b'x'; 8192];
        let tree = Tree::empty().insert(&mut group, &key, b"same").unwrap();
        group.read_page(tree.root().unwrap()).unwrap();
        let reads = crate::device::read_syscalls();
        let tail = group.stats().devices[0].append_tail;
        assert_eq!(
            tree.apply_batch(
                &mut group,
                &[Mutation {
                    key: &key,
                    value: Some(b"same"),
                }],
            )
            .unwrap(),
            tree
        );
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
