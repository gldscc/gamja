//! Merge immutable row descriptors from two roots of the same address space.
use super::{
    Cursor, Tree,
    node::{Entry, Key, Value},
    validate_key,
};
use crate::{Result, page::PageRead};
use std::cmp::Ordering;

impl Tree {
    /// Visit the descendants of a prefix that changed between two pinned roots.
    /// The prefix key itself is excluded. Addresses must have the same identity across readers.
    pub(crate) fn visit_prefix_changes<A: PageRead + ?Sized, B: PageRead + ?Sized>(
        &self,
        before: &A,
        next: &Self,
        after: &B,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        validate_key(prefix)?;
        if self.root() == next.root() {
            return Ok(());
        }
        let mut old = self.cursor(Some(prefix))?;
        let mut new = next.cursor(Some(prefix))?;
        let mut left = prefix_row(&mut old, before, prefix)?;
        let mut right = prefix_row(&mut new, after, prefix)?;
        loop {
            match (left.take(), right.take()) {
                (None, None) => break,
                (Some((key, _)), None) => {
                    visit_key(before, &key, None, &mut visit)?;
                    left = prefix_row(&mut old, before, prefix)?;
                }
                (None, Some((key, value))) => {
                    visit_key_value(after, &key, &value, &mut visit)?;
                    right = prefix_row(&mut new, after, prefix)?;
                }
                (Some((left_key, old_value)), Some((right_key, new_value))) => {
                    let ordering = match (&left_key, &right_key) {
                        (Key::Inline(la), Key::Inline(rb)) => la.as_slice().cmp(rb.as_slice()),
                        _ => left_key.read(before)?.cmp(&right_key.read(after)?),
                    };
                    match ordering {
                        Ordering::Less => {
                            right = Some((right_key, new_value));
                            visit_key(before, &left_key, None, &mut visit)?;
                            left = prefix_row(&mut old, before, prefix)?;
                        }
                        Ordering::Greater => {
                            left = Some((left_key, old_value));
                            visit_key_value(after, &right_key, &new_value, &mut visit)?;
                            right = prefix_row(&mut new, after, prefix)?;
                        }
                        Ordering::Equal => {
                            if old_value != new_value {
                                visit_key_value(after, &right_key, &new_value, &mut visit)?;
                            }
                            old.skip_shared(before, &mut new, after)?;
                            left = prefix_row(&mut old, before, prefix)?;
                            right = prefix_row(&mut new, after, prefix)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn visit_key<R: PageRead + ?Sized>(
    reader: &R,
    key: &Key,
    value: Option<&[u8]>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match key {
        Key::Inline(bytes) => visit(bytes.as_slice(), value),
        external => visit(&external.read(reader)?, value),
    }
}

fn visit_key_value<R: PageRead + ?Sized>(
    reader: &R,
    key: &Key,
    value: &Value,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match value {
        Value::Inline(bytes) => visit_key(reader, key, Some(bytes.as_slice()), visit),
        external => visit_key(reader, key, Some(&external.read(reader)?), visit),
    }
}

fn prefix_row<R: PageRead + ?Sized>(
    cursor: &mut Cursor,
    reader: &R,
    prefix: &[u8],
) -> Result<Option<(Key, Value)>> {
    let Some(Entry { key, value }) = cursor.next_entry(reader)? else {
        return Ok(None);
    };
    let matches = match &key {
        Key::Inline(bytes) => bytes.as_slice().starts_with(prefix),
        external => external.read(reader)?.starts_with(prefix),
    };
    Ok(matches.then_some((key, value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Limits, PAGE_BYTES, Store, device::Group};
    use std::cell::Cell;

    struct Counted<'a> {
        view: &'a crate::Snapshot,
        reads: &'a Cell<usize>,
    }

    impl PageRead for Counted<'_> {
        fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
            self.reads.set(self.reads.get() + 1);
            self.view.read_page(address)
        }
    }

    #[test]
    fn sparse_delta_skips_shared_branch_pages() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("delta"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )
        .unwrap();
        let key = |index: u32| {
            let mut key = *b"data/\0\0\0\0";
            key[5..].copy_from_slice(&index.to_be_bytes());
            key
        };
        let rows = 16_384;
        for start in (0..rows).step_by(128) {
            store
                .transaction(|tx| {
                    for index in start..start + 128 {
                        tx.put(&key(2 * index), &[19; 192])?;
                    }
                    Ok(())
                })
                .unwrap();
        }
        let before = store.snapshot().unwrap();
        let replacement = key(640);
        let deletion = key(2 * rows - 20);
        let insertion = key(2 * rows - 19);
        store
            .transaction(|tx| {
                tx.put(&replacement, &[23; PAGE_BYTES])?;
                tx.delete(&deletion)?;
                tx.put(&insertion, b"new")?;
                tx.put(b"other", b"outside the prefix")
            })
            .unwrap();
        let after = store.snapshot().unwrap();
        let reads = Cell::new(0);
        let old = Counted {
            view: &before,
            reads: &reads,
        };
        let new = Counted {
            view: &after,
            reads: &reads,
        };
        let mut changes = Vec::new();
        Tree::new(before.root())
            .visit_prefix_changes(
                &old,
                &Tree::new(after.root()),
                &new,
                b"data/",
                |key, value| {
                    changes.push((key.to_vec(), value.map(<[u8]>::to_vec)));
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            changes,
            [
                (replacement.to_vec(), Some(vec![23; PAGE_BYTES])),
                (deletion.to_vec(), None),
                (insertion.to_vec(), Some(b"new".to_vec())),
            ]
        );
        assert!(
            reads.get() <= 64,
            "delta read {} pages for {rows} input rows",
            reads.get()
        );
    }
}
