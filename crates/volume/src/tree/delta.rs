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
        let mut left = next_row(&mut old, before, prefix)?;
        let mut right = next_row(&mut new, after, prefix)?;
        let mut pending_unverified: Vec<Key> = Vec::new();
        loop {
            match (left.take(), right.take()) {
                (None, None) => break,
                (Some(mut row), None) => {
                    if !verify_pending(&mut pending_unverified, after, prefix)?
                        || !row.check_prefix(before, prefix)?
                    {
                        break;
                    }
                    let key = row.key_bytes(before)?;
                    visit(key, None)?;
                    left = next_row(&mut old, before, prefix)?;
                }
                (None, Some(mut row)) => {
                    if !verify_pending(&mut pending_unverified, after, prefix)?
                        || !row.check_prefix(after, prefix)?
                    {
                        break;
                    }
                    row.visit_value(after, &mut visit)?;
                    right = next_row(&mut new, after, prefix)?;
                }
                (Some(mut left_row), Some(mut right_row)) => {
                    if left_row.entry.key == right_row.entry.key {
                        let proven_in_prefix = left_row.in_prefix || right_row.in_prefix;
                        if proven_in_prefix {
                            pending_unverified.clear();
                            left_row.in_prefix = true;
                            right_row.in_prefix = true;
                        }
                        if left_row.entry.value != right_row.entry.value {
                            if !verify_pending(&mut pending_unverified, after, prefix)? {
                                break;
                            }
                            if left_row.in_prefix && left_row.resolved.is_some() {
                                if let Some(key) = left_row.resolved.as_deref() {
                                    visit_value(after, key, &right_row.entry.value, &mut visit)?;
                                }
                            } else {
                                if !right_row.check_prefix(after, prefix)? {
                                    break;
                                }
                                right_row.visit_value(after, &mut visit)?;
                            }
                        } else if !proven_in_prefix {
                            if old.at_end() && new.at_end() {
                                break;
                            }
                            if old.leaf_is_empty() || new.leaf_is_empty() {
                                if !verify_pending(&mut pending_unverified, after, prefix)?
                                    || !right_row.check_prefix(after, prefix)?
                                {
                                    break;
                                }
                            } else {
                                pending_unverified.push(right_row.entry.key);
                                left = next_row(&mut old, before, prefix)?;
                                right = next_row(&mut new, after, prefix)?;
                                continue;
                            }
                        }
                        old.skip_shared(before, &mut new, after)?;
                        left = next_row(&mut old, before, prefix)?;
                        right = next_row(&mut new, after, prefix)?;
                        continue;
                    }
                    if !verify_pending(&mut pending_unverified, after, prefix)? {
                        break;
                    }
                    let left_ok = left_row.check_prefix(before, prefix)?;
                    let right_ok = right_row.check_prefix(after, prefix)?;
                    match (left_ok, right_ok) {
                        (false, false) => break,
                        (true, false) => {
                            let key = left_row.key_bytes(before)?;
                            visit(key, None)?;
                            left = next_row(&mut old, before, prefix)?;
                        }
                        (false, true) => {
                            right_row.visit_value(after, &mut visit)?;
                            right = next_row(&mut new, after, prefix)?;
                        }
                        (true, true) => {
                            let ordering =
                                left_row.key_bytes(before)?.cmp(right_row.key_bytes(after)?);
                            match ordering {
                                Ordering::Less => {
                                    let key = left_row.key_bytes(before)?;
                                    visit(key, None)?;
                                    right = Some(right_row);
                                    left = next_row(&mut old, before, prefix)?;
                                }
                                Ordering::Greater => {
                                    right_row.visit_value(after, &mut visit)?;
                                    left = Some(left_row);
                                    right = next_row(&mut new, after, prefix)?;
                                }
                                Ordering::Equal => {
                                    if left_row.entry.value != right_row.entry.value {
                                        right_row.visit_value(after, &mut visit)?;
                                    }
                                    old.skip_shared(before, &mut new, after)?;
                                    left = next_row(&mut old, before, prefix)?;
                                    right = next_row(&mut new, after, prefix)?;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

struct PendingRow {
    entry: Entry,
    resolved: Option<Vec<u8>>,
    in_prefix: bool,
}

impl PendingRow {
    fn from_entry(entry: Entry, prefix: &[u8], proven_in_prefix: bool) -> Option<Self> {
        let in_prefix = match &entry.key {
            Key::Inline(bytes) => {
                if !bytes.as_slice().starts_with(prefix) {
                    return None;
                }
                true
            }
            Key::External { .. } => proven_in_prefix || prefix.is_empty(),
        };
        Some(Self {
            entry,
            resolved: None,
            in_prefix,
        })
    }

    fn key_bytes<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<&[u8]> {
        resolve_key(&self.entry.key, &mut self.resolved, reader)
    }

    fn check_prefix<R: PageRead + ?Sized>(&mut self, reader: &R, prefix: &[u8]) -> Result<bool> {
        if self.in_prefix {
            return Ok(true);
        }
        let matches = self.key_bytes(reader)?.starts_with(prefix);
        self.in_prefix = matches;
        Ok(matches)
    }

    fn visit_value<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let key = resolve_key(&self.entry.key, &mut self.resolved, reader)?;
        visit_value(reader, key, &self.entry.value, visit)
    }
}

fn resolve_key<'a, R: PageRead + ?Sized>(
    key: &'a Key,
    slot: &'a mut Option<Vec<u8>>,
    reader: &R,
) -> Result<&'a [u8]> {
    match key {
        Key::Inline(bytes) => Ok(bytes.as_slice()),
        external => match slot {
            Some(bytes) => Ok(bytes.as_slice()),
            None => Ok(slot.insert(external.read(reader)?).as_slice()),
        },
    }
}

fn visit_value<R: PageRead + ?Sized>(
    reader: &R,
    key: &[u8],
    value: &Value,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match value {
        Value::Inline(bytes) => visit(key, Some(bytes.as_slice())),
        external => visit(key, Some(&external.read(reader)?)),
    }
}

fn verify_pending<R: PageRead + ?Sized>(
    pending: &mut Vec<Key>,
    reader: &R,
    prefix: &[u8],
) -> Result<bool> {
    for key in pending.drain(..) {
        if !key.read(reader)?.starts_with(prefix) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn next_row<R: PageRead + ?Sized>(
    cursor: &mut Cursor,
    reader: &R,
    prefix: &[u8],
) -> Result<Option<PendingRow>> {
    let Some(entry) = cursor.next_entry(reader)? else {
        return Ok(None);
    };
    let proven = cursor.last_entry_prefix_state(prefix);
    if proven == Some(false) {
        return Ok(None);
    }
    Ok(PendingRow::from_entry(entry, prefix, proven == Some(true)))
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

    struct KeyBlobCounted<'a> {
        view: &'a crate::Snapshot,
        key_blob_reads: &'a Cell<usize>,
    }

    impl PageRead for KeyBlobCounted<'_> {
        fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
            let page = self.view.read_page(address)?;
            if let Ok(header) = crate::tree::codec::decode(&page)
                && header.kind == crate::tree::codec::KEY_BLOB
            {
                self.key_blob_reads.set(self.key_blob_reads.get() + 1);
            }
            Ok(page)
        }
    }

    fn external_key(prefix: &[u8], index: u32) -> Vec<u8> {
        let mut key = vec![b'k'; crate::tree::MAX_KEY_BYTES];
        let tag = format!("{index:04}/");
        key[..prefix.len()].copy_from_slice(prefix);
        key[prefix.len()..prefix.len() + tag.len()].copy_from_slice(tag.as_bytes());
        key
    }

    fn key_blob_pages_for_max_key() -> usize {
        crate::tree::MAX_KEY_BYTES.div_ceil(crate::tree::codec::BODY_BYTES)
    }

    fn cursor_seek_key_blob_reads(snap: &crate::Snapshot, prefix: &[u8]) -> usize {
        let reads = Cell::new(0);
        let counted = KeyBlobCounted {
            view: snap,
            key_blob_reads: &reads,
        };
        let mut cursor = Tree::new(snap.root()).cursor(Some(prefix)).unwrap();
        let _ = cursor.next_entry(&counted).unwrap();
        reads.get()
    }

    #[test]
    fn shared_external_keys_avoid_redundant_overflow_reads() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("delta-ext"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )
        .unwrap();
        let count = 40u32;
        store
            .transaction(|tx| {
                for index in 0..count {
                    tx.put(&external_key(b"data/", index), b"v1")?;
                }
                tx.put(&external_key(b"other/", 0), b"outside")
            })
            .unwrap();
        let before = store.snapshot().unwrap();
        let changed = external_key(b"data/", 20);
        store.transaction(|tx| tx.put(&changed, b"v2")).unwrap();
        let after = store.snapshot().unwrap();

        let seek_baseline = cursor_seek_key_blob_reads(&before, b"data/")
            + cursor_seek_key_blob_reads(&after, b"data/");
        let key_blob_reads = Cell::new(0);
        let old = KeyBlobCounted {
            view: &before,
            key_blob_reads: &key_blob_reads,
        };
        let new = KeyBlobCounted {
            view: &after,
            key_blob_reads: &key_blob_reads,
        };
        let inline_copies_before = Key::inline_read_copies();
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

        assert_eq!(changes, [(changed, Some(b"v2".to_vec()))]);
        assert_eq!(Key::inline_read_copies() - inline_copies_before, 0);
        // Only the single changed external key reads its KEY_BLOB chain once during the delta
        // merge. All 39 unchanged external keys and the trailing unchanged `other/` key trigger
        // zero KEY_BLOB reads beyond cursor initialization.
        let pages_per_key = key_blob_pages_for_max_key();
        assert_eq!(
            key_blob_reads.get() - seek_baseline,
            pages_per_key,
            "expected exactly 1 external key read ({pages_per_key} KEY_BLOB pages) beyond seek"
        );

        // Deleting one external key from the same leaf reads only the deleted key on `before`
        // and its successor once on `after` (for ordering), then short-circuits the rest.
        let deleted = external_key(b"data/", 10);
        store.transaction(|tx| tx.delete(&deleted)).unwrap();
        let after_delete = store.snapshot().unwrap();
        let delete_seek_baseline = cursor_seek_key_blob_reads(&after, b"data/")
            + cursor_seek_key_blob_reads(&after_delete, b"data/");
        let delete_key_blob_reads = Cell::new(0);
        let old_del = KeyBlobCounted {
            view: &after,
            key_blob_reads: &delete_key_blob_reads,
        };
        let new_del = KeyBlobCounted {
            view: &after_delete,
            key_blob_reads: &delete_key_blob_reads,
        };
        let mut del_changes = Vec::new();
        Tree::new(after.root())
            .visit_prefix_changes(
                &old_del,
                &Tree::new(after_delete.root()),
                &new_del,
                b"data/",
                |key, value| {
                    del_changes.push((key.to_vec(), value.map(<[u8]>::to_vec)));
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(del_changes, [(deleted, None)]);
        assert_eq!(
            delete_key_blob_reads.get() - delete_seek_baseline,
            2 * pages_per_key
        );
    }

    #[test]
    fn mixed_inline_and_external_deltas_preserve_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("delta-mixed"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )
        .unwrap();
        let ext_keep = external_key(b"data/", 1);
        let ext_delete = external_key(b"data/", 2);
        let ext_update = external_key(b"data/", 4);
        let ext_insert = external_key(b"data/", 5);
        let ext_after = external_key(b"other/", 0);

        store
            .transaction(|tx| {
                tx.put(b"a/before", b"ignored")?;
                tx.put(b"data/", b"exact-prefix-excluded")?;
                tx.put(b"data/0000/inline-del", b"old-inline")?;
                tx.put(&ext_keep, b"keep")?;
                tx.put(&ext_delete, b"gone")?;
                tx.put(b"data/0003/inline-upd", b"v1")?;
                tx.put(&ext_update, b"v1")?;
                tx.put(&ext_after, b"outside-v1")
            })
            .unwrap();
        let before = store.snapshot().unwrap();

        let big_val = vec![0x5a; PAGE_BYTES + 17];
        store
            .transaction(|tx| {
                tx.put(b"data/", b"exact-prefix-updated")?;
                tx.delete(b"data/0000/inline-del")?;
                tx.delete(&ext_delete)?;
                tx.put(b"data/0002/inline-ins", b"new-inline")?;
                tx.put(b"data/0003/inline-upd", &big_val)?;
                tx.put(&ext_update, &big_val)?;
                tx.put(&ext_insert, b"inserted-ext")?;
                tx.put(&ext_after, b"outside-v2")?;
                tx.put(b"other/inline", b"outside-inline")
            })
            .unwrap();
        let after = store.snapshot().unwrap();

        // Measure inline key copies from cursor initialization (Node::decode order verification)
        // so we can assert visit_prefix_changes itself adds zero inline key copies.
        let seek_copies_start = Key::inline_read_copies();
        let _ = Tree::new(before.root())
            .cursor(Some(b"data/"))
            .unwrap()
            .next_entry(&before)
            .unwrap();
        let _ = Tree::new(after.root())
            .cursor(Some(b"data/"))
            .unwrap()
            .next_entry(&after)
            .unwrap();
        let seek_inline_copies = Key::inline_read_copies() - seek_copies_start;

        let inline_copies_before = Key::inline_read_copies();
        let mut changes = Vec::new();
        Tree::new(before.root())
            .visit_prefix_changes(
                &before,
                &Tree::new(after.root()),
                &after,
                b"data/",
                |key, value| {
                    changes.push((key.to_vec(), value.map(<[u8]>::to_vec)));
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(
            Key::inline_read_copies() - inline_copies_before,
            seek_inline_copies
        );
        assert_eq!(
            changes,
            [
                (b"data/0000/inline-del".to_vec(), None),
                (
                    b"data/0002/inline-ins".to_vec(),
                    Some(b"new-inline".to_vec())
                ),
                (ext_delete, None),
                (b"data/0003/inline-upd".to_vec(), Some(big_val.clone())),
                (ext_update, Some(big_val)),
                (ext_insert, Some(b"inserted-ext".to_vec())),
            ]
        );
    }

    #[test]
    fn distinct_external_descriptors_preserve_two_reader_isolation() {
        struct ScopedReader<'a> {
            view: &'a crate::Snapshot,
            forbidden: Vec<Address>,
            tracked_shared: Address,
            shared_reads: &'a Cell<usize>,
            key_blob_reads: &'a Cell<usize>,
        }

        impl PageRead for ScopedReader<'_> {
            fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
                if self.forbidden.contains(&address) {
                    return Err(crate::Error::corruption("forbidden external key page read"));
                }
                if address == self.tracked_shared {
                    self.shared_reads.set(self.shared_reads.get() + 1);
                }
                let page = self.view.read_page(address)?;
                if let Ok(header) = crate::tree::codec::decode(&page)
                    && header.kind == crate::tree::codec::KEY_BLOB
                {
                    self.key_blob_reads.set(self.key_blob_reads.get() + 1);
                }
                Ok(page)
            }
        }

        fn external_first_addresses(snap: &crate::Snapshot) -> Vec<Address> {
            let mut cursor = Tree::new(snap.root()).cursor(Some(b"data/")).unwrap();
            let mut addrs = Vec::new();
            while let Some(entry) = cursor.next_entry(snap).unwrap() {
                if let Key::External { first, .. } = entry.key {
                    addrs.push(first);
                }
            }
            addrs
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("delta-two-readers"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )
        .unwrap();
        let shared = external_key(b"data/", 1);
        let rewritten = external_key(b"data/", 2);
        let deleted = external_key(b"data/", 3);
        let inserted = external_key(b"data/", 4);

        store
            .transaction(|tx| {
                tx.put(&shared, b"unchanged")?;
                tx.put(&rewritten, b"v1")?;
                tx.put(&deleted, b"bye")
            })
            .unwrap();
        let before = store.snapshot().unwrap();

        // Delete and re-insert `rewritten` so `after` allocates a distinct external key address.
        store
            .transaction(|tx| {
                tx.delete(&rewritten)?;
                tx.delete(&deleted)
            })
            .unwrap();
        store
            .transaction(|tx| {
                tx.put(&rewritten, b"v2")?;
                tx.put(&inserted, b"hi")
            })
            .unwrap();
        let after = store.snapshot().unwrap();

        let before_addrs = external_first_addresses(&before);
        let after_addrs = external_first_addresses(&after);
        assert_eq!(before_addrs.len(), 3);
        assert_eq!(after_addrs.len(), 3);
        let shared_addr = before_addrs[0];
        let old_rewritten_addr = before_addrs[1];
        let deleted_addr = before_addrs[2];
        let new_rewritten_addr = after_addrs[1];
        let inserted_addr = after_addrs[2];
        assert_eq!(shared_addr, after_addrs[0]);
        assert_ne!(old_rewritten_addr, new_rewritten_addr);

        let before_seek_shared = Cell::new(0);
        let before_seek_reads = Cell::new(0);
        let before_seek_reader = ScopedReader {
            view: &before,
            forbidden: vec![new_rewritten_addr, inserted_addr],
            tracked_shared: shared_addr,
            shared_reads: &before_seek_shared,
            key_blob_reads: &before_seek_reads,
        };
        let _ = Tree::new(before.root())
            .cursor(Some(b"data/"))
            .unwrap()
            .next_entry(&before_seek_reader)
            .unwrap();

        let after_seek_shared = Cell::new(0);
        let after_seek_reads = Cell::new(0);
        let after_seek_reader = ScopedReader {
            view: &after,
            forbidden: vec![old_rewritten_addr, deleted_addr],
            tracked_shared: shared_addr,
            shared_reads: &after_seek_shared,
            key_blob_reads: &after_seek_reads,
        };
        let _ = Tree::new(after.root())
            .cursor(Some(b"data/"))
            .unwrap()
            .next_entry(&after_seek_reader)
            .unwrap();

        let before_shared = Cell::new(0);
        let before_reads = Cell::new(0);
        let after_shared = Cell::new(0);
        let after_reads = Cell::new(0);
        let before_reader = ScopedReader {
            view: &before,
            forbidden: vec![new_rewritten_addr, inserted_addr],
            tracked_shared: shared_addr,
            shared_reads: &before_shared,
            key_blob_reads: &before_reads,
        };
        let after_reader = ScopedReader {
            view: &after,
            forbidden: vec![old_rewritten_addr, deleted_addr],
            tracked_shared: shared_addr,
            shared_reads: &after_shared,
            key_blob_reads: &after_reads,
        };

        let mut changes = Vec::new();
        Tree::new(before.root())
            .visit_prefix_changes(
                &before_reader,
                &Tree::new(after.root()),
                &after_reader,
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
                (rewritten, Some(b"v2".to_vec())),
                (deleted, None),
                (inserted, Some(b"hi".to_vec())),
            ]
        );
        // Unchanged shared external key is never read again during the delta merge loop.
        assert_eq!(before_shared.get(), before_seek_shared.get());
        assert_eq!(after_shared.get(), after_seek_shared.get());
        // Each side reads only its own two non-shared external keys, once each, via its own reader.
        let pages_per_key = key_blob_pages_for_max_key();
        assert_eq!(
            before_reads.get() - before_seek_reads.get(),
            2 * pages_per_key
        );
        assert_eq!(
            after_reads.get() - after_seek_reads.get(),
            2 * pages_per_key
        );
    }

    #[test]
    fn equal_external_key_outside_prefix_stops_before_later_failing_key() {
        struct FailAfterSeek<'a> {
            view: &'a crate::Snapshot,
            guarded: Address,
            allowed: usize,
            reads: &'a Cell<usize>,
        }

        impl PageRead for FailAfterSeek<'_> {
            fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
                if address == self.guarded {
                    let count = self.reads.get();
                    if count >= self.allowed {
                        return Err(crate::Error::corruption(
                            "unexpected out-of-prefix overflow read",
                        ));
                    }
                    self.reads.set(count + 1);
                }
                self.view.read_page(address)
            }
        }

        fn external_addrs(snap: &crate::Snapshot, prefix: &[u8]) -> Vec<Address> {
            let mut cursor = Tree::new(snap.root()).cursor(Some(prefix)).unwrap();
            let mut addrs = Vec::new();
            while let Some(entry) = cursor.next_entry(snap).unwrap() {
                if let Key::External { first, .. } = entry.key {
                    addrs.push(first);
                }
            }
            addrs
        }

        fn seek_guarded_reads(snap: &crate::Snapshot, prefix: &[u8], guarded: Address) -> usize {
            let reads = Cell::new(0);
            let reader = FailAfterSeek {
                view: snap,
                guarded,
                allowed: usize::MAX,
                reads: &reads,
            };
            let _ = Tree::new(snap.root())
                .cursor(Some(prefix))
                .unwrap()
                .next_entry(&reader)
                .unwrap();
            reads.get()
        }

        // Case 1: exact 3-row reproducer — one updated `a/` row, one unchanged external `z/` key,
        // and a later updated external `z/` key whose overflow read fails after cursor init.
        // Case 2: 8 `a/` rows before the unchanged `z/` key so cursor seek probes inside `a/` and
        // never sees `z/` during initialization, exercising deferred verification before `z/2`.
        for a_count in [1u32, 8u32] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::new(
                Group::create_image(dir.path().join(format!("delta-stop-{a_count}")), 64 << 20)
                    .unwrap(),
                Limits {
                    cache_bytes: 0,
                    ..Limits::default()
                },
            )
            .unwrap();
            let updated_a = format!("a/{a_count:04}").into_bytes();
            let z_unchanged = external_key(b"z/", 1);
            let z_later = external_key(b"z/", 2);

            store
                .transaction(|tx| {
                    for i in 1..=a_count {
                        tx.put(format!("a/{i:04}").as_bytes(), b"v1")?;
                    }
                    tx.put(&z_unchanged, b"keep")?;
                    tx.put(&z_later, b"old-z")
                })
                .unwrap();
            let before = store.snapshot().unwrap();

            store
                .transaction(|tx| {
                    tx.put(&updated_a, b"v2")?;
                    tx.put(&z_later, b"new-z")
                })
                .unwrap();
            let after = store.snapshot().unwrap();

            let before_ext = external_addrs(&before, b"a/");
            let after_ext = external_addrs(&after, b"a/");
            assert_eq!(before_ext.len(), 2);
            assert_eq!(after_ext.len(), 2);
            assert_eq!(before_ext[0], after_ext[0]);
            let guarded_before = before_ext[1];
            let guarded_after = after_ext[1];

            let before_allowed = seek_guarded_reads(&before, b"a/", guarded_before);
            let after_allowed = seek_guarded_reads(&after, b"a/", guarded_after);
            let before_reads = Cell::new(0);
            let after_reads = Cell::new(0);
            let old_reader = FailAfterSeek {
                view: &before,
                guarded: guarded_before,
                allowed: before_allowed,
                reads: &before_reads,
            };
            let new_reader = FailAfterSeek {
                view: &after,
                guarded: guarded_after,
                allowed: after_allowed,
                reads: &after_reads,
            };

            let mut changes = Vec::new();
            Tree::new(before.root())
                .visit_prefix_changes(
                    &old_reader,
                    &Tree::new(after.root()),
                    &new_reader,
                    b"a/",
                    |key, value| {
                        changes.push((key.to_vec(), value.map(<[u8]>::to_vec)));
                        Ok(())
                    },
                )
                .unwrap();

            assert_eq!(changes, [(updated_a, Some(b"v2".to_vec()))]);
            assert_eq!(before_reads.get(), before_allowed);
            assert_eq!(after_reads.get(), after_allowed);
        }
    }
}
