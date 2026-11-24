use super::super::{Scan, Value, read};
use super::Transaction;
use crate::{Address, Error, PAGE_BYTES, Result, device::SnapshotReader, page::PageRead, tree};

/// The base tree stays committed until apply_overlay; pending bytes are never cache entries.
struct CommittedReader<'a> {
    reader: SnapshotReader,
    inner: &'a super::super::Inner,
}
impl PageRead for CommittedReader<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        self.inner
            .cache
            .read_verified(&self.reader, &self.inner.budget, address)
    }
}
impl Transaction<'_> {
    fn committed_reader(&self) -> Result<CommittedReader<'_>> {
        // Use our existing Group guard, never re-enter Store admission or its group mutex.
        Ok(CommittedReader {
            reader: self.group.snapshot_reader()?,
            inner: self.inner,
        })
    }
    /// Read a guard from the committed root under this writer's existing lease.
    pub fn get_committed(&self, key: &[u8]) -> Result<Option<Value>> {
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit"));
        }
        read::get_value(&self.tree, &self.committed_reader()?, self.inner, key)
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.run(key.len(), |transaction| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit"));
            }
            match transaction.overlay.get(key) {
                Some(Some(value)) => Ok(Some(read::retain_value(transaction.inner, value)?)),
                Some(None) => Ok(None),
                None => read::get_value(
                    &transaction.tree,
                    &transaction.committed_reader()?,
                    transaction.inner,
                    key,
                ),
            }
        })
    }
    pub fn scan(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(after.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                after,
                limit,
                false,
            )
        })
    }
    pub fn scan_reverse(&mut self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(before.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                before,
                limit,
                true,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{Limits, Store, device::Group};
    use crate::{
        PAGE_BYTES, Transaction,
        page::{PageRead, PageWrite},
    };

    fn batch_writer<'a>(tx: &'a mut Transaction<'_>) -> super::super::writer::Writer<'a> {
        let committed = tx.group.snapshot_reader().unwrap();
        super::super::writer::Writer {
            committed,
            inner: tx.inner,
            limit: tx.inner.budget.limits().max_write_bytes,
            group: &mut tx.group,
            appended: &mut tx.appended_bytes,
        }
    }

    fn store(path: &std::path::Path, cache_bytes: usize) -> Store {
        Store::new(
            Group::create_image(path, 32 << 20).unwrap(),
            Limits {
                cache_bytes,
                ..Limits::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn repeated_writer_gets_and_scans_share_the_existing_bounded_page_cache() {
        let directory = tempfile::tempdir().unwrap();
        let mut counts = Vec::new();
        for cache_bytes in [0, 2 << 20] {
            let store = store(&directory.path().join(cache_bytes.to_string()), cache_bytes);
            store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
            let mut tx = store.begin_write().unwrap();
            let before = store.inner.cache.page_reads();
            for _ in 0..64 {
                assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"value");
            }
            counts.push(store.inner.cache.page_reads() - before);
            let warm = store.inner.cache.page_reads();
            assert_eq!(tx.scan(None, 2).unwrap().entries[0].1, b"value");
            assert_eq!(tx.scan_reverse(None, 2).unwrap().entries[0].1, b"value");
            if cache_bytes != 0 {
                assert_eq!(store.inner.cache.page_reads(), warm);
            }
            tx.abort().unwrap();
            assert!(store.budget_stats().cache_bytes <= cache_bytes);
        }
        assert_eq!(counts, [64, 1], "underlying SnapshotReader PageRead calls");
    }

    #[test]
    fn writer_reuses_snapshot_cache_but_overlay_and_pending_bytes_stay_separate() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("pool"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let old = store.snapshot().unwrap();
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        let before = store.inner.cache.page_reads();
        let abandoned = {
            let mut tx = store.begin_write().unwrap();
            assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"old");
            tx.put(b"key", b"abandoned").unwrap();
            tx.put(b"new", b"abandoned").unwrap();
            assert_eq!(tx.get_committed(b"key").unwrap().unwrap().as_ref(), b"old");
            assert!(tx.get_committed(b"new").unwrap().is_none());
            let address = tx.append_bytes(b"pending").unwrap();
            let mut pending = [0; 7];
            tx.read_bytes(address, &mut pending).unwrap();
            assert_eq!(&pending, b"pending");
            assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"abandoned");
            assert_eq!(store.inner.cache.page_reads(), before);
            address
        };
        store
            .transaction(|tx| {
                let reused = tx.append_bytes(b"correct")?;
                assert_eq!(reused, abandoned);
                assert_eq!(tx.get(b"key")?.unwrap().as_ref(), b"old");
                assert!(tx.get(b"new")?.is_none());
                tx.put(b"key", b"new")
            })
            .unwrap();
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        let mut tx = store.begin_write().unwrap();
        assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"new");
        assert!(tx.get(b"new").unwrap().is_none());
        tx.abort().unwrap();
        let mut bytes = [0; 7];
        store.read_bytes(abandoned, &mut bytes).unwrap();
        assert_eq!(&bytes, b"correct");
    }

    #[cfg(unix)]
    #[test]
    fn batch_writer_reuses_warm_pages_and_commit_keeps_the_old_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("pool"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let old = store.snapshot().unwrap();
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        let root = old.root().unwrap();
        let mut tx = store.begin_write().unwrap();
        let before = crate::device::read_syscalls();
        for _ in 0..64 {
            tx.group.read_page(root).unwrap();
        }
        let direct = crate::device::read_syscalls() - before;
        let before = crate::device::read_syscalls();
        {
            let writer = batch_writer(&mut tx);
            for _ in 0..64 {
                writer.read_page(root).unwrap();
            }
        }
        let cached = crate::device::read_syscalls() - before;
        assert_eq!(
            (direct, cached),
            (64, 0),
            "same FileExt::read_at path, existing warm cache"
        );
        tx.put(b"key", b"new").unwrap();
        tx.commit().unwrap();
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        assert_eq!(store.get(b"key").unwrap().unwrap().as_ref(), b"new");
        assert!(store.budget_stats().cache_bytes <= store.limits().cache_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn apply_overlay_commit_reduces_actual_positional_reads_with_the_existing_cache() {
        let directory = tempfile::tempdir().unwrap();
        let mut calls = Vec::new();
        for cache_bytes in [0, 2 << 20] {
            let store = store(&directory.path().join(cache_bytes.to_string()), cache_bytes);
            store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
            let mut tx = store.begin_write().unwrap();
            let generation = tx.generation();
            assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"old");
            let before = crate::device::read_syscalls();
            tx.put(b"key", b"new").unwrap();
            tx.commit().unwrap();
            calls.push(crate::device::read_syscalls() - before);
            assert_eq!(store.generation().unwrap(), generation + 1);
            assert_eq!(store.get(b"key").unwrap().unwrap().as_ref(), b"new");
            assert!(store.budget_stats().cache_bytes <= cache_bytes);
        }
        assert_eq!(
            calls,
            [2, 1],
            "old leaf read avoided; pending root uses pair, publication read remains"
        );
    }

    #[test]
    fn batch_pending_pages_bypass_cache_and_aborted_addresses_are_reusable() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("pool"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let old = store.snapshot().unwrap();
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        let baseline = store.budget_stats().used_bytes;
        let cache_reads = store.inner.cache.page_reads();
        let abandoned = {
            let mut tx = store.begin_write().unwrap();
            let address = {
                let mut writer = batch_writer(&mut tx);
                let address = writer.append_page(&[7; PAGE_BYTES]).unwrap();
                assert!(!writer.committed.committed_page_candidate(address).unwrap());
                assert_eq!(writer.read_page(address).unwrap(), [7; PAGE_BYTES]);
                address
            };
            tx.abort().unwrap();
            address
        };
        assert_eq!(store.budget_stats().used_bytes, baseline);
        let mut tx = store.begin_write().unwrap();
        {
            let mut writer = batch_writer(&mut tx);
            let reused = writer.append_page(&[9; PAGE_BYTES]).unwrap();
            assert_eq!(reused, abandoned);
            assert_eq!(writer.read_page(reused).unwrap(), [9; PAGE_BYTES]);
        }
        tx.abort().unwrap();
        assert_eq!(
            store.inner.cache.page_reads(),
            cache_reads,
            "pending pages never enter cache"
        );
        assert_eq!(store.budget_stats().used_bytes, baseline);
        assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn batch_cache_validation_error_cannot_fall_back_to_a_warm_group_header() {
        use std::os::unix::fs::FileExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pool");
        let store = store(&path, 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        assert_eq!(store.get(b"key").unwrap().unwrap().as_ref(), b"old");
        let root = store.root().unwrap().unwrap();
        // Keep the data page cached, but obtain a new committed reader with a cold header check.
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let offset = crate::format::DATA_START + root.segment * crate::SEGMENT_BYTES + 100;
        let mut byte = [0];
        file.read_exact_at(&mut byte, offset).unwrap();
        byte[0] ^= 0x80;
        file.write_all_at(&byte, offset).unwrap();
        file.sync_all().unwrap();
        let mut tx = store.begin_write().unwrap();
        assert!(
            tx.group.read_page(root).is_ok(),
            "the warm Group header would hide a fallback"
        );
        assert!(matches!(
            batch_writer(&mut tx).read_verified_page(root),
            Err(crate::Error::Corruption(_))
        ));
        tx.abort().unwrap();
    }

    #[test]
    fn checksum_proof_is_reused_by_snapshot_writer_reads_but_not_pending_pages() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("proof"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let snapshot = store.snapshot().unwrap();
        let before = crate::tree::codec::checksum_checks();
        for _ in 0..64 {
            assert_eq!(snapshot.get(b"key").unwrap().unwrap().as_ref(), b"old");
        }
        assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
        let root = snapshot.root().unwrap();
        let mut tx = store.begin_write().unwrap();
        for _ in 0..64 {
            assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"old");
        }
        let mut writer = batch_writer(&mut tx);
        for _ in 0..64 {
            writer.read_verified_page(root).unwrap();
        }
        assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
        let bytes = writer.read_page(root).unwrap();
        let pending = writer.append_page(&bytes).unwrap();
        for _ in 0..2 {
            writer.read_verified_page(pending).unwrap();
        }
        assert_eq!(
            crate::tree::codec::checksum_checks() - before,
            3,
            "pending reads never inherit committed checksum proofs"
        );
        drop(writer);
        tx.abort().unwrap();
        let mut tx = store.begin_write().unwrap();
        {
            let mut writer = batch_writer(&mut tx);
            let replacement = crate::tree::Tree::empty()
                .insert(&mut writer, b"replacement", b"correct")
                .unwrap();
            assert_eq!(replacement.root(), Some(pending));
            assert_eq!(
                replacement.get(&writer, b"replacement").unwrap().unwrap(),
                b"correct"
            );
        }
        assert_eq!(crate::tree::codec::checksum_checks() - before, 4);
        tx.abort().unwrap();
        assert!(store.budget_stats().cache_bytes <= store.limits().cache_bytes);
    }

    #[test]
    fn concurrent_hits_share_one_checksum_proof_for_the_same_immutable_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("concurrent-proof"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
        let snapshot = std::sync::Arc::new(store.snapshot().unwrap());
        snapshot.read_page(snapshot.root().unwrap()).unwrap(); // Cache bytes, no checksum proof yet.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let snapshot = snapshot.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let before = crate::tree::codec::checksum_checks();
                for _ in 0..32 {
                    assert_eq!(snapshot.get(b"key").unwrap().unwrap().as_ref(), b"value");
                }
                crate::tree::codec::checksum_checks() - before
            }));
        }
        barrier.wait();
        let total: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(total, 1);
    }

    #[test]
    fn default_page_reader_rechecks_each_read_and_verified_bytes_are_immutable_owned() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("default"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
        let tx = store.begin_write().unwrap();
        let root = tx.root().unwrap();
        let before = crate::tree::codec::checksum_checks();
        for _ in 0..4 {
            tx.group.read_verified_page(root).unwrap();
        }
        assert_eq!(crate::tree::codec::checksum_checks() - before, 4);
        let mut original = tx.group.read_page(root).unwrap();
        let verified = crate::page::VerifiedPage::new(original).unwrap();
        original[100] ^= 0x80;
        assert_ne!(verified.bytes(), &original);
        assert!(crate::page::VerifiedPage::new(original).is_err());
        tx.abort().unwrap();
    }
}
