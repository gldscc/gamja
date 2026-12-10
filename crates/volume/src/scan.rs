//! Bounded cursor-paginated prefix-scan iterator over [`Snapshot`] and custom page fetchers.

use crate::{Scan, Snapshot, tree::ScanPage};
use model::{Error, Result};
use std::ops::ControlFlow;

/// Default maximum page size for bounded cursor-paginated prefix scans.
pub const SCAN_PAGE: usize = crate::tree::MAX_SCAN;

/// Borrow a [`ScanPage`] from a paged scan result (e.g. [`Scan`] or [`ScanPage`]).
pub trait AsScanPage {
    /// Borrow the underlying [`ScanPage`].
    fn as_scan_page(&self) -> &ScanPage;

    /// Truncate the page to the leading `len` matching entries and clear `next_cursor`
    /// when a fetched page crosses the requested prefix boundary.
    fn truncate_to_prefix(&mut self, len: usize);
}

impl AsScanPage for Scan {
    fn as_scan_page(&self) -> &ScanPage {
        self
    }

    fn truncate_to_prefix(&mut self, len: usize) {
        self.truncate_to_prefix_boundary(len);
    }
}

impl AsScanPage for ScanPage {
    fn as_scan_page(&self) -> &ScanPage {
        self
    }

    fn truncate_to_prefix(&mut self, len: usize) {
        self.entries.truncate(len);
        self.next_cursor = None;
    }
}

/// Page source abstraction for [`PageCursorIter`], implemented for all
/// `FnMut(Option<&[u8]>, usize) -> Result<P>` closures and [`SnapshotPageFetcher`].
pub trait PageFetcher<P> {
    /// Fetch the next page strictly after `after`, bounded by `limit` entries.
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<P>;
}

impl<P, F> PageFetcher<P> for F
where
    F: FnMut(Option<&[u8]>, usize) -> Result<P>,
{
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<P> {
        self(after, limit)
    }
}

/// Zero-allocation snapshot prefix page fetcher backing [`PageCursorIter::snapshot`].
pub struct SnapshotPageFetcher<'a> {
    snap: &'a Snapshot,
    prefix: &'a [u8],
}

impl PageFetcher<Scan> for SnapshotPageFetcher<'_> {
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snap.scan_prefix(self.prefix, after, limit)
    }
}

/// Canonical bounded cursor-paginated prefix-scan iterator.
///
/// Handles `may_contain_prefix` fast-path skipping, exact prefix boundary termination,
/// non-advancing cursor corruption detection, zero-copy `visit` / `visit_until` traversal,
/// page-by-page `next_page` batching, and standard `Iterator` consumption.
pub struct PageCursorIter<'p, P, F> {
    prefix: &'p [u8],
    page_size: usize,
    cursor: Option<Vec<u8>>,
    done: bool,
    fetch: F,
    current: Option<P>,
    offset: usize,
}

impl<'a> PageCursorIter<'a, Scan, SnapshotPageFetcher<'a>> {
    /// Construct a bounded [`PageCursorIter`] over `snap` for `prefix`,
    /// short-circuiting in `O(1)` when `snap.may_contain_prefix(prefix)` is `false`.
    pub fn snapshot(snap: &'a Snapshot, prefix: &'a [u8], page_size: usize) -> Self {
        let mut iter = Self::from_fetcher(prefix, page_size, SnapshotPageFetcher { snap, prefix });
        if !snap.may_contain_prefix(prefix) {
            iter.done = true;
        }
        iter
    }
}

impl<'p, P, F> PageCursorIter<'p, P, F>
where
    P: AsScanPage,
    F: PageFetcher<P>,
{
    /// Construct a [`PageCursorIter`] backed by any [`PageFetcher`] (or closure).
    ///
    /// `page_size` is clamped to `1..=SCAN_PAGE`.
    pub fn from_fetcher(prefix: &'p [u8], page_size: usize, fetch: F) -> Self {
        Self {
            prefix,
            page_size: page_size.clamp(1, SCAN_PAGE),
            cursor: None,
            done: false,
            fetch,
            current: None,
            offset: 0,
        }
    }

    fn validate_cursor_progress(&mut self, candidate: Option<&[u8]>) -> Result<()> {
        if let (Some(prev), Some(curr)) = (self.cursor.as_deref(), candidate)
            && curr <= prev
        {
            self.done = true;
            return Err(Error::Corruption("non-advancing prefix scan cursor".into()));
        }
        Ok(())
    }

    fn record_next_cursor(&mut self, scan_page: &ScanPage) -> Result<bool> {
        self.validate_cursor_progress(scan_page.next_cursor.as_deref())?;
        let next = scan_page.next_cursor.clone();
        let has_more = next.is_some();
        self.cursor = next;
        Ok(has_more)
    }

    fn advance_page(&mut self) -> Result<bool> {
        if self.done {
            return Ok(false);
        }
        let page = self
            .fetch
            .fetch_page(self.cursor.as_deref(), self.page_size)?;
        let scan_page = page.as_scan_page();
        if scan_page.entries.is_empty() || !scan_page.entries[0].0.starts_with(self.prefix) {
            self.done = true;
            return Ok(false);
        }
        let _ = self.record_next_cursor(scan_page)?;
        self.current = Some(page);
        self.offset = 0;
        Ok(true)
    }

    fn ensure_entry_ready(&mut self) -> Result<bool> {
        loop {
            if self.done {
                return Ok(false);
            }
            if let Some(page_ref) = self.current.as_ref() {
                let page = page_ref.as_scan_page();
                if self.offset < page.entries.len() {
                    if !page.entries[self.offset].0.starts_with(self.prefix) {
                        self.done = true;
                        self.current = None;
                        self.offset = 0;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                let finished = page.next_cursor.is_none();
                self.current = None;
                self.offset = 0;
                if finished {
                    self.done = true;
                    return Ok(false);
                }
            }
            if !self.advance_page()? {
                return Ok(false);
            }
        }
    }

    /// Fetch the next bounded page of entries matching `prefix` for batch-oriented callers.
    ///
    /// Enforces the exact same prefix boundary as item iteration: entries at or after the first
    /// non-matching key are truncated from the returned page, its `next_cursor` is cleared,
    /// `self.cursor` advances to the final matching key, and subsequent calls return `Ok(None)`.
    pub fn next_page(&mut self) -> Result<Option<P>> {
        if self.done {
            return Ok(None);
        }
        self.current = None;
        self.offset = 0;
        let mut page = self
            .fetch
            .fetch_page(self.cursor.as_deref(), self.page_size)?;
        let (matching_len, total_len) = {
            let scan_page = page.as_scan_page();
            let matching_len = scan_page
                .entries
                .iter()
                .take_while(|(k, _)| k.starts_with(self.prefix))
                .count();
            (matching_len, scan_page.entries.len())
        };
        if matching_len == 0 {
            self.done = true;
            return Ok(None);
        }
        if matching_len < total_len {
            let last_matching_key = {
                let scan_page = page.as_scan_page();
                self.validate_cursor_progress(scan_page.next_cursor.as_deref())?;
                let last_key = scan_page.entries[matching_len - 1].0.as_slice();
                self.validate_cursor_progress(Some(last_key))?;
                last_key.to_vec()
            };
            self.cursor = Some(last_matching_key);
            self.done = true;
            page.truncate_to_prefix(matching_len);
            return Ok(Some(page));
        }
        let has_more = {
            let scan_page = page.as_scan_page();
            let last_key = scan_page.entries[matching_len - 1].0.as_slice();
            self.validate_cursor_progress(Some(last_key))?;
            self.record_next_cursor(scan_page)?
        };
        if !has_more {
            self.done = true;
        }
        Ok(Some(page))
    }

    /// Visit matching `(key, value)` pairs by borrowed slice until completion or `ControlFlow::Break`.
    pub fn visit_until<R>(
        &mut self,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<R>>,
    ) -> Result<Option<R>> {
        while self.ensure_entry_ready()? {
            let Some(page_ref) = self.current.as_ref() else {
                break;
            };
            let (key, val) = &page_ref.as_scan_page().entries[self.offset];
            self.offset += 1;
            if let ControlFlow::Break(res) = visit(key, val)? {
                return Ok(Some(res));
            }
        }
        Ok(None)
    }

    /// Visit every matching `(key, value)` pair by borrowed slice until completion or error.
    pub fn visit(&mut self, mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let _ = self.visit_until(|key, val| {
            visit(key, val)?;
            Ok(ControlFlow::<()>::Continue(()))
        })?;
        Ok(())
    }
}

impl<'p, P, F> Iterator for PageCursorIter<'p, P, F>
where
    P: AsScanPage,
    F: PageFetcher<P>,
{
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.ensure_entry_ready() {
            Ok(true) => {
                let page_ref = self.current.as_ref()?;
                let entry = page_ref.as_scan_page().entries[self.offset].clone();
                self.offset += 1;
                Some(Ok(entry))
            }
            Ok(false) => None,
            Err(err) => {
                self.done = true;
                self.current = None;
                Some(Err(err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, Store, device::Group};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn collect_via_snapshot(
        snap: &Snapshot,
        prefix: &[u8],
        page_size: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        snap.scan_prefix_iter(prefix, page_size).collect()
    }

    #[test]
    fn page_cursor_iter_covers_empty_single_boundary_multi_and_early_stop() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("page-cursor.img");
        let group = Group::create_image(&img, 32 << 20)?;
        let store = Arc::new(Store::new(group, Limits::default())?);

        // 1. Empty prefix: 0 entries.
        let empty_snap = store.snapshot()?;
        assert!(collect_via_snapshot(&empty_snap, b"p/", 4)?.is_empty());

        // Seed 6 keys under `p/` and 2 neighbor keys outside `p/` (`o/`, `q/`).
        store.transaction(|tx| {
            tx.put(b"o/00", b"before")?;
            for i in 0..6u8 {
                tx.put(
                    format!("p/k{i:02}").as_bytes(),
                    format!("v{i:02}").as_bytes(),
                )?;
            }
            tx.put(b"q/00", b"after")?;
            Ok(())
        })?;
        let snap = store.snapshot()?;
        let expected: Vec<(Vec<u8>, Vec<u8>)> = (0..6u8)
            .map(|i| {
                (
                    format!("p/k{i:02}").into_bytes(),
                    format!("v{i:02}").into_bytes(),
                )
            })
            .collect();

        // 2. Single-page scan (page_size > total).
        assert_eq!(collect_via_snapshot(&snap, b"p/", 16)?, expected);

        // 3. Exact page-boundary scans (page_size = 1, 2, 3, 4, 6) without skip or duplication.
        for page_size in [1, 2, 3, 4, 6] {
            assert_eq!(
                collect_via_snapshot(&snap, b"p/", page_size)?,
                expected,
                "mismatch for page_size={page_size}"
            );
            let mut visited = Vec::new();
            snap.scan_prefix_iter(b"p/", page_size).visit(|k, v| {
                visited.push((k.to_vec(), v.to_vec()));
                Ok(())
            })?;
            assert_eq!(
                visited, expected,
                "visit mismatch for page_size={page_size}"
            );
            let mut batched = Vec::new();
            let mut pages = snap.scan_prefix_iter(b"p/", page_size);
            while let Some(page) = pages.next_page()? {
                assert!(page.entries.iter().all(|(k, _)| k.starts_with(b"p/")));
                batched.extend(page.entries.iter().cloned());
            }
            assert_eq!(
                batched, expected,
                "next_page mismatch for page_size={page_size}"
            );
        }

        // 4. Early stop does not fetch subsequent pages.
        let fetches = AtomicUsize::new(0);
        let mut early =
            PageCursorIter::from_fetcher(b"p/", 2, |after: Option<&[u8]>, limit: usize| {
                fetches.fetch_add(1, Ordering::AcqRel);
                snap.scan_prefix(b"p/", after, limit)
            });
        let found = early.visit_until(|k, _| {
            if k == b"p/k01" {
                Ok(ControlFlow::Break(k.to_vec()))
            } else {
                Ok(ControlFlow::Continue(()))
            }
        })?;
        assert_eq!(found, Some(b"p/k01".to_vec()));
        assert_eq!(fetches.load(Ordering::Acquire), 1);

        // 5. Synthetic exact-boundary trailing empty page & non-advancing cursor guard.
        let calls = AtomicUsize::new(0);
        let synthetic: Vec<(Vec<u8>, Vec<u8>)> =
            PageCursorIter::from_fetcher(b"p/", 2, |after: Option<&[u8]>, _: usize| {
                let n = calls.fetch_add(1, Ordering::AcqRel);
                match n {
                    0 => {
                        assert!(after.is_none());
                        Ok(ScanPage {
                            entries: vec![
                                (b"p/a".to_vec(), b"1".to_vec()),
                                (b"p/b".to_vec(), b"2".to_vec()),
                            ],
                            next_cursor: Some(b"p/b".to_vec()),
                        })
                    }
                    1 => {
                        assert_eq!(after, Some(b"p/b".as_slice()));
                        Ok(ScanPage {
                            entries: vec![(b"q/stop".to_vec(), b"x".to_vec())],
                            next_cursor: None,
                        })
                    }
                    _ => panic!("unexpected extra page fetch"),
                }
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            synthetic,
            vec![
                (b"p/a".to_vec(), b"1".to_vec()),
                (b"p/b".to_vec(), b"2".to_vec()),
            ]
        );

        let err = PageCursorIter::from_fetcher(b"p/", 1, |_: Option<&[u8]>, _: usize| {
            Ok(ScanPage {
                entries: vec![(b"p/a".to_vec(), b"1".to_vec())],
                next_cursor: Some(b"p/a".to_vec()),
            })
        })
        .collect::<Result<Vec<_>>>()
        .expect_err("non-advancing cursor must fail closed");
        assert!(matches!(err, Error::Corruption(_)));

        Ok(())
    }

    #[test]
    fn borrowed_visit_avoids_row_allocations() -> Result<()> {
        use crate::test_support::allocation::count_requests;
        use std::hint::black_box;

        const ROWS: usize = 4;
        const KEY_BYTES: usize = 31;
        const VALUE_BYTES: usize = 4093;
        let make_iter = || {
            let mut page = Some(ScanPage {
                entries: (0..ROWS)
                    .map(|i| {
                        let mut key = vec![b'p'; KEY_BYTES];
                        key[1] = i as u8;
                        (key, vec![0x5a; VALUE_BYTES])
                    })
                    .collect(),
                next_cursor: None,
            });
            PageCursorIter::from_fetcher(b"p", ROWS, move |_: Option<&[u8]>, _: usize| {
                Ok(page.take().expect("only one page"))
            })
        };

        // Prebuild the page outside measurement to isolate the cost of visiting each row.
        for size in [KEY_BYTES, VALUE_BYTES] {
            let mut borrowed = make_iter();
            let (result, allocations) = count_requests(size, || {
                borrowed.visit(|key, value| {
                    black_box((key, value));
                    Ok(())
                })
            });
            result?;
            assert_eq!(allocations, 0, "borrowed rows must not allocate");

            let mut owned = make_iter();
            let (result, allocations) = count_requests(size, || {
                owned.try_for_each(|entry| {
                    black_box(entry?);
                    Ok::<(), Error>(())
                })
            });
            result?;
            assert_eq!(allocations, ROWS, "owned iteration clones every row buffer");
        }
        Ok(())
    }

    #[test]
    fn borrowed_visit_releases_budget_before_writes_on_completion_and_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let group = Group::create_image(dir.path().join("borrowed-scan.img"), 16 << 20)?;
        let store = Store::new(group, Limits::default())?;
        store.transaction(|tx| {
            tx.put(b"p/a", &[0x5a; 4093])?;
            tx.put(b"p/b", &[0x5a; 4093])?;
            Ok(())
        })?;
        let snap = store.snapshot()?;

        // Warm the read path, then compare non-cache budget with the same snapshot alive.
        drop(snap.scan_prefix(b"p/", None, 2)?);
        let used = || {
            let stats = store.budget_stats();
            stats.used_bytes - stats.cache_bytes
        };
        let baseline = used();
        for fail in [false, true] {
            let mut visits = 0;
            let result = snap.scan_prefix_iter(b"p/", 2).visit(|_, value| {
                visits += 1;
                assert_eq!(value.len(), 4093);
                assert!(
                    used() > baseline,
                    "the current page is budgeted while borrowed"
                );
                if fail {
                    return Err(Error::Corruption("injected visitor failure".into()));
                }
                Ok(())
            });
            if fail {
                assert!(matches!(result, Err(Error::Corruption(_))));
                assert_eq!(visits, 1);
            } else {
                result?;
                assert_eq!(visits, 2);
            }
            assert_eq!(
                used(),
                baseline,
                "a temporary visitor must release its page"
            );
        }
        drop(snap);
        store.transaction(|tx| tx.put(b"p/c", b"write after scan"))?;
        Ok(())
    }

    #[test]
    fn next_page_enforces_prefix_boundary_and_cursor_invariants() -> Result<()> {
        // 1. Mixed single page: truncates at first non-matching key, clears next_cursor,
        //    advances cursor to final matching key, and terminates cleanly.
        let calls = AtomicUsize::new(0);
        let mut mixed_single =
            PageCursorIter::from_fetcher(b"p/", 3, |after: Option<&[u8]>, _: usize| {
                let n = calls.fetch_add(1, Ordering::AcqRel);
                assert_eq!(n, 0, "must not fetch after mixed boundary page");
                assert!(after.is_none());
                Ok(ScanPage {
                    entries: vec![
                        (b"p/a".to_vec(), b"1".to_vec()),
                        (b"p/b".to_vec(), b"2".to_vec()),
                        (b"q/outside".to_vec(), b"x".to_vec()),
                    ],
                    next_cursor: Some(b"q/outside".to_vec()),
                })
            });
        let page = mixed_single
            .next_page()?
            .expect("leading matching entries must be returned");
        assert_eq!(
            page.entries,
            vec![
                (b"p/a".to_vec(), b"1".to_vec()),
                (b"p/b".to_vec(), b"2".to_vec()),
            ]
        );
        assert!(page.next_cursor.is_none());
        assert_eq!(mixed_single.cursor.as_deref(), Some(b"p/b".as_slice()));
        assert!(mixed_single.done);
        assert!(mixed_single.next_page()?.is_none());
        assert_eq!(calls.load(Ordering::Acquire), 1);

        // 2. Multi-page scan crossing prefix boundary on page 2: zero skipped matches,
        //    zero out-of-prefix entries exposed, and identical results to item iteration.
        fn make_multi_mixed(
            counter: &AtomicUsize,
        ) -> PageCursorIter<'static, ScanPage, impl PageFetcher<ScanPage> + '_> {
            PageCursorIter::from_fetcher(b"p/", 2, move |after: Option<&[u8]>, _: usize| {
                match counter.fetch_add(1, Ordering::AcqRel) {
                    0 => {
                        assert!(after.is_none());
                        Ok(ScanPage {
                            entries: vec![
                                (b"p/a".to_vec(), b"1".to_vec()),
                                (b"p/b".to_vec(), b"2".to_vec()),
                            ],
                            next_cursor: Some(b"p/b".to_vec()),
                        })
                    }
                    1 => {
                        assert_eq!(after, Some(b"p/b".as_slice()));
                        Ok(ScanPage {
                            entries: vec![
                                (b"p/c".to_vec(), b"3".to_vec()),
                                (b"q/outside".to_vec(), b"x".to_vec()),
                            ],
                            next_cursor: Some(b"q/outside".to_vec()),
                        })
                    }
                    _ => panic!("unexpected extra page fetch"),
                }
            })
        }
        let batch_calls = AtomicUsize::new(0);
        let mut batch_iter = make_multi_mixed(&batch_calls);
        let mut batch_entries = Vec::new();
        while let Some(page) = batch_iter.next_page()? {
            assert!(page.entries.iter().all(|(k, _)| k.starts_with(b"p/")));
            batch_entries.extend(page.entries);
        }
        assert_eq!(batch_iter.cursor.as_deref(), Some(b"p/c".as_slice()));
        assert!(batch_iter.done);
        assert_eq!(batch_calls.load(Ordering::Acquire), 2);

        let item_calls = AtomicUsize::new(0);
        let item_entries: Vec<_> = make_multi_mixed(&item_calls).collect::<Result<Vec<_>>>()?;
        assert_eq!(batch_entries, item_entries);
        assert_eq!(
            batch_entries,
            vec![
                (b"p/a".to_vec(), b"1".to_vec()),
                (b"p/b".to_vec(), b"2".to_vec()),
                (b"p/c".to_vec(), b"3".to_vec()),
            ]
        );

        // 3. First key outside prefix terminates immediately with zero entries exposed.
        let mut out_of_prefix =
            PageCursorIter::from_fetcher(b"p/", 2, |_: Option<&[u8]>, _: usize| {
                Ok(ScanPage {
                    entries: vec![(b"q/outside".to_vec(), b"x".to_vec())],
                    next_cursor: Some(b"q/outside".to_vec()),
                })
            });
        assert!(out_of_prefix.next_page()?.is_none());
        assert!(out_of_prefix.done);

        // 4. Non-advancing next_cursor on a full matching page fails closed.
        let mut non_advancing =
            PageCursorIter::from_fetcher(b"p/", 1, |_: Option<&[u8]>, _: usize| {
                Ok(ScanPage {
                    entries: vec![(b"p/a".to_vec(), b"1".to_vec())],
                    next_cursor: Some(b"p/a".to_vec()),
                })
            });
        assert!(non_advancing.next_page()?.is_some());
        let err = non_advancing
            .next_page()
            .expect_err("non-advancing cursor must fail closed");
        assert!(matches!(err, Error::Corruption(_)));
        assert!(non_advancing.done);
        assert!(non_advancing.next_page()?.is_none());

        // 5. Non-advancing next_cursor on a mixed page fails closed.
        let mixed_bad_cursor_calls = AtomicUsize::new(0);
        let mut mixed_bad_cursor =
            PageCursorIter::from_fetcher(b"p/", 2, |_: Option<&[u8]>, _: usize| {
                match mixed_bad_cursor_calls.fetch_add(1, Ordering::AcqRel) {
                    0 => Ok(ScanPage {
                        entries: vec![(b"p/b".to_vec(), b"2".to_vec())],
                        next_cursor: Some(b"p/b".to_vec()),
                    }),
                    _ => Ok(ScanPage {
                        entries: vec![
                            (b"p/c".to_vec(), b"3".to_vec()),
                            (b"q/outside".to_vec(), b"x".to_vec()),
                        ],
                        next_cursor: Some(b"p/b".to_vec()),
                    }),
                }
            });
        assert!(mixed_bad_cursor.next_page()?.is_some());
        let err = mixed_bad_cursor
            .next_page()
            .expect_err("non-advancing cursor on mixed page must fail closed");
        assert!(matches!(err, Error::Corruption(_)));
        assert!(mixed_bad_cursor.done);

        // 6. Regressive matching key on a mixed page fails closed even when next_cursor is None.
        let regressive_calls = AtomicUsize::new(0);
        let mut regressive_mixed =
            PageCursorIter::from_fetcher(b"p/", 2, |_: Option<&[u8]>, _: usize| {
                match regressive_calls.fetch_add(1, Ordering::AcqRel) {
                    0 => Ok(ScanPage {
                        entries: vec![(b"p/b".to_vec(), b"2".to_vec())],
                        next_cursor: Some(b"p/b".to_vec()),
                    }),
                    _ => Ok(ScanPage {
                        entries: vec![
                            (b"p/a".to_vec(), b"1".to_vec()),
                            (b"q/outside".to_vec(), b"x".to_vec()),
                        ],
                        next_cursor: None,
                    }),
                }
            });
        assert!(regressive_mixed.next_page()?.is_some());
        let err = regressive_mixed
            .next_page()
            .expect_err("regressive matching key on mixed page must fail closed");
        assert!(matches!(err, Error::Corruption(_)));
        assert!(regressive_mixed.done);

        Ok(())
    }
}
