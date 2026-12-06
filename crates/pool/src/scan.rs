#![forbid(unsafe_code)]
//! Bounded cursor-paginated prefix-scan iterator over [`volume::Snapshot`] and custom page fetchers.

use crate::SCAN_PAGE;
use model::{Error, Result};
use std::ops::ControlFlow;
use volume::{Scan, Snapshot, tree::ScanPage};

/// Borrow a [`ScanPage`] from a paged scan result (e.g. [`volume::Scan`] or [`ScanPage`]).
pub trait AsScanPage {
    /// Borrow the underlying [`ScanPage`].
    fn as_scan_page(&self) -> &ScanPage;
}

impl AsScanPage for Scan {
    fn as_scan_page(&self) -> &ScanPage {
        self
    }
}

impl AsScanPage for ScanPage {
    fn as_scan_page(&self) -> &ScanPage {
        self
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

/// Convenience constructor for a bounded [`PageCursorIter`] over a [`Snapshot`].
pub fn scan_prefix_paged<'a>(
    snap: &'a Snapshot,
    prefix: &'a [u8],
) -> PageCursorIter<'a, Scan, SnapshotPageFetcher<'a>> {
    PageCursorIter::snapshot(snap, prefix, SCAN_PAGE)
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

    fn record_next_cursor(&mut self, scan_page: &ScanPage) -> Result<bool> {
        let next = scan_page.next_cursor.clone();
        if let (Some(prev), Some(curr)) = (&self.cursor, &next)
            && curr <= prev
        {
            self.done = true;
            return Err(Error::Corruption("non-advancing prefix scan cursor".into()));
        }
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

    /// Fetch the next full page of entries matching `prefix` for batch-oriented callers.
    pub fn next_page(&mut self) -> Result<Option<P>> {
        if self.done {
            return Ok(None);
        }
        self.current = None;
        self.offset = 0;
        let page = self
            .fetch
            .fetch_page(self.cursor.as_deref(), self.page_size)?;
        let scan_page = page.as_scan_page();
        if scan_page.entries.is_empty() || !scan_page.entries[0].0.starts_with(self.prefix) {
            self.done = true;
            return Ok(None);
        }
        let all_match = scan_page
            .entries
            .iter()
            .all(|(k, _)| k.starts_with(self.prefix));
        let has_more = self.record_next_cursor(scan_page)?;
        if !all_match || !has_more {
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
    use crate::test_support::create_image;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use volume::{Limits, Store};

    fn collect_via_snapshot(
        snap: &Snapshot,
        prefix: &[u8],
        page_size: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        PageCursorIter::snapshot(snap, prefix, page_size).collect()
    }

    #[test]
    fn page_cursor_iter_covers_empty_single_boundary_multi_and_early_stop() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = create_image(dir.path(), "page-cursor.img", 32 << 20, Limits::default())?;
        let store = Arc::new(Store::new(
            volume::device::Group::open(&[img])?,
            Limits::default(),
        )?);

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

        // 3. Exact page-boundary scans (page_size = 2, 3, 6) without skip or duplication.
        for page_size in [1, 2, 3, 4, 6] {
            assert_eq!(
                collect_via_snapshot(&snap, b"p/", page_size)?,
                expected,
                "mismatch for page_size={page_size}"
            );
            let mut visited = Vec::new();
            PageCursorIter::snapshot(&snap, b"p/", page_size).visit(|k, v| {
                visited.push((k.to_vec(), v.to_vec()));
                Ok(())
            })?;
            assert_eq!(
                visited, expected,
                "visit mismatch for page_size={page_size}"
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
}
