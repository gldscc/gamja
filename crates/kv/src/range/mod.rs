use crate::{
    AccessGuard, Error, Key, Result, Value,
    encoding::{self, Kind},
    transaction::{ScanBatch, Source},
};
use std::{
    borrow::Borrow,
    marker::PhantomData,
    ops::{Bound, RangeBounds},
    sync::Arc,
};

const RANGE_PREFETCH_BATCH: usize = 64;

pub struct Range<'range, 'db, K: Key + 'static, V: Value + 'static> {
    inner: RawRange<'range, 'db>,
    _types: PhantomData<(K, V)>,
}

struct ScanPageBuf {
    scan: ScanBatch,
    next_idx: usize,
}

#[derive(Clone)]
enum CursorKey {
    Retained(Arc<volume::Value>),
    ScanEntry { scan: ScanBatch, index: usize },
}

impl CursorKey {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Retained(value) => value.as_slice(),
            Self::ScanEntry { scan, index } => &scan.entries()[*index].0,
        }
    }
}

struct RawRange<'range, 'db> {
    source: Source<'range, 'db>,
    prefix: Arc<volume::Value>,
    lower: Bound<CursorKey>,
    upper: Bound<CursorKey>,
    key: Kind,
    value: Kind,
    front_buf: Option<ScanPageBuf>,
    back_buf: Option<ScanPageBuf>,
    front_exhausted: bool,
    back_exhausted: bool,
    finished: bool,
}

struct Row {
    source: RowSource,
    prefix: usize,
    key_kind: Kind,
    value_kind: Kind,
}

enum RowSource {
    Point {
        key: Arc<volume::Value>,
        value: volume::Value,
    },
    Scan {
        scan: ScanBatch,
        index: usize,
    },
}

impl<'range, 'db, K: Key + 'static, V: Value + 'static> Range<'range, 'db, K, V> {
    pub(crate) fn raw<'k, KR>(
        source: Source<'range, 'db>,
        prefix: Arc<volume::Value>,
        key: Kind,
        value: Kind,
        bounds: impl RangeBounds<KR>,
    ) -> Result<Self>
    where
        KR: Borrow<K::SelfType<'k>>,
    {
        let encode = |bound: Bound<&KR>| -> Result<Bound<CursorKey>> {
            Ok(match bound {
                Bound::Unbounded => Bound::Unbounded,
                Bound::Included(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Included(CursorKey::Retained(Arc::new(source.retain(&bytes)?)))
                }
                Bound::Excluded(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Excluded(CursorKey::Retained(Arc::new(source.retain(&bytes)?)))
                }
            })
        };
        let lower = match encode(bounds.start_bound())? {
            Bound::Unbounded => Bound::Included(CursorKey::Retained(prefix.clone())),
            value => value,
        };
        let upper = match encode(bounds.end_bound())? {
            Bound::Unbounded => Bound::Excluded(CursorKey::Retained(Arc::new(
                source.retain(&encoding::successor(prefix.as_slice())?)?,
            ))),
            value => value,
        };
        Ok(Self {
            inner: RawRange {
                source,
                prefix,
                lower,
                upper,
                key,
                value,
                front_buf: None,
                back_buf: None,
                front_exhausted: false,
                back_exhausted: false,
                finished: false,
            },
            _types: PhantomData,
        })
    }

    fn raw_row(row: Row) -> Result<(AccessGuard<K>, AccessGuard<V>)> {
        match row.source {
            RowSource::Point { key, value } => Ok((
                AccessGuard::raw_key(key, row.prefix, row.key_kind)?,
                AccessGuard::raw_value(value, row.value_kind)?,
            )),
            RowSource::Scan { scan, index } => Ok((
                AccessGuard::raw_scan_key(scan.clone(), index, row.prefix, row.key_kind)?,
                AccessGuard::raw_row(scan, index, row.value_kind)?,
            )),
        }
    }
}

impl<K: Key + 'static, V: Value + 'static> Iterator for Range<'_, '_, K, V> {
    type Item = Result<(AccessGuard<K>, AccessGuard<V>)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.inner.next(false) {
            Ok(None) => None,
            Ok(Some(row)) => {
                let result = Self::raw_row(row);
                if result.is_err() {
                    self.inner.finish();
                }
                Some(result)
            }
            Err(error) => Some(Err(error)),
        }
    }
}

impl<K: Key + 'static, V: Value + 'static> DoubleEndedIterator for Range<'_, '_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self.inner.next(true) {
            Ok(None) => None,
            Ok(Some(row)) => {
                let result = Self::raw_row(row);
                if result.is_err() {
                    self.inner.finish();
                }
                Some(result)
            }
            Err(error) => Some(Err(error)),
        }
    }
}

impl RawRange<'_, '_> {
    fn in_range(&self, key: &[u8]) -> bool {
        let lower = match &self.lower {
            Bound::Included(bound) => key >= bound.as_slice(),
            Bound::Excluded(bound) => key > bound.as_slice(),
            Bound::Unbounded => true,
        };
        let upper = match &self.upper {
            Bound::Included(bound) => key <= bound.as_slice(),
            Bound::Excluded(bound) => key < bound.as_slice(),
            Bound::Unbounded => true,
        };
        lower && upper && key.starts_with(self.prefix.as_slice())
    }

    /// Check whether an exclusive cursor in `reverse` direction can still reach any in-range key.
    fn can_advance_past(&self, reverse: bool, cursor: &[u8]) -> bool {
        if reverse {
            match &self.lower {
                Bound::Included(bound) | Bound::Excluded(bound) => cursor > bound.as_slice(),
                Bound::Unbounded => true,
            }
        } else {
            match &self.upper {
                Bound::Included(bound) | Bound::Excluded(bound) => cursor < bound.as_slice(),
                Bound::Unbounded => true,
            }
        }
    }

    fn set_bound(&mut self, reverse: bool, bound: Bound<CursorKey>) {
        if reverse {
            self.upper = bound;
        } else {
            self.lower = bound;
        }
    }

    fn finish(&mut self) {
        self.finished = true;
        self.front_buf = None;
        self.back_buf = None;
        self.lower = Bound::Unbounded;
        self.upper = Bound::Unbounded;
    }

    fn next(&mut self, reverse: bool) -> Result<Option<Row>> {
        if self.finished {
            return Ok(None);
        }
        let result = self.advance(reverse);
        if result.is_err() || matches!(result, Ok(None)) {
            self.finish();
        }
        result
    }

    fn advance(&mut self, reverse: bool) -> Result<Option<Row>> {
        let (cursor, inclusive) = {
            let chosen = if reverse { &self.upper } else { &self.lower };
            match chosen {
                Bound::Included(key) => (key.clone(), true),
                Bound::Excluded(key) => (key.clone(), false),
                Bound::Unbounded => return Err(Error::corruption("unbounded native table cursor")),
            }
        };
        if inclusive {
            let cursor_bytes = cursor.as_slice();
            if self.in_range(cursor_bytes)
                && let Some(value) = self.source.get(cursor_bytes)?
            {
                let key = match cursor {
                    CursorKey::Retained(key) => key,
                    CursorKey::ScanEntry { .. } => {
                        return Err(Error::corruption("inclusive cursor backed by scan entry"));
                    }
                };
                self.set_bound(reverse, Bound::Excluded(CursorKey::Retained(key.clone())));
                return Ok(Some(Row {
                    source: RowSource::Point { key, value },
                    prefix: self.prefix.len(),
                    key_kind: self.key,
                    value_kind: self.value,
                }));
            }
            self.set_bound(reverse, Bound::Excluded(cursor.clone()));
        }
        if !self.can_advance_past(reverse, cursor.as_slice()) {
            return Ok(None);
        }
        let Some((scan, index)) = self.next_buffered_entry(reverse, cursor.as_slice())? else {
            return Ok(None);
        };
        let entry_key = &scan.entries()[index].0;
        if !self.in_range(entry_key) {
            return Ok(None);
        }
        self.set_bound(
            reverse,
            Bound::Excluded(CursorKey::ScanEntry {
                scan: scan.clone(),
                index,
            }),
        );
        Ok(Some(Row {
            source: RowSource::Scan { scan, index },
            prefix: self.prefix.len(),
            key_kind: self.key,
            value_kind: self.value,
        }))
    }

    fn next_buffered_entry(
        &mut self,
        reverse: bool,
        cursor: &[u8],
    ) -> Result<Option<(ScanBatch, usize)>> {
        let opposite = match if reverse { &self.lower } else { &self.upper } {
            Bound::Included(key) => Bound::Included(key.as_slice()),
            Bound::Excluded(key) => Bound::Excluded(key.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let (buf_slot, exhausted) = if reverse {
            (&mut self.back_buf, &mut self.back_exhausted)
        } else {
            (&mut self.front_buf, &mut self.front_exhausted)
        };
        if buf_slot.is_none() {
            if *exhausted {
                return Ok(None);
            }
            let scan = self.source.scan(
                self.prefix.as_slice(),
                cursor,
                opposite,
                reverse,
                RANGE_PREFETCH_BATCH,
            )?;
            if scan.entries().is_empty() {
                *exhausted = true;
                return Ok(None);
            }
            *buf_slot = Some(ScanPageBuf { scan, next_idx: 0 });
        }
        let buf = buf_slot
            .as_mut()
            .ok_or_else(|| Error::corruption("missing scan prefetch buffer"))?;
        let index = buf.next_idx;
        let scan = buf.scan.clone();
        buf.next_idx += 1;
        if buf.next_idx >= buf.scan.entries().len() {
            if buf.scan.is_exhausted(RANGE_PREFETCH_BATCH) {
                *exhausted = true;
            }
            *buf_slot = None;
        }
        Ok(Some((scan, index)))
    }
}

#[cfg(test)]
mod tests {
    use super::RANGE_PREFETCH_BATCH;
    use crate::{Database, Error, TableDefinition, transaction::source_scan_calls};
    use std::{ops::Bound, sync::Arc};
    use volume::{Limits, Store, device::Group};

    fn native_value_materializations() -> usize {
        volume::tree::value_materializations() + volume::transaction::overlay_row_materializations()
    }

    const ITEMS: TableDefinition<u64, u64> = TableDefinition::new("items");
    const OTHER_BEFORE: TableDefinition<u64, u64> = TableDefinition::new("a_before");
    const OTHER_AFTER: TableDefinition<u64, u64> = TableDefinition::new("z_after");
    const BYTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bytes");
    const EMPTY_MID: TableDefinition<u64, &[u8]> = TableDefinition::new("m_empty");
    const BIG_BEFORE: TableDefinition<u64, &[u8]> = TableDefinition::new("a_big_before");
    const BIG_ITEMS: TableDefinition<u64, &[u8]> = TableDefinition::new("m_big_items");
    const BIG_AFTER: TableDefinition<u64, &[u8]> = TableDefinition::new("z_big_after");

    fn open_db(path: &std::path::Path) -> Database {
        let store = Arc::new(
            Store::new(
                Group::create_image(path, 64 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        Database::raw(store, b"range-test").unwrap()
    }

    fn drain_interleaved(mut iter: super::Range<'_, '_, u64, u64>) -> Vec<(u64, u64)> {
        let mut front = Vec::new();
        let mut back = Vec::new();
        let mut from_back = false;
        loop {
            let item = if from_back {
                iter.next_back()
            } else {
                iter.next()
            };
            match item {
                Some(Ok((k, v))) => {
                    let pair = (k.value(), v.value());
                    if from_back {
                        back.push(pair);
                    } else {
                        front.push(pair);
                    }
                }
                Some(Err(err)) => panic!("unexpected range error: {err}"),
                None => break,
            }
            from_back = !from_back;
        }
        assert!(iter.next().is_none());
        assert!(iter.next_back().is_none());
        back.reverse();
        front.extend(back);
        front
    }

    fn seed_items(db: &Database, count: u64, with_neighbors: bool) -> Vec<(u64, u64)> {
        if with_neighbors {
            let tx = db.begin_write().unwrap();
            {
                let mut before = tx.open_table(OTHER_BEFORE).unwrap();
                let mut after = tx.open_table(OTHER_AFTER).unwrap();
                for i in 0..10u64 {
                    before.insert(i, i + 10_000).unwrap();
                    after.insert(i, i + 20_000).unwrap();
                }
            }
            tx.commit().unwrap();
        }
        let mut expected = Vec::with_capacity(count as usize);
        let mut i = 0u64;
        while i < count || i == 0 {
            let tx = db.begin_write().unwrap();
            {
                let mut items = tx.open_table(ITEMS).unwrap();
                let chunk_end = (i + 100).min(count);
                while i < chunk_end {
                    let k = i * 2 + 10;
                    let v = i * 100 + 7;
                    items.insert(k, v).unwrap();
                    expected.push((k, v));
                    i += 1;
                }
            }
            tx.commit().unwrap();
            if count == 0 {
                break;
            }
        }
        expected
    }

    #[test]
    fn batched_range_equivalence_across_sizes_bounds_and_interleaving() {
        assert_eq!(RANGE_PREFETCH_BATCH, 64);
        let dir = tempfile::tempdir().unwrap();

        for (idx, count) in [0u64, 1, 63, 64, 65, 500].into_iter().enumerate() {
            let db = open_db(&dir.path().join(format!("eq-{idx}.img")));
            let expected = seed_items(&db, count, true);
            let rd = db.begin_read().unwrap();
            let tbl = rd.open_table(ITEMS).unwrap();

            let fwd: Vec<_> = tbl
                .iter()
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value())
                })
                .collect();
            assert_eq!(fwd, expected, "forward mismatch for count={count}");

            let rev: Vec<_> = tbl
                .iter()
                .unwrap()
                .rev()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value())
                })
                .collect();
            let exp_rev: Vec<_> = expected.iter().copied().rev().collect();
            assert_eq!(rev, exp_rev, "reverse mismatch for count={count}");

            let interleaved = drain_interleaved(tbl.iter().unwrap());
            assert_eq!(
                interleaved, expected,
                "interleaved mismatch for count={count}"
            );

            // Asymmetric DoubleEndedIterator crossing batch boundaries (drain 70 from front, then back).
            if count >= 150 {
                let mut rng = tbl.iter().unwrap();
                let mut front = Vec::new();
                for _ in 0..70 {
                    let (k, v) = rng.next().unwrap().unwrap();
                    front.push((k.value(), v.value()));
                }
                let mut back = Vec::new();
                for _ in 0..70 {
                    let (k, v) = rng.next_back().unwrap().unwrap();
                    back.push((k.value(), v.value()));
                }
                let mid = drain_interleaved(rng);
                back.reverse();
                front.extend(mid);
                front.extend(back);
                assert_eq!(front, expected);
            }
        }

        // Inclusive/exclusive/unbounded bounds, single-key ranges, inverted ranges, and empty key.
        let db = open_db(&dir.path().join("bounds.img"));
        let expected = seed_items(&db, 140, true);
        let rd = db.begin_read().unwrap();
        let tbl = rd.open_table(ITEMS).unwrap();
        let lo = expected[10].0;
        let hi = expected[129].0;
        for lower in [Bound::Unbounded, Bound::Included(lo), Bound::Excluded(lo)] {
            for upper in [Bound::Unbounded, Bound::Included(hi), Bound::Excluded(hi)] {
                let exp: Vec<_> = expected
                    .iter()
                    .copied()
                    .filter(|(k, _)| {
                        (match lower {
                            Bound::Unbounded => true,
                            Bound::Included(l) => *k >= l,
                            Bound::Excluded(l) => *k > l,
                        }) && (match upper {
                            Bound::Unbounded => true,
                            Bound::Included(u) => *k <= u,
                            Bound::Excluded(u) => *k < u,
                        })
                    })
                    .collect();
                let fwd: Vec<_> = tbl
                    .range((lower, upper))
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value(), v.value())
                    })
                    .collect();
                assert_eq!(fwd, exp);
                assert_eq!(drain_interleaved(tbl.range((lower, upper)).unwrap()), exp);
            }
        }
        // Single-item Included..=Included and empty/inverted ranges.
        assert_eq!(
            tbl.range(lo..=lo)
                .unwrap()
                .map(|r| r.unwrap().0.value())
                .collect::<Vec<_>>(),
            vec![lo]
        );
        assert!(
            tbl.range((Bound::Included(lo), Bound::Excluded(lo)))
                .unwrap()
                .next()
                .is_none()
        );
        assert!(
            tbl.range((Bound::Excluded(lo), Bound::Included(lo)))
                .unwrap()
                .next_back()
                .is_none()
        );
        assert!(tbl.range(hi..=lo).unwrap().next().is_none());

        // WriteTransaction overlay merges with batched prefetch and preserves empty byte keys.
        {
            let w0 = db.begin_write().unwrap();
            {
                let mut b = w0.open_table(BYTES).unwrap();
                b.insert(&b""[..], &b"empty"[..]).unwrap();
                for i in 0..80u16 {
                    b.insert(&i.to_be_bytes()[..], &[i as u8][..]).unwrap();
                }
            }
            w0.commit().unwrap();
        }
        let w = db.begin_write().unwrap();
        {
            let mut b = w.open_table(BYTES).unwrap();
            for i in 80..130u16 {
                b.insert(&i.to_be_bytes()[..], &[i as u8][..]).unwrap();
            }
            b.remove(&5u16.to_be_bytes()[..]).unwrap();
            b.insert(&64u16.to_be_bytes()[..], &b"updated"[..]).unwrap();
            let got: Vec<_> = b
                .iter()
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value().to_vec(), v.value().to_vec())
                })
                .collect();
            assert_eq!(got.len(), 130);
            assert_eq!(got[0], (vec![], b"empty".to_vec()));
            assert_eq!(got[64], (64u16.to_be_bytes().to_vec(), b"updated".to_vec()));
        }
        drop(w);
    }

    #[test]
    fn batched_range_reduces_underlying_scans_and_avoids_eof_probe() {
        let dir = tempfile::tempdir().unwrap();

        // 500-item scan with neighbor tables verifies ~64x scan reduction (<= 10 scans).
        let db500 = open_db(&dir.path().join("scan500.img"));
        let expected500 = seed_items(&db500, 500, true);
        let rd = db500.begin_read().unwrap();
        let tbl = rd.open_table(ITEMS).unwrap();

        let before = source_scan_calls();
        let fwd: Vec<_> = tbl
            .iter()
            .unwrap()
            .map(|r| {
                let (k, v) = r.unwrap();
                (k.value(), v.value())
            })
            .collect();
        let fwd_scans = source_scan_calls() - before;
        assert_eq!(fwd, expected500);
        assert!(
            fwd_scans <= 10,
            "expected <= 10 forward scans for 500 items, got {fwd_scans}"
        );

        let before = source_scan_calls();
        let rev: Vec<_> = tbl
            .iter()
            .unwrap()
            .rev()
            .map(|r| {
                let (k, v) = r.unwrap();
                (k.value(), v.value())
            })
            .collect();
        let rev_scans = source_scan_calls() - before;
        let expected500_rev: Vec<_> = expected500.iter().copied().rev().collect();
        assert_eq!(rev, expected500_rev);
        assert!(
            rev_scans <= 10,
            "expected <= 10 reverse scans for 500 items, got {rev_scans}"
        );

        let before = source_scan_calls();
        let interleaved = drain_interleaved(tbl.iter().unwrap());
        let inter_scans = source_scan_calls() - before;
        assert_eq!(interleaved, expected500);
        assert!(
            inter_scans <= 10,
            "expected <= 10 interleaved scans for 500 items, got {inter_scans}"
        );

        // Single-batch tables (even with neighboring tables) do NOT issue a trailing empty EOF probe.
        for with_neighbors in [false, true] {
            for count in [0u64, 1, 63, 64] {
                let db = open_db(&dir.path().join(format!("eof-{with_neighbors}-{count}.img")));
                seed_items(&db, count, with_neighbors);
                let rd = db.begin_read().unwrap();
                let tbl = rd.open_table(ITEMS).unwrap();
                let before = source_scan_calls();
                let mat_before = native_value_materializations();
                let mut iter = tbl.iter().unwrap();
                let got: Vec<_> = iter.by_ref().map(|r| r.unwrap().0.value()).collect();
                let scans = source_scan_calls() - before;
                let materialized = native_value_materializations() - mat_before;
                assert_eq!(got.len(), count as usize);
                assert_eq!(
                    scans, 1,
                    "expected 1 scan without EOF probe for count={count}, neighbors={with_neighbors}"
                );
                assert_eq!(
                    materialized, count as usize,
                    "expected zero out-of-range or lookahead rows materialized for count={count}, neighbors={with_neighbors}"
                );
                assert!(iter.next().is_none());
                assert_eq!(source_scan_calls() - before, 1);
            }
        }
    }

    #[test]
    fn bounded_range_materializes_zero_out_of_range_rows_across_backends() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(&dir.path().join("bounded-mat.img"));
        let expected = seed_items(&db, 140, true);
        // Ensure committed rows exist in both the B+Tree and delta overlay.
        {
            let tx = db.begin_native_write().unwrap();
            {
                let mut before = tx.open_table(OTHER_BEFORE).unwrap();
                let mut after = tx.open_table(OTHER_AFTER).unwrap();
                for i in 10..40u64 {
                    before.insert(i, i + 10_000).unwrap();
                    after.insert(i, i + 20_000).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        fn check_bounds<'r, 'd: 'r>(
            mut range_fn: impl FnMut(Bound<u64>, Bound<u64>) -> super::Range<'r, 'd, u64, u64>,
            expected_rows: &[(u64, u64)],
            committed_rows: &[(u64, u64)],
            exact_full_mat: bool,
            lo: u64,
            hi: u64,
            label: &str,
        ) {
            // Full table scan materializes zero adjacent-table or lookahead rows.
            let mat_before = native_value_materializations();
            let fwd: Vec<_> = range_fn(Bound::Unbounded, Bound::Unbounded)
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value())
                })
                .collect();
            let fwd_mat = native_value_materializations() - mat_before;
            assert_eq!(fwd, expected_rows, "{label}: full forward mismatch");
            if exact_full_mat {
                assert_eq!(
                    fwd_mat,
                    expected_rows.len(),
                    "{label}: full forward materialized out-of-range or lookahead rows"
                );
            }

            let mat_before = native_value_materializations();
            let rev: Vec<_> = range_fn(Bound::Unbounded, Bound::Unbounded)
                .rev()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value())
                })
                .collect();
            let rev_mat = native_value_materializations() - mat_before;
            let exp_rev: Vec<_> = expected_rows.iter().copied().rev().collect();
            assert_eq!(rev, exp_rev, "{label}: full reverse mismatch");
            if exact_full_mat {
                assert_eq!(
                    rev_mat,
                    expected_rows.len(),
                    "{label}: full reverse materialized out-of-range or lookahead rows"
                );
            }

            // Narrow bounded ranges in forward, reverse, and interleaved order.
            for lower in [Bound::Included(lo), Bound::Excluded(lo)] {
                for upper in [Bound::Included(hi), Bound::Excluded(hi)] {
                    let in_bounds = |(k, _): &&(u64, u64)| {
                        (match lower {
                            Bound::Included(l) => *k >= l,
                            Bound::Excluded(l) => *k > l,
                            Bound::Unbounded => true,
                        }) && (match upper {
                            Bound::Included(u) => *k <= u,
                            Bound::Excluded(u) => *k < u,
                            Bound::Unbounded => true,
                        })
                    };
                    let exp: Vec<_> = expected_rows.iter().filter(in_bounds).copied().collect();
                    let committed_in_range = committed_rows.iter().filter(in_bounds).count();
                    let expected_mat = if exact_full_mat {
                        exp.len()
                    } else {
                        // WAL staging first materializes the source page, then copies only
                        // selected staged puts under the merged page's lease.
                        committed_in_range
                            + exp
                                .iter()
                                .filter(|row| !committed_rows.contains(row))
                                .count()
                    };

                    let mat_before = native_value_materializations();
                    let fwd: Vec<_> = range_fn(lower, upper)
                        .map(|r| {
                            let (k, v) = r.unwrap();
                            (k.value(), v.value())
                        })
                        .collect();
                    let fwd_mat = native_value_materializations() - mat_before;
                    assert_eq!(fwd, exp, "{label}: narrow fwd ({lower:?}, {upper:?})");
                    assert_eq!(
                        fwd_mat, expected_mat,
                        "{label}: narrow fwd ({lower:?}, {upper:?}) materialized {fwd_mat} != {expected_mat}"
                    );

                    let mat_before = native_value_materializations();
                    let rev: Vec<_> = range_fn(lower, upper)
                        .rev()
                        .map(|r| {
                            let (k, v) = r.unwrap();
                            (k.value(), v.value())
                        })
                        .collect();
                    let rev_mat = native_value_materializations() - mat_before;
                    let exp_r: Vec<_> = exp.iter().copied().rev().collect();
                    assert_eq!(rev, exp_r, "{label}: narrow rev ({lower:?}, {upper:?})");
                    assert_eq!(
                        rev_mat, expected_mat,
                        "{label}: narrow rev ({lower:?}, {upper:?}) materialized {rev_mat} != {expected_mat}"
                    );

                    let inter = drain_interleaved(range_fn(lower, upper));
                    assert_eq!(inter, exp, "{label}: narrow inter ({lower:?}, {upper:?})");
                }
            }

            // Empty gap between adjacent keys materializes zero rows.
            let mat_before = native_value_materializations();
            assert!(
                range_fn(Bound::Excluded(lo), Bound::Excluded(lo + 2))
                    .next()
                    .is_none()
            );
            assert!(
                range_fn(Bound::Excluded(lo), Bound::Excluded(lo + 2))
                    .next_back()
                    .is_none()
            );
            assert_eq!(
                native_value_materializations() - mat_before,
                0,
                "{label}: empty gap materialized rows"
            );
        }

        let lo = expected[20].0;
        let hi = expected[25].0;

        // 1. ReadTransaction
        {
            let rd = db.begin_read().unwrap();
            let tbl = rd.open_table(ITEMS).unwrap();
            check_bounds(
                |l, u| tbl.range((l, u)).unwrap(),
                &expected,
                &expected,
                true,
                lo,
                hi,
                "read-tx",
            );
        }

        // 2. WriteTransaction (overlay, clean)
        {
            let wr = db.begin_write().unwrap();
            let tbl = wr.open_table(ITEMS).unwrap();
            check_bounds(
                |l, u| tbl.range((l, u)).unwrap(),
                &expected,
                &expected,
                true,
                lo,
                hi,
                "overlay-clean",
            );
        }

        // 3. WriteTransaction (overlay, staged puts/updates/tombstones inside & outside range)
        {
            let wr = db.begin_write().unwrap();
            let mut exp_dirty = expected.clone();
            {
                let mut before = wr.open_table(OTHER_BEFORE).unwrap();
                before.insert(999, 1).unwrap();
                let mut after = wr.open_table(OTHER_AFTER).unwrap();
                after.insert(999, 2).unwrap();
                let mut tbl = wr.open_table(ITEMS).unwrap();
                // Tombstone an in-range key and an out-of-range key; insert a new in-range key.
                tbl.remove(expected[22].0).unwrap();
                exp_dirty.retain(|(k, _)| *k != expected[22].0);
                tbl.insert(lo + 3, 777).unwrap();
                exp_dirty.push((lo + 3, 777));
                tbl.insert(hi + 100, 888).unwrap();
                exp_dirty.retain(|(k, _)| *k != hi + 100);
                exp_dirty.push((hi + 100, 888));
                exp_dirty.sort_by_key(|(k, _)| *k);

                check_bounds(
                    |l, u| tbl.range((l, u)).unwrap(),
                    &exp_dirty,
                    &expected,
                    false,
                    lo,
                    hi,
                    "overlay-dirty",
                );
            }
        }

        // 4. WriteTransaction (native CoW, staged puts/updates/tombstones)
        {
            let wr = db.begin_native_write().unwrap();
            let mut exp_dirty = expected.clone();
            {
                let mut before = wr.open_table(OTHER_BEFORE).unwrap();
                before.insert(998, 1).unwrap();
                let mut after = wr.open_table(OTHER_AFTER).unwrap();
                after.insert(998, 2).unwrap();
                let mut tbl = wr.open_table(ITEMS).unwrap();
                tbl.remove(expected[23].0).unwrap();
                exp_dirty.retain(|(k, _)| *k != expected[23].0);
                tbl.insert(lo + 5, 999).unwrap();
                exp_dirty.push((lo + 5, 999));
                exp_dirty.sort_by_key(|(k, _)| *k);

                check_bounds(
                    |l, u| tbl.range((l, u)).unwrap(),
                    &exp_dirty,
                    &expected,
                    true,
                    lo,
                    hi,
                    "native-dirty",
                );
            }
        }
    }

    #[test]
    fn narrow_and_empty_ranges_ignore_oversized_neighbor_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("tight-budget.img");
        let big_payload = vec![0xABu8; 40 * 1024];

        // Seed oversized neighboring tables and out-of-range keys under default limits.
        {
            let db = open_db(&img);
            let tx = db.begin_native_write().unwrap();
            {
                let mut before = tx.open_table(BIG_BEFORE).unwrap();
                let mut after = tx.open_table(BIG_AFTER).unwrap();
                let mut items = tx.open_table(BIG_ITEMS).unwrap();
                let _empty = tx.open_table(EMPTY_MID).unwrap();
                for i in 0..5u64 {
                    before.insert(i, big_payload.as_slice()).unwrap();
                    after.insert(i, big_payload.as_slice()).unwrap();
                    items.insert(i, big_payload.as_slice()).unwrap();
                    items.insert(200 + i, big_payload.as_slice()).unwrap();
                }
                for i in 100..105u64 {
                    items.insert(i, &i.to_be_bytes()[..]).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        // Reopen with max_result_bytes strictly smaller than any single 40 KiB neighbor payload.
        let tight_store = Arc::new(
            Store::new(
                Group::open(std::slice::from_ref(&img)).unwrap(),
                Limits {
                    max_result_bytes: 16 * 1024,
                    ..Limits::default()
                },
            )
            .unwrap(),
        );
        let db = Database::raw(tight_store, b"range-test").unwrap();

        // Confirm touching an oversized neighbor DOES fail with ResourceExhausted.
        {
            let rd = db.begin_read().unwrap();
            let after = rd.open_table(BIG_AFTER).unwrap();
            match after.iter().unwrap().next().unwrap() {
                Err(Error::ResourceExhausted(_)) => {}
                Ok(_) => panic!("expected ResourceExhausted on oversized neighbor, got Ok"),
                Err(err) => panic!("expected ResourceExhausted on oversized neighbor, got {err:?}"),
            }
        }

        let expected: Vec<(u64, Vec<u8>)> = (100..105u64)
            .map(|i| (i, i.to_be_bytes().to_vec()))
            .collect();
        let expected_rev: Vec<_> = expected.iter().cloned().rev().collect();

        // ReadTransaction: narrow in-range & empty ranges succeed despite 40 KiB neighbors.
        {
            let rd = db.begin_read().unwrap();
            let items = rd.open_table(BIG_ITEMS).unwrap();
            let empty = rd.open_table(EMPTY_MID).unwrap();

            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let fwd: Vec<_> = items
                .range(100..=104)
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value().to_vec())
                })
                .collect();
            assert_eq!(fwd, expected);
            assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(native_value_materializations() - mat_before, expected.len());

            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let rev: Vec<_> = items
                .range(100..105)
                .unwrap()
                .rev()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.value(), v.value().to_vec())
                })
                .collect();
            assert_eq!(rev, expected_rev);
            assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(native_value_materializations() - mat_before, expected.len());

            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            assert!(items.range(50..99).unwrap().next().is_none());
            assert!(items.range(50..99).unwrap().next_back().is_none());
            assert!(items.range(105..199).unwrap().next().is_none());
            assert!(items.range(105..199).unwrap().next_back().is_none());
            assert!(empty.iter().unwrap().next().is_none());
            assert!(empty.iter().unwrap().next_back().is_none());
            assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(native_value_materializations() - mat_before, 0);
        }

        // WriteTransaction (overlay with staged writes) & WriteTransaction (native CoW).
        for native in [false, true] {
            let wr = if native {
                db.begin_native_write().unwrap()
            } else {
                db.begin_write().unwrap()
            };
            {
                let mut items = wr.open_table(BIG_ITEMS).unwrap();
                items.insert(102, &b"patched"[..]).unwrap();
                let mut exp_patched = expected.clone();
                exp_patched[2].1 = b"patched".to_vec();
                let exp_patched_rev: Vec<_> = exp_patched.iter().cloned().rev().collect();

                let ov_before = volume::tree::overflow_value_reads();
                let mat_before = native_value_materializations();
                let fwd: Vec<_> = items
                    .range(100..=104)
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value(), v.value().to_vec())
                    })
                    .collect();
                assert_eq!(fwd, exp_patched, "native={native} fwd mismatch");
                assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
                assert_eq!(
                    native_value_materializations() - mat_before,
                    expected.len() + usize::from(!native)
                );

                let ov_before = volume::tree::overflow_value_reads();
                let mat_before = native_value_materializations();
                let rev: Vec<_> = items
                    .range(100..=104)
                    .unwrap()
                    .rev()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value(), v.value().to_vec())
                    })
                    .collect();
                assert_eq!(rev, exp_patched_rev, "native={native} rev mismatch");
                assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
                assert_eq!(
                    native_value_materializations() - mat_before,
                    expected.len() + usize::from(!native)
                );

                let ov_before = volume::tree::overflow_value_reads();
                let mat_before = native_value_materializations();
                assert!(items.range(50..99).unwrap().next().is_none());
                assert!(items.range(105..199).unwrap().next_back().is_none());
                assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
                assert_eq!(native_value_materializations() - mat_before, 0);
            }
        }
    }

    #[test]
    fn full_page_lookahead_materializes_zero_overflow_or_extra_values() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(&dir.path().join("full-page-lookahead.img"));
        let big_payload = vec![0xEFu8; 40 * 1024];
        let page = RANGE_PREFETCH_BATCH as u64;

        {
            let tx = db.begin_native_write().unwrap();
            {
                let mut items = tx.open_table(BIG_ITEMS).unwrap();
                items.insert(0, big_payload.as_slice()).unwrap();
                for i in 1..=page {
                    items.insert(i, &i.to_be_bytes()[..]).unwrap();
                }
                items.insert(page + 1, big_payload.as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }

        fn check_page<'r, 'd: 'r>(
            label: &str,
            page: u64,
            staged_copies: usize,
            mut range_fn: impl FnMut(Bound<u64>, Bound<u64>) -> super::Range<'r, 'd, u64, &'static [u8]>,
        ) {
            // In-range 65th row is a 40 KiB overflow value: excluding the boundary key starts a
            // full 64-entry batch on 1..=64 so full-page lookahead (more=true) probes key 65
            // (fwd) or key 0 (rev) without materializing its 40 KiB overflow value.
            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let fwd: Vec<u64> = range_fn(Bound::Excluded(0), Bound::Included(page + 1))
                .take(RANGE_PREFETCH_BATCH)
                .map(|r| r.unwrap().0.value())
                .collect();
            assert_eq!(fwd.len(), RANGE_PREFETCH_BATCH, "{label}: fwd len");
            assert_eq!(
                volume::tree::overflow_value_reads() - ov_before,
                0,
                "{label}: fwd lookahead read overflow value"
            );
            assert_eq!(
                native_value_materializations() - mat_before,
                RANGE_PREFETCH_BATCH + staged_copies,
                "{label}: fwd lookahead materialized extra row"
            );

            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let rev: Vec<u64> = range_fn(Bound::Included(0), Bound::Excluded(page + 1))
                .rev()
                .take(RANGE_PREFETCH_BATCH)
                .map(|r| r.unwrap().0.value())
                .collect();
            assert_eq!(rev.len(), RANGE_PREFETCH_BATCH, "{label}: rev len");
            assert_eq!(
                volume::tree::overflow_value_reads() - ov_before,
                0,
                "{label}: rev lookahead read overflow value"
            );
            assert_eq!(
                native_value_materializations() - mat_before,
                RANGE_PREFETCH_BATCH + staged_copies,
                "{label}: rev lookahead materialized extra row"
            );

            // Exact-page bounded scan right next to the 40 KiB overflow keys 0 and 65.
            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let exact: Vec<u64> = range_fn(Bound::Excluded(0), Bound::Included(page))
                .map(|r| r.unwrap().0.value())
                .collect();
            assert_eq!(exact.len(), RANGE_PREFETCH_BATCH, "{label}: exact fwd len");
            assert_eq!(volume::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(
                native_value_materializations() - mat_before,
                RANGE_PREFETCH_BATCH + staged_copies
            );
        }

        // 1. ReadTransaction
        {
            let rd = db.begin_read().unwrap();
            let tbl = rd.open_table(BIG_ITEMS).unwrap();
            check_page("read-tx", page, 0, |l, u| tbl.range((l, u)).unwrap());
        }
        // 2. WriteTransaction (overlay, clean)
        {
            let wr = db.begin_write().unwrap();
            let tbl = wr.open_table(BIG_ITEMS).unwrap();
            check_page("overlay-clean", page, 0, |l, u| tbl.range((l, u)).unwrap());
        }
        // 3. WriteTransaction (overlay, staged update in-range)
        {
            let wr = db.begin_write().unwrap();
            let mut tbl = wr.open_table(BIG_ITEMS).unwrap();
            tbl.insert(32, &b"staged32"[..]).unwrap();
            check_page("overlay-dirty", page, 1, |l, u| tbl.range((l, u)).unwrap());
        }
        // 4. WriteTransaction (native CoW, staged update in-range)
        {
            let wr = db.begin_native_write().unwrap();
            let mut tbl = wr.open_table(BIG_ITEMS).unwrap();
            tbl.insert(32, &b"native32"[..]).unwrap();
            check_page("native-dirty", page, 0, |l, u| tbl.range((l, u)).unwrap());
        }
    }

    #[test]
    fn wal_raw_writer_preserves_row_admission_for_clean_and_staged_scans() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            cache_bytes: 0,
            ..Limits::for_memory_budget(4 << 20).unwrap()
        };
        let store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("wal-raw-admission.img"), 32 << 20).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let db = Database::raw(store.clone(), b"range-test").unwrap();
        {
            let tx = db.begin_native_write().unwrap();
            {
                let mut items = tx.open_table(ITEMS).unwrap();
                items.insert(1, 42).unwrap();
            }
            tx.commit().unwrap();
        }

        for staged in [false, true] {
            let wr = db.begin_write().unwrap();
            if staged {
                wr.with_raw_kv(|raw| raw.put(b"staged:key", b"small"))
                    .unwrap();
            }
            let tbl = wr.open_table(ITEMS).unwrap();
            let stats = store.budget_stats();
            assert_eq!(stats.cache_bytes, 0);
            let available = store.limits().memory_bytes - stats.used_bytes;
            // Enough for cursor/page + small selected row, not the raw scan's max-row reservation.
            let _held = store.reserve_memory(available - (224 << 10)).unwrap();

            // Bounded typed scan still succeeds under the tight budget.
            {
                let got: Vec<_> = tbl
                    .iter()
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value(), v.value())
                    })
                    .collect();
                assert_eq!(got, vec![(1, 42)], "staged={staged}: bounded scan failed");
            }
            drop(tbl);

            // Unrestricted raw WAL writer scan must preserve max-row admission.
            let raw = wr.with_raw_kv(|raw| raw.scan_raw(None, 1));
            assert!(
                matches!(raw, Err(Error::ResourceExhausted(_))),
                "staged={staged}: expected ResourceExhausted for raw WAL scan, got {raw:?}"
            );
        }
    }

    #[test]
    fn staged_wal_exact_full_page_transfers_snapshot_leases_during_merge() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("staged-exact-full-page.img");
        let page = RANGE_PREFETCH_BATCH as u64;
        let upper = 2 * (page + 1);
        // 64 rows * 8 KiB = 512 KiB per page: one page (+ cursor working set ~200 KiB) fits in
        // 800 KiB, while retaining the snapshot page alongside the merged page (1024 KiB+) does not.
        let payload = vec![0xABu8; 8 * 1024];
        let big_neighbor = vec![0xCDu8; 40 * 1024];

        {
            let db = open_db(&img);
            let tx = db.begin_native_write().unwrap();
            {
                let mut items = tx.open_table(BIG_ITEMS).unwrap();
                items.insert(0, big_neighbor.as_slice()).unwrap();
                for i in 1..=page {
                    items.insert(2 * i, payload.as_slice()).unwrap();
                }
                items.insert(upper, big_neighbor.as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }

        let limits = Limits {
            cache_bytes: 0,
            ..Limits::for_memory_budget(4 << 20).unwrap()
        };
        let store =
            Arc::new(Store::new(Group::open(std::slice::from_ref(&img)).unwrap(), limits).unwrap());
        let db = Database::raw(store.clone(), b"range-test").unwrap();

        let wr = db.begin_write().unwrap();
        wr.with_raw_kv(|raw| raw.put(b"staged:outside-prefix", b"x"))
            .unwrap();
        let tbl = wr.open_table(BIG_ITEMS).unwrap();

        let stats = store.budget_stats();
        assert_eq!(stats.cache_bytes, 0);
        let available = store.limits().memory_bytes - stats.used_bytes;
        let _held = store.reserve_memory(available - (800 << 10)).unwrap();
        let two_pages = 2 * RANGE_PREFETCH_BATCH * payload.len();
        assert!(
            matches!(
                store.reserve_memory(two_pages),
                Err(Error::ResourceExhausted(_))
            ),
            "tight budget must not admit two full pages simultaneously"
        );

        let expected_fwd: Vec<u64> = (1..=page).map(|i| 2 * i).collect();
        let expected_rev: Vec<u64> = expected_fwd.iter().rev().copied().collect();

        // Exclude both neighboring keys so neither direction uses an inclusive point lookup:
        // all 64 committed rows must enter the same native merge page.
        let ov_before = volume::tree::overflow_value_reads();
        let mat_before = native_value_materializations();
        let fwd: Vec<u64> = tbl
            .range((Bound::Excluded(0), Bound::Excluded(upper)))
            .unwrap()
            .map(|r| {
                let (k, v) = r.unwrap();
                assert_eq!(v.value().len(), payload.len());
                k.value()
            })
            .collect();
        assert_eq!(fwd, expected_fwd);
        assert_eq!(
            volume::tree::overflow_value_reads() - ov_before,
            RANGE_PREFETCH_BATCH
        );
        assert_eq!(
            native_value_materializations() - mat_before,
            RANGE_PREFETCH_BATCH
        );

        let ov_before = volume::tree::overflow_value_reads();
        let mat_before = native_value_materializations();
        let rev: Vec<u64> = tbl
            .range((Bound::Excluded(0), Bound::Excluded(upper)))
            .unwrap()
            .rev()
            .map(|r| {
                let (k, v) = r.unwrap();
                assert_eq!(v.value().len(), payload.len());
                k.value()
            })
            .collect();
        assert_eq!(rev, expected_rev);
        assert_eq!(
            volume::tree::overflow_value_reads() - ov_before,
            RANGE_PREFETCH_BATCH
        );
        assert_eq!(
            native_value_materializations() - mat_before,
            RANGE_PREFETCH_BATCH
        );

        // The first staged insertion occupies one merged slot. The second staged insertion fills
        // the last merged slot while the penultimate committed row is retained as lookahead and the
        // final committed row remains in the snapshot page. Their leases must be released
        // before returning the merged page; the selected rows transfer their source charges.
        drop(tbl);
        {
            let mut tbl = wr.open_table(BIG_ITEMS).unwrap();
            tbl.insert(3, payload.as_slice()).unwrap();
            let last_staged = 2 * page - 3;
            tbl.insert(last_staged, payload.as_slice()).unwrap();

            let mut expected_staged = expected_fwd[..RANGE_PREFETCH_BATCH - 2].to_vec();
            expected_staged.insert(1, 3);
            expected_staged.push(last_staged);

            let ov_before = volume::tree::overflow_value_reads();
            let mat_before = native_value_materializations();
            let fwd_with_staged: Vec<u64> = tbl
                .range((Bound::Excluded(0), Bound::Excluded(upper)))
                .unwrap()
                .take(RANGE_PREFETCH_BATCH)
                .map(|r| {
                    let (k, v) = r.unwrap();
                    assert_eq!(v.value().len(), payload.len());
                    k.value()
                })
                .collect();
            assert_eq!(fwd_with_staged, expected_staged);
            assert_eq!(
                volume::tree::overflow_value_reads() - ov_before,
                RANGE_PREFETCH_BATCH
            );
            assert_eq!(
                native_value_materializations() - mat_before,
                RANGE_PREFETCH_BATCH + 2
            );
        }
    }
}
