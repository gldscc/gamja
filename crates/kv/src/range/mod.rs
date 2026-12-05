use crate::{
    AccessGuard, Error, Key, Result, Value,
    encoding::{self, Kind},
    transaction::Source,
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
    scan: Arc<volume::Scan>,
    next_idx: usize,
}

#[derive(Clone)]
enum CursorKey {
    Retained(Arc<volume::Value>),
    ScanEntry {
        scan: Arc<volume::Scan>,
        index: usize,
    },
}

impl CursorKey {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Retained(value) => value.as_slice(),
            Self::ScanEntry { scan, index } => &scan.entries[*index].0,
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
        scan: Arc<volume::Scan>,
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
                AccessGuard::raw_scan_key(Arc::clone(&scan), index, row.prefix, row.key_kind)?,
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
        let entry_key = &scan.entries[index].0;
        if !self.in_range(entry_key) {
            return Ok(None);
        }
        self.set_bound(
            reverse,
            Bound::Excluded(CursorKey::ScanEntry {
                scan: Arc::clone(&scan),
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
    ) -> Result<Option<(Arc<volume::Scan>, usize)>> {
        let (buf_slot, exhausted) = if reverse {
            (&mut self.back_buf, &mut self.back_exhausted)
        } else {
            (&mut self.front_buf, &mut self.front_exhausted)
        };
        if buf_slot.is_none() {
            if *exhausted {
                return Ok(None);
            }
            let scan = Arc::new(self.source.scan(cursor, reverse, RANGE_PREFETCH_BATCH)?);
            if scan.entries.is_empty() {
                *exhausted = true;
                return Ok(None);
            }
            *buf_slot = Some(ScanPageBuf { scan, next_idx: 0 });
        }
        let buf = buf_slot
            .as_mut()
            .ok_or_else(|| Error::corruption("missing scan prefetch buffer"))?;
        let index = buf.next_idx;
        let scan = Arc::clone(&buf.scan);
        buf.next_idx += 1;
        if buf.next_idx >= buf.scan.entries.len() {
            if buf.scan.entries.len() < RANGE_PREFETCH_BATCH || buf.scan.next_cursor.is_none() {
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
    use crate::{Database, TableDefinition, transaction::source_scan_calls};
    use std::{ops::Bound, sync::Arc};
    use volume::{Limits, Store, device::Group};

    const ITEMS: TableDefinition<u64, u64> = TableDefinition::new("items");
    const OTHER_BEFORE: TableDefinition<u64, u64> = TableDefinition::new("a_before");
    const OTHER_AFTER: TableDefinition<u64, u64> = TableDefinition::new("z_after");
    const BYTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bytes");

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

        // Single-batch tables as the last table do NOT issue a trailing empty EOF probe.
        for count in [0u64, 1, 63, 64] {
            let db = open_db(&dir.path().join(format!("eof-{count}.img")));
            seed_items(&db, count, false);
            let rd = db.begin_read().unwrap();
            let tbl = rd.open_table(ITEMS).unwrap();
            let before = source_scan_calls();
            let mut iter = tbl.iter().unwrap();
            let got: Vec<_> = iter.by_ref().map(|r| r.unwrap().0.value()).collect();
            let scans = source_scan_calls() - before;
            assert_eq!(got.len(), count as usize);
            assert_eq!(scans, 1, "expected 1 scan without EOF probe for {count}");
            assert!(iter.next().is_none());
            assert_eq!(source_scan_calls() - before, 1);
        }
    }
}
