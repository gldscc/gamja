use crate::{
    AccessGuard, Key, Result, Value, backend,
    encoding::{self, Kind},
    transaction::Source,
};
use std::{
    borrow::Borrow,
    ops::{Bound, RangeBounds},
    sync::Arc,
};

pub struct Range<'range, 'db, K: Key + 'static, V: Value + 'static> {
    inner: Inner<'range, 'db, K, V>,
}
enum Inner<'range, 'db, K: Key + 'static, V: Value + 'static> {
    File(Box<redb::Range<'range, K, V>>),
    Raw(RawRange<'range, 'db>),
}
struct RawRange<'range, 'db> {
    source: Source<'range, 'db>,
    prefix: Arc<volume::Value>,
    lower: Bound<Arc<volume::Value>>,
    upper: Bound<Arc<volume::Value>>,
    key: Kind,
    value: Kind,
    finished: bool,
}
struct Row {
    key: Arc<volume::Value>,
    value: RowValue,
    prefix: usize,
    key_kind: Kind,
    value_kind: Kind,
}
enum RowValue {
    Value(volume::Value),
    Scan(Arc<volume::Scan>),
}

impl<'range, 'db, K: Key + 'static, V: Value + 'static> Range<'range, 'db, K, V> {
    pub(crate) fn file(range: redb::Range<'range, K, V>) -> Self {
        Self {
            inner: Inner::File(Box::new(range)),
        }
    }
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
        let encode = |bound: Bound<&KR>| -> Result<Bound<Arc<volume::Value>>> {
            Ok(match bound {
                Bound::Unbounded => Bound::Unbounded,
                Bound::Included(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Included(Arc::new(source.retain(&bytes)?))
                }
                Bound::Excluded(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Excluded(Arc::new(source.retain(&bytes)?))
                }
            })
        };
        let lower = match encode(bounds.start_bound())? {
            Bound::Unbounded => Bound::Included(prefix.clone()),
            value => value,
        };
        let upper = match encode(bounds.end_bound())? {
            Bound::Unbounded => Bound::Excluded(Arc::new(
                source.retain(&encoding::successor(prefix.as_slice())?)?,
            )),
            value => value,
        };
        Ok(Self {
            inner: Inner::Raw(RawRange {
                source,
                prefix,
                lower,
                upper,
                key,
                value,
                finished: false,
            }),
        })
    }
    fn raw_row(row: Row) -> Result<(AccessGuard<'range, K>, AccessGuard<'range, V>)> {
        let key = AccessGuard::raw_key(row.key, row.prefix, row.key_kind)?;
        let value = match row.value {
            RowValue::Value(value) => AccessGuard::raw_value(value, row.value_kind)?,
            RowValue::Scan(scan) => AccessGuard::raw_row(scan, row.value_kind)?,
        };
        Ok((key, value))
    }
}
impl<'range, 'db, K: Key + 'static, V: Value + 'static> Iterator for Range<'range, 'db, K, V> {
    type Item = Result<(AccessGuard<'range, K>, AccessGuard<'range, V>)>;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            Inner::File(range) => range.next().map(|entry| {
                entry
                    .map(|(k, v)| (AccessGuard::file(k), AccessGuard::file(v)))
                    .map_err(backend)
            }),
            Inner::Raw(range) => match range.next(false) {
                Ok(None) => None,
                Ok(Some(row)) => {
                    let result = Self::raw_row(row);
                    if result.is_err() {
                        range.finished = true;
                    }
                    Some(result)
                }
                Err(error) => Some(Err(error)),
            },
        }
    }
}
impl<K: Key + 'static, V: Value + 'static> DoubleEndedIterator for Range<'_, '_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            Inner::File(range) => range.next_back().map(|entry| {
                entry
                    .map(|(k, v)| (AccessGuard::file(k), AccessGuard::file(v)))
                    .map_err(backend)
            }),
            Inner::Raw(range) => match range.next(true) {
                Ok(None) => None,
                Ok(Some(row)) => {
                    let result = Self::raw_row(row);
                    if result.is_err() {
                        range.finished = true;
                    }
                    Some(result)
                }
                Err(error) => Some(Err(error)),
            },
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
    fn next(&mut self, reverse: bool) -> Result<Option<Row>> {
        if self.finished {
            return Ok(None);
        }
        let result = self.advance(reverse);
        if result.is_err() || matches!(result, Ok(None)) {
            self.finished = true;
        }
        result
    }
    fn advance(&mut self, reverse: bool) -> Result<Option<Row>> {
        let chosen = if reverse { &self.upper } else { &self.lower };
        let (cursor, inclusive) = match chosen {
            Bound::Included(key) => (key.clone(), true),
            Bound::Excluded(key) => (key.clone(), false),
            Bound::Unbounded => return Err(encoding::corrupt("unbounded native table cursor")),
        };
        if inclusive {
            if self.in_range(cursor.as_slice())
                && let Some(value) = self.source.get(cursor.as_slice())?
            {
                if reverse {
                    self.upper = Bound::Excluded(cursor.clone());
                } else {
                    self.lower = Bound::Excluded(cursor.clone());
                }
                return Ok(Some(Row {
                    key: cursor,
                    value: RowValue::Value(value),
                    prefix: self.prefix.len(),
                    key_kind: self.key,
                    value_kind: self.value,
                }));
            }
            if reverse {
                self.upper = Bound::Excluded(cursor.clone());
            } else {
                self.lower = Bound::Excluded(cursor.clone());
            }
        }
        let scan = Arc::new(self.source.scan(cursor.as_slice(), reverse)?);
        let Some((key, _)) = scan.entries.first() else {
            return Ok(None);
        };
        if !self.in_range(key) {
            return Ok(None);
        }
        let key = Arc::new(self.source.retain(key)?);
        if reverse {
            self.upper = Bound::Excluded(key.clone());
        } else {
            self.lower = Bound::Excluded(key.clone());
        }
        Ok(Some(Row {
            key,
            value: RowValue::Scan(scan),
            prefix: self.prefix.len(),
            key_kind: self.key,
            value_kind: self.value,
        }))
    }
}
