use std::{
    cmp::Ordering,
    collections::{BTreeMap, btree_map::Range},
    iter::Peekable,
    ops::Bound,
    sync::Arc,
};

use super::{OverlayEntry, OverlayMap, state::FlushingEpoch};

/// Immutable point-in-time overlay published via `ArcSwap` for lock-free multi-tier reads.
///
/// Uses bounded geometric immutable `Arc<OverlayMap>` runs ordered oldest-to-newest plus a
/// small `hot` map capped strictly below `HOT_CLONE_CAP` (64 entries), ensuring every snapshot
/// rebuild clones at most `<= 63` entries and a handful of `Arc` pointers (`O(1)`).
#[derive(Debug, Clone)]
pub(crate) struct OverlaySnapshot {
    runs: Vec<Arc<OverlayMap>>,
    hot: OverlayMap,
}

struct TierCursor<'a> {
    range: Range<'a, Arc<[u8]>, Option<Arc<[u8]>>>,
    front: Option<OverlayEntry<'a>>,
    back: Option<OverlayEntry<'a>>,
}

impl<'a> TierCursor<'a> {
    fn new(mut range: Range<'a, Arc<[u8]>, Option<Arc<[u8]>>>) -> Self {
        let front = range.next();
        let back = range.next_back();
        Self { range, front, back }
    }

    fn peek_front(&self) -> Option<&'a [u8]> {
        self.front.or(self.back).map(|(k, _)| k.as_ref())
    }

    fn peek_back(&self) -> Option<&'a [u8]> {
        self.back.or(self.front).map(|(k, _)| k.as_ref())
    }

    fn take_front(&mut self) -> Option<OverlayEntry<'a>> {
        if let Some(entry) = self.front.take() {
            self.front = self.range.next();
            Some(entry)
        } else {
            self.back.take()
        }
    }

    fn take_back(&mut self) -> Option<OverlayEntry<'a>> {
        if let Some(entry) = self.back.take() {
            self.back = self.range.next_back();
            Some(entry)
        } else {
            self.front.take()
        }
    }
}

impl OverlaySnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            runs: Vec::new(),
            hot: BTreeMap::new(),
        }
    }

    pub(super) fn from_parts(runs: Vec<Arc<OverlayMap>>, hot: OverlayMap) -> Arc<Self> {
        Arc::new(Self { runs, hot })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.hot.is_empty() && self.runs.iter().all(|run| run.is_empty())
    }

    pub(crate) fn contains_key(&self, key: &[u8]) -> bool {
        self.hot.contains_key(key) || self.runs.iter().rev().any(|run| run.contains_key(key))
    }

    pub(crate) fn has_any_live(&self) -> bool {
        !self.is_empty() && self.range_scan(None, false).next().is_some()
    }

    pub(crate) fn has_live_prefix(&self, prefix: &[u8]) -> bool {
        if self.is_empty() {
            return false;
        }
        self.range_scan_from(prefix)
            .next()
            .is_some_and(|(key, _)| key.starts_with(prefix))
    }

    /// Returns `None` if absent from the overlay, `Some(None)` for a tombstone, or
    /// `Some(Some(value))` for a live overlay value.
    pub(crate) fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        if let Some(entry) = self.hot.get(key) {
            return Some(entry.as_deref());
        }
        for run in self.runs.iter().rev() {
            if let Some(entry) = run.get(key) {
                return Some(entry.as_deref());
            }
        }
        None
    }

    pub(crate) fn range_scan_from<'a>(&'a self, start_inclusive: &[u8]) -> OverlayRangeIter<'a> {
        let bounds = (Bound::Included(start_inclusive), Bound::Unbounded);
        self.iter_with_bounds(bounds, false)
    }

    /// Iterate raw overlay entries (including tombstones `None`) strictly below `prefix`
    /// (`key > prefix && key.starts_with(prefix)`) in ascending key order.
    pub(crate) fn prefix_raw_after<'a, 'p>(
        &'a self,
        prefix: &'p [u8],
    ) -> OverlayPrefixRawIter<'a, 'p> {
        let bounds = (Bound::Excluded(prefix), Bound::Unbounded);
        OverlayPrefixRawIter {
            inner: self.iter_with_bounds(bounds, false),
            prefix,
            done: false,
        }
    }

    /// Merge raw overlay entries strictly below `prefix` from `previous` and `self`
    /// in ascending key order as `(key, prev_entry, curr_entry)` tuples.
    pub(crate) fn prefix_deltas_after<'a, 'p>(
        &'a self,
        previous: &'a Self,
        prefix: &'p [u8],
    ) -> impl Iterator<Item = OverlayDeltaItem<'a>> + use<'a, 'p> {
        OverlayPrefixDeltaIter::new(
            previous.prefix_raw_after(prefix),
            self.prefix_raw_after(prefix),
        )
    }

    pub(crate) fn range_scan<'a>(
        &'a self,
        after: Option<&[u8]>,
        reverse: bool,
    ) -> OverlayRangeIter<'a> {
        let bounds = if reverse {
            (
                Bound::Unbounded,
                after.map_or(Bound::Unbounded, Bound::Excluded),
            )
        } else {
            (
                after.map_or(Bound::Unbounded, Bound::Excluded),
                Bound::Unbounded,
            )
        };
        self.iter_with_bounds(bounds, reverse)
    }

    fn iter_with_bounds<'a>(
        &'a self,
        bounds: (Bound<&[u8]>, Bound<&[u8]>),
        reverse: bool,
    ) -> OverlayRangeIter<'a> {
        OverlayRangeIter::from_ordered_maps(
            self.runs
                .iter()
                .map(Arc::as_ref)
                .chain(std::iter::once(&self.hot)),
            bounds,
            reverse,
        )
    }
}

pub(crate) struct OverlayRangeIter<'a> {
    /// Cursors ordered newest (`tiers[0]`) to oldest (`tiers.last()`).
    tiers: Vec<TierCursor<'a>>,
    reverse: bool,
}

impl<'a> OverlayRangeIter<'a> {
    fn from_ordered_maps(
        oldest_to_newest: impl DoubleEndedIterator<Item = &'a OverlayMap>,
        bounds: (Bound<&[u8]>, Bound<&[u8]>),
        reverse: bool,
    ) -> Self {
        let tiers = oldest_to_newest
            .rev()
            .filter(|map| !map.is_empty())
            .map(|map| TierCursor::new(map.range::<[u8], _>(bounds)))
            .collect();
        Self { tiers, reverse }
    }

    fn next_raw_forward(&mut self) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        let min_key = self.tiers.iter().filter_map(TierCursor::peek_front).min()?;
        let mut chosen: Option<OverlayEntry<'a>> = None;
        for tier in &mut self.tiers {
            if tier.peek_front() == Some(min_key) {
                let entry = tier.take_front();
                if chosen.is_none() {
                    chosen = entry;
                }
            }
        }
        chosen.map(|(k, v)| (k.as_ref(), v.as_deref()))
    }

    fn next_raw_backward(&mut self) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        let max_key = self.tiers.iter().filter_map(TierCursor::peek_back).max()?;
        let mut chosen: Option<OverlayEntry<'a>> = None;
        for tier in &mut self.tiers {
            if tier.peek_back() == Some(max_key) {
                let entry = tier.take_back();
                if chosen.is_none() {
                    chosen = entry;
                }
            }
        }
        chosen.map(|(k, v)| (k.as_ref(), v.as_deref()))
    }
}

impl<'a> Iterator for OverlayRangeIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let entry = if self.reverse {
                self.next_raw_backward()?
            } else {
                self.next_raw_forward()?
            };
            if let (key, Some(value)) = entry {
                return Some((key, value));
            }
        }
    }
}

impl<'a> DoubleEndedIterator for OverlayRangeIter<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            let entry = if self.reverse {
                self.next_raw_forward()?
            } else {
                self.next_raw_backward()?
            };
            if let (key, Some(value)) = entry {
                return Some((key, value));
            }
        }
    }
}

/// Raw merged iterator over overlay tiers including tombstones, used when flushing into the B+Tree.
pub(super) struct OverlayRawIter<'a>(OverlayRangeIter<'a>);

impl<'a> OverlayRawIter<'a> {
    pub(super) fn from_runs(runs: &'a [Arc<OverlayMap>]) -> Self {
        let bounds = (Bound::Unbounded, Bound::Unbounded);
        Self(OverlayRangeIter::from_ordered_maps(
            runs.iter().map(Arc::as_ref),
            bounds,
            false,
        ))
    }

    pub(super) fn from_state(
        runs: &'a [Arc<OverlayMap>],
        hot: &'a OverlayMap,
        flushing: Option<&'a FlushingEpoch>,
    ) -> Self {
        let bounds = (Bound::Unbounded, Bound::Unbounded);
        Self(OverlayRangeIter::from_ordered_maps(
            flushing
                .into_iter()
                .flat_map(|f| f.runs.iter())
                .chain(runs.iter())
                .map(Arc::as_ref)
                .chain(std::iter::once(hot)),
            bounds,
            false,
        ))
    }
}

impl<'a> Iterator for OverlayRawIter<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next_raw_forward()
    }
}

/// Fused raw iterator over overlay entries (including tombstones) strictly below a prefix.
pub(crate) struct OverlayPrefixRawIter<'a, 'p> {
    inner: OverlayRangeIter<'a>,
    prefix: &'p [u8],
    done: bool,
}

impl<'a> Iterator for OverlayPrefixRawIter<'a, '_> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Some((key, value)) = self.inner.next_raw_forward() else {
            self.done = true;
            return None;
        };
        if key.starts_with(self.prefix) {
            Some((key, value))
        } else {
            self.done = true;
            None
        }
    }
}

pub(crate) type OverlayDeltaItem<'a> =
    (&'a [u8], Option<Option<&'a [u8]>>, Option<Option<&'a [u8]>>);

struct OverlayPrefixDeltaIter<'a, 'p> {
    prev: Peekable<OverlayPrefixRawIter<'a, 'p>>,
    curr: Peekable<OverlayPrefixRawIter<'a, 'p>>,
}

impl<'a, 'p> OverlayPrefixDeltaIter<'a, 'p> {
    fn new(prev: OverlayPrefixRawIter<'a, 'p>, curr: OverlayPrefixRawIter<'a, 'p>) -> Self {
        Self {
            prev: prev.peekable(),
            curr: curr.peekable(),
        }
    }
}

impl<'a> Iterator for OverlayPrefixDeltaIter<'a, '_> {
    type Item = OverlayDeltaItem<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match (self.prev.peek().copied(), self.curr.peek().copied()) {
            (None, None) => None,
            (Some((key, val)), None) => {
                self.prev.next();
                Some((key, Some(val), None))
            }
            (None, Some((key, val))) => {
                self.curr.next();
                Some((key, None, Some(val)))
            }
            (Some((pk, pv)), Some((ck, cv))) => match pk.cmp(ck) {
                Ordering::Less => {
                    self.prev.next();
                    Some((pk, Some(pv), None))
                }
                Ordering::Greater => {
                    self.curr.next();
                    Some((ck, None, Some(cv)))
                }
                Ordering::Equal => {
                    self.prev.next();
                    self.curr.next();
                    Some((pk, Some(pv), Some(cv)))
                }
            },
        }
    }
}
