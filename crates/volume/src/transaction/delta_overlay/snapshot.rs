use std::{
    collections::{BTreeMap, btree_map::Range},
    ops::Bound,
    sync::Arc,
};

use super::{OverlayEntry, OverlayMap};

/// Immutable point-in-time overlay published via `ArcSwap` for lock-free 2-tier reads.
///
/// Uses a two-tier sorted representation (`base` shared via `Arc` + amortized `delta` bounded by
/// `max(base.len(), DELTA_COMPACT_LIMIT)` entries) with `Arc<[u8]>` keys and values so repeated
/// single-key `put_overlay` calls amortize map cloning without copying payload bytes.
#[derive(Debug, Clone)]
pub(crate) struct OverlaySnapshot {
    base: Arc<OverlayMap>,
    delta: OverlayMap,
}

fn borrow_entry<'a>((key, value): OverlayEntry<'a>) -> (&'a [u8], Option<&'a [u8]>) {
    (key.as_ref(), value.as_deref())
}

impl OverlaySnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            base: Arc::new(BTreeMap::new()),
            delta: BTreeMap::new(),
        }
    }

    pub(super) fn from_parts(base: Arc<OverlayMap>, delta: OverlayMap) -> Arc<Self> {
        Arc::new(Self { base, delta })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.base.is_empty() && self.delta.is_empty()
    }

    pub(crate) fn contains_key(&self, key: &[u8]) -> bool {
        self.delta.contains_key(key) || self.base.contains_key(key)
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
        if let Some(entry) = self.delta.get(key) {
            return Some(entry.as_deref());
        }
        self.base.get(key).map(|entry| entry.as_deref())
    }

    pub(crate) fn range_scan_from<'a>(&'a self, start_inclusive: &[u8]) -> OverlayRangeIter<'a> {
        let bounds = (Bound::Included(start_inclusive), Bound::Unbounded);
        let mut base = self.base.range::<[u8], _>(bounds);
        let mut delta = self.delta.range::<[u8], _>(bounds);
        let base_next = base.next();
        let delta_next = delta.next();
        OverlayRangeIter {
            base,
            delta,
            base_next,
            delta_next,
            reverse: false,
        }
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
        let mut base = self.base.range::<[u8], _>(bounds);
        let mut delta = self.delta.range::<[u8], _>(bounds);
        let base_next = if reverse {
            base.next_back()
        } else {
            base.next()
        };
        let delta_next = if reverse {
            delta.next_back()
        } else {
            delta.next()
        };
        OverlayRangeIter {
            base,
            delta,
            base_next,
            delta_next,
            reverse,
        }
    }
}

pub(crate) struct OverlayRangeIter<'a> {
    base: Range<'a, Arc<[u8]>, Option<Arc<[u8]>>>,
    delta: Range<'a, Arc<[u8]>, Option<Arc<[u8]>>>,
    base_next: Option<OverlayEntry<'a>>,
    delta_next: Option<OverlayEntry<'a>>,
    reverse: bool,
}

impl<'a> OverlayRangeIter<'a> {
    fn step_base(&mut self) -> Option<OverlayEntry<'a>> {
        if self.reverse {
            self.base.next_back()
        } else {
            self.base.next()
        }
    }

    fn step_delta(&mut self) -> Option<OverlayEntry<'a>> {
        if self.reverse {
            self.delta.next_back()
        } else {
            self.delta.next()
        }
    }
}

impl<'a> Iterator for OverlayRangeIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let entry = match (self.base_next, self.delta_next) {
                (None, None) => return None,
                (Some(base), None) => {
                    self.base_next = self.step_base();
                    borrow_entry(base)
                }
                (None, Some(delta)) => {
                    self.delta_next = self.step_delta();
                    borrow_entry(delta)
                }
                (Some(base), Some(delta)) => {
                    let (bk, _) = base;
                    let (dk, _) = delta;
                    let ord = if self.reverse { dk.cmp(bk) } else { bk.cmp(dk) };
                    match ord {
                        std::cmp::Ordering::Equal => {
                            // `delta` overrides `base` for the same key.
                            self.base_next = self.step_base();
                            self.delta_next = self.step_delta();
                            borrow_entry(delta)
                        }
                        std::cmp::Ordering::Less if !self.reverse => {
                            self.base_next = self.step_base();
                            borrow_entry(base)
                        }
                        std::cmp::Ordering::Greater if self.reverse => {
                            self.delta_next = self.step_delta();
                            borrow_entry(delta)
                        }
                        _ if !self.reverse => {
                            self.delta_next = self.step_delta();
                            borrow_entry(delta)
                        }
                        _ => {
                            self.base_next = self.step_base();
                            borrow_entry(base)
                        }
                    }
                }
            };
            if let (key, Some(value)) = entry {
                return Some((key, value));
            }
        }
    }
}
