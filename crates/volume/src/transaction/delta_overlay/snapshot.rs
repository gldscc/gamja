use std::{
    collections::{BTreeMap, btree_map::Range},
    ops::Bound,
    sync::Arc,
};

/// Immutable point-in-time overlay published via `ArcSwap` for lock-free 2-tier reads.
///
/// Uses a two-tier sorted representation (`base` shared via `Arc` + bounded `delta` of at most
/// `DELTA_COMPACT_LIMIT` entries) so repeated single-key `put_overlay` calls amortize map cloning.
#[derive(Debug, Clone)]
pub(crate) struct OverlaySnapshot {
    base: Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    delta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl OverlaySnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            base: Arc::new(BTreeMap::new()),
            delta: BTreeMap::new(),
        }
    }

    pub(super) fn from_parts(
        base: Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
        delta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> Arc<Self> {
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
    base: Range<'a, Vec<u8>, Option<Vec<u8>>>,
    delta: Range<'a, Vec<u8>, Option<Vec<u8>>>,
    base_next: Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)>,
    delta_next: Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)>,
    reverse: bool,
}

impl<'a> OverlayRangeIter<'a> {
    fn step_base(&mut self) -> Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)> {
        if self.reverse {
            self.base.next_back()
        } else {
            self.base.next()
        }
    }

    fn step_delta(&mut self) -> Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)> {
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
                (Some((bk, bv)), None) => {
                    self.base_next = self.step_base();
                    (bk.as_slice(), bv.as_deref())
                }
                (None, Some((dk, dv))) => {
                    self.delta_next = self.step_delta();
                    (dk.as_slice(), dv.as_deref())
                }
                (Some((bk, bv)), Some((dk, dv))) => {
                    let ord = if self.reverse { dk.cmp(bk) } else { bk.cmp(dk) };
                    match ord {
                        std::cmp::Ordering::Equal => {
                            // `delta` overrides `base` for the same key.
                            self.base_next = self.step_base();
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        std::cmp::Ordering::Less if !self.reverse => {
                            self.base_next = self.step_base();
                            (bk.as_slice(), bv.as_deref())
                        }
                        std::cmp::Ordering::Greater if self.reverse => {
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        _ if !self.reverse => {
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        _ => {
                            self.base_next = self.step_base();
                            (bk.as_slice(), bv.as_deref())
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
