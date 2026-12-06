//! Allocation class planning, reserve policy checks, and weighted member placement order.

use crate::{
    Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    device::{Device, Group},
    format,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AllocationKind {
    Data,
    Metadata,
}

impl AllocationKind {
    pub(super) fn from_metadata_flag(metadata: bool) -> Self {
        if metadata { Self::Metadata } else { Self::Data }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SegmentClass {
    Data,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReservePolicy {
    Unrestricted,
    Standard,
    WriterRevocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FullExtentPolicy {
    AllowFullExtent,
    PreserveLastFullExtent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AllocationContext {
    pub(super) kind: AllocationKind,
    pub(super) maintenance: bool,
    pub(super) separate_classes: bool,
    pub(super) writer_revocation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AllocationPlan {
    pub(super) kind: AllocationKind,
    pub(super) class: SegmentClass,
    pub(super) reserve_policy: ReservePolicy,
    pub(super) requires_metadata_headroom: bool,
}

impl AllocationPlan {
    pub(super) fn resolve(ctx: AllocationContext) -> Self {
        let separated_metadata =
            ctx.kind == AllocationKind::Metadata && !ctx.maintenance && ctx.separate_classes;
        let class =
            if ctx.kind == AllocationKind::Metadata && (separated_metadata || ctx.maintenance) {
                SegmentClass::Metadata
            } else {
                SegmentClass::Data
            };
        let revoking = ctx.kind == AllocationKind::Metadata && ctx.writer_revocation;
        let reserve_policy = if ctx.maintenance || !ctx.separate_classes {
            ReservePolicy::Unrestricted
        } else if revoking {
            ReservePolicy::WriterRevocation
        } else {
            ReservePolicy::Standard
        };
        Self {
            kind: ctx.kind,
            class,
            reserve_policy,
            requires_metadata_headroom: separated_metadata && !revoking,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::device) struct ActiveCursorRequest {
    pub(super) length: usize,
    pub(super) kind: AllocationKind,
    pub(super) class: SegmentClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReservationCheckRequest {
    pub(super) length: usize,
    pub(super) policy: ReservePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SegmentSource {
    ReusableFree,
    FreshHigh { high: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OpenSegmentRequest {
    pub(super) device_index: usize,
    pub(super) candidate: u64,
    pub(super) source: SegmentSource,
    pub(super) class: SegmentClass,
}

pub(super) enum FreeSearch {
    Found(u64),
    None,
    SkipMember,
}

impl Group {
    pub(super) fn separate_classes(&self) -> bool {
        self.devices
            .iter()
            .filter(|d| Some(d.header.id) != self.mode.excluded)
            .map(|d| (d.capacity - format::DATA_START) / SEGMENT_BYTES)
            .sum::<u64>()
            >= 4
    }

    pub(super) fn check_segment_reserve(
        &self,
        req: ReservationCheckRequest,
    ) -> Result<FullExtentPolicy> {
        let reserve = match req.policy {
            ReservePolicy::Unrestricted => return Ok(FullExtentPolicy::AllowFullExtent),
            ReservePolicy::Standard => 2,
            ReservePolicy::WriterRevocation => 1,
        };
        if self.count_empty_extents(req.length, reserve + 1)? <= reserve {
            return Err(Error::segment_reserve_exhausted());
        }
        if req.policy == ReservePolicy::WriterRevocation
            && self.count_empty_extents(SEGMENT_BYTES as usize - PAGE_BYTES, 2)? == 1
        {
            Ok(FullExtentPolicy::PreserveLastFullExtent)
        } else {
            Ok(FullExtentPolicy::AllowFullExtent)
        }
    }

    pub(super) fn ordered_device_indices(
        &self,
        kind: AllocationKind,
    ) -> ([usize; format::MAX_DEVICES], usize) {
        let mut order: [usize; format::MAX_DEVICES] = std::array::from_fn(|i| i);
        let len = self.devices.len();
        if kind == AllocationKind::Data && !self.mode.maintenance && len > 1 {
            // Balance newly opened payload segments by the initialized fraction of each member.
            // Existing payload and the metadata placement order stay stable.
            order[..len].sort_unstable_by(|&left, &right| {
                let a = &self.devices[left];
                let b = &self.devices[right];
                let weighted = |used: u64, capacity: u64| {
                    u128::from(used - format::DATA_START)
                        * u128::from(capacity - format::DATA_START)
                };
                weighted(a.tail, b.capacity)
                    .cmp(&weighted(b.tail, a.capacity))
                    .then_with(|| a.header.id.cmp(&b.header.id))
            });
        }
        (order, len)
    }

    // A revoke can open the penultimate extent. Even after reopen, ordinary writes
    // cannot borrow that cursor while only the collector's reserve remains.
    pub(super) fn has_metadata_headroom(&mut self) -> Result<bool> {
        if let Some(ready) = self.mode.metadata_headroom {
            return Ok(ready);
        }
        let ready = self.count_empty_extents(PAGE_BYTES, 2)? == 2;
        self.mode.metadata_headroom = Some(ready);
        Ok(ready)
    }

    /// Returns `true` when ordinary writes cannot open a metadata segment without
    /// breaching the strict 2-segment reserve floor (`ReservePolicy::Standard`).
    /// Small (`< 4`-segment) volumes use `ReservePolicy::Unrestricted` and return `false`.
    pub(crate) fn is_kv_reserve_exhausted(&self) -> Result<bool> {
        if !self.separate_classes() {
            return Ok(false);
        }
        let empty = self.count_empty_extents(PAGE_BYTES, 3)?;
        if empty < 2 {
            return Ok(true);
        }
        if empty == 2
            && self
                .try_allocate_from_active_cursor(ActiveCursorRequest {
                    length: PAGE_BYTES,
                    kind: AllocationKind::Metadata,
                    class: SegmentClass::Metadata,
                })?
                .is_none()
        {
            return Ok(true);
        }
        Ok(false)
    }
}

pub(super) fn segment_fits_device(
    d: &Device,
    candidate: u64,
    length: usize,
    full_extent_policy: FullExtentPolicy,
) -> bool {
    let preserve_last_full = full_extent_policy == FullExtentPolicy::PreserveLastFullExtent;
    let base = format::DATA_START + candidate * SEGMENT_BYTES;
    candidate < format::MAX_SEGMENTS
        && !(preserve_last_full && base + SEGMENT_BYTES <= d.capacity)
        && base
            .checked_add(PAGE_BYTES as u64 + length as u64)
            .is_some_and(|end| end <= d.capacity && end <= base + SEGMENT_BYTES)
}
