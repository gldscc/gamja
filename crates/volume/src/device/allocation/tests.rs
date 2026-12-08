use super::strategy::{
    AllocationContext, AllocationKind, AllocationPlan, ReservePolicy, SegmentClass,
};
use crate::{PAGE_BYTES, Result, SEGMENT_BYTES, device::Group, format};

#[test]
fn writer_revocation_preserves_last_full_reusable_extent_and_uses_partial_member() -> Result<()> {
    use std::collections::BTreeMap;

    // 1. Writer revocation does not skip the last full reusable extent.
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("group.img");
        let member_path = directory.path().join("member.img");
        let mut group = Group::create_image(&path, 16 << 20)?;
        let pin0 = group.append_page(&[9; PAGE_BYTES])?;
        let _ = group.join_image(
            &member_path,
            format::DATA_START + 4 * SEGMENT_BYTES + 2 * PAGE_BYTES as u64,
        )?;
        // Exhaust control device tail so allocation uses the exact 4-segment member geometry.
        group.devices[0].tail = group.devices[0].capacity;
        group.devices[0].metadata = None;
        group.devices[0].data = None;
        group.committed.members[0].tail = group.devices[0].capacity;
        group.committed.members[0].metadata = None;
        group.committed.members[0].data = None;
        group.commit(None)?;
        let mut live = BTreeMap::new();
        loop {
            match group.append_page(&[0; PAGE_BYTES]) {
                Ok(addr) => {
                    live.entry(addr.segment).or_insert(addr);
                }
                Err(error) if error.is_reserve_exhausted() => break,
                Err(error) => return Err(error),
            }
        }
        assert_eq!(live.len(), 3);
        group.maintenance_mode(true);
        group.append_page(&[0; PAGE_BYTES])?;
        group.maintenance_mode(false);
        group.commit(None)?;
        assert!(
            group
                .collect_segments(|_, mark| {
                    mark(pin0, PAGE_BYTES)?;
                    for address in live.values() {
                        mark(*address, PAGE_BYTES)?;
                    }
                    Ok(())
                })?
                .free_segments
                >= 1
        );
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
        group.writer_revocation(true);
        assert!(
            group
                .append_page(&[0; PAGE_BYTES])
                .unwrap_err()
                .is_reserve_exhausted()
        );
        group.writer_revocation(false);
        drop(group);

        let reopened = Group::open(&[path, member_path])?;
        assert_eq!(reopened.empty_segment_capacity(PAGE_BYTES)?, 2);
        assert_eq!(
            reopened.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
            1
        );
    }

    // 2. Writer revocation allocates from a partial member without spending the last full extent.
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("control.img");
    let mut group = Group::create_image(&path, 16 << 20)?;
    let _full = group.join_image(
        directory.path().join("full.img"),
        format::DATA_START + 4 * SEGMENT_BYTES,
    )?;
    group.devices[0].tail = group.devices[0].capacity;
    group.committed.members[0].tail = group.devices[0].capacity;
    let partial = group.join_image(directory.path().join("partial.img"), 16 << 20)?;
    loop {
        match group.append_page(&[0; PAGE_BYTES]) {
            Ok(_) => {}
            Err(error) if error.is_reserve_exhausted() => break,
            Err(error) => return Err(error),
        }
    }
    assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    group.writer_revocation(true);
    assert_eq!(group.append_page(&[0; PAGE_BYTES])?.device, partial);
    group.writer_revocation(false);
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    assert!(
        group
            .append_page(&[0; PAGE_BYTES])
            .unwrap_err()
            .is_reserve_exhausted()
    );
    Ok(())
}

#[test]
fn allocation_plan_resolves_class_and_reserve_policy_matrix() {
    assert_eq!(
        AllocationPlan::resolve(AllocationContext {
            kind: AllocationKind::Data,
            maintenance: false,
            separate_classes: true,
            writer_revocation: true,
        }),
        AllocationPlan {
            kind: AllocationKind::Data,
            class: SegmentClass::Data,
            reserve_policy: ReservePolicy::Standard,
            requires_metadata_headroom: false,
        }
    );
    assert_eq!(
        AllocationPlan::resolve(AllocationContext {
            kind: AllocationKind::Metadata,
            maintenance: false,
            separate_classes: true,
            writer_revocation: false,
        }),
        AllocationPlan {
            kind: AllocationKind::Metadata,
            class: SegmentClass::Metadata,
            reserve_policy: ReservePolicy::Standard,
            requires_metadata_headroom: true,
        }
    );
    assert_eq!(
        AllocationPlan::resolve(AllocationContext {
            kind: AllocationKind::Metadata,
            maintenance: false,
            separate_classes: true,
            writer_revocation: true,
        }),
        AllocationPlan {
            kind: AllocationKind::Metadata,
            class: SegmentClass::Metadata,
            reserve_policy: ReservePolicy::WriterRevocation,
            requires_metadata_headroom: false,
        }
    );
    assert_eq!(
        AllocationPlan::resolve(AllocationContext {
            kind: AllocationKind::Metadata,
            maintenance: true,
            separate_classes: true,
            writer_revocation: true,
        }),
        AllocationPlan {
            kind: AllocationKind::Metadata,
            class: SegmentClass::Metadata,
            reserve_policy: ReservePolicy::Unrestricted,
            requires_metadata_headroom: false,
        }
    );
    assert_eq!(
        AllocationPlan::resolve(AllocationContext {
            kind: AllocationKind::Metadata,
            maintenance: false,
            separate_classes: false,
            writer_revocation: false,
        }),
        AllocationPlan {
            kind: AllocationKind::Metadata,
            class: SegmentClass::Data,
            reserve_policy: ReservePolicy::Unrestricted,
            requires_metadata_headroom: false,
        }
    );
}
