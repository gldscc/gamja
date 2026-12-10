#![forbid(unsafe_code)]

use crate::{
    Pool,
    branch::{BranchOverlayView, BranchStore, visit_branch_live_receipts},
    projection::keys,
};
use contracts::{
    CreateBranchReq,
    branch::{BranchId, BranchScope},
    files::ROOT_INODE,
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{Error, Result};
use std::collections::HashSet;
use volume::Limits;

fn rbac() -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    }
}

fn cow_projection_req(id: &str, branch: &str) -> Result<CreateProjectionReq> {
    Ok(CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id)?,
        export_path: format!("/{id}"),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "p/".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse(branch)?,
        },
        rbac: rbac(),
        entries: Vec::new(),
    }))
}

fn live_overlay_receipt_ops(
    pool: &Pool,
    branch_id: &BranchId,
    projection_id: &ProjectionId,
    inode_id: u64,
) -> Result<Vec<u128>> {
    let view = BranchOverlayView::open(pool.raw_store(), branch_id, None)?;
    let prefix = keys::proj_overlay_receipt_prefix(projection_id, inode_id);
    let rows = view.scan_merged(&prefix, None, 1024)?;
    let mut ops = Vec::new();
    for (key, _) in rows {
        if let Some(suffix) = key.strip_prefix(prefix.as_slice()) {
            let bytes: [u8; 16] = suffix
                .try_into()
                .map_err(|_| Error::Corruption("invalid overlay receipt key suffix".into()))?;
            ops.push(u128::from_be_bytes(bytes));
        }
    }
    Ok(ops)
}

fn branch_gc_root_ops(pool: &Pool) -> Result<HashSet<u128>> {
    let snap = pool.raw_store().snapshot()?;
    let mut ops = HashSet::new();
    visit_branch_live_receipts(&snap, &mut |root| {
        ops.insert(root.receipt.operation_id.0);
        Ok(())
    })?;
    Ok(ops)
}

fn read_all(pool: &Pool, projection_id: &ProjectionId, inode_id: u64, len: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    pool.projection_store().read_range(
        projection_id,
        inode_id,
        0,
        len,
        ProjectionActor::new("alice", &[]),
        &mut out,
    )?;
    Ok(out)
}

#[test]
fn full_overwrites_retire_superseded_receipts_and_allow_unlink_and_replace_across_restart()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("retire-overwrite.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pid = ProjectionId::parse("retire-overwrite")?;
    let branch_id = BranchId::parse("retire-overwrite-b1")?;

    let (target_inode, victim_inode, replacement_payload);
    {
        let pool = Pool::create_image(&img, 64 << 20, limits.clone())?;
        let proj = pool.projection_store();
        proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

        target_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "target.bin", 0o644, "alice", &[])?
            .inode;
        victim_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "victim.bin", 0o644, "alice", &[])?
            .inode;
        let replacement =
            proj.create_overlay_file(&pid, ROOT_INODE, "replacement.bin", 0o644, "alice", &[])?;
        replacement_payload = vec![0xAB; 64];
        proj.write_overlay(
            &pid,
            replacement.inode,
            0,
            &replacement_payload,
            ProjectionActor::new("alice", &[]),
        )?;

        for round in 0u8..30 {
            let payload = vec![round; 64];
            proj.write_overlay(
                &pid,
                target_inode,
                0,
                &payload,
                ProjectionActor::new("alice", &[]),
            )?;
            proj.write_overlay(
                &pid,
                victim_inode,
                0,
                &payload,
                ProjectionActor::new("alice", &[]),
            )?;
        }

        let target_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, target_inode)?;
        let victim_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, victim_inode)?;
        let replacement_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, replacement.inode)?;
        assert_eq!(target_ops.len(), 1);
        assert_eq!(victim_ops.len(), 1);
        assert_eq!(replacement_ops.len(), 1);

        let gc_roots = branch_gc_root_ops(&pool)?;
        let expected_roots: HashSet<u128> = [target_ops[0], victim_ops[0], replacement_ops[0]]
            .into_iter()
            .collect();
        assert_eq!(gc_roots, expected_roots);
        assert_eq!(read_all(&pool, &pid, target_inode, 64)?, vec![29u8; 64]);
        assert_eq!(read_all(&pool, &pid, victim_inode, 64)?, vec![29u8; 64]);
    }

    let pool = Pool::open(std::slice::from_ref(&img), limits)?;
    let proj = pool.projection_store();
    proj.unlink_overlay(&pid, ROOT_INODE, "target.bin", "alice", &[])?;
    assert!(matches!(
        proj.lookup(&pid, ROOT_INODE, "target.bin", "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, target_inode)?.is_empty());

    proj.rename_overlay(
        &pid,
        ROOT_INODE,
        "replacement.bin",
        ROOT_INODE,
        "victim.bin",
        ProjectionActor::new("alice", &[]),
    )?;
    let replaced = proj.lookup(&pid, ROOT_INODE, "victim.bin", "alice", &[])?;
    assert_eq!(
        read_all(&pool, &pid, replaced.inode, 64)?,
        replacement_payload
    );
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, victim_inode)?.is_empty());

    let remaining_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, replaced.inode)?;
    assert_eq!(remaining_ops.len(), 1);
    assert_eq!(
        branch_gc_root_ops(&pool)?,
        HashSet::from([remaining_ops[0]])
    );
    Ok(())
}

#[test]
fn multi_span_overwrite_unlink_and_replace_succeed_under_small_op_cap_across_restart() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("bounded-cleanup.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pid = ProjectionId::parse("bounded-cleanup")?;
    let branch_id = BranchId::parse("bounded-cleanup-b1")?;
    let span_count = 28usize;
    let total_len = (span_count * 4) as u64;

    let (overwrite_inode, unlink_inode, replace_inode);
    {
        let pool = Pool::create_image(&img, 64 << 20, limits.clone())?;
        let proj = pool.projection_store();
        proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

        overwrite_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "overwrite.bin", 0o644, "alice", &[])?
            .inode;
        unlink_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "unlink.bin", 0o644, "alice", &[])?
            .inode;
        replace_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "replace.bin", 0o644, "alice", &[])?
            .inode;
        let src = proj.create_overlay_file(&pid, ROOT_INODE, "src.bin", 0o644, "alice", &[])?;
        proj.write_overlay(
            &pid,
            src.inode,
            0,
            b"new-body",
            ProjectionActor::new("alice", &[]),
        )?;

        for i in 0..span_count {
            let off = (i * 4) as u64;
            let chunk = [i as u8; 4];
            for inode in [overwrite_inode, unlink_inode, replace_inode] {
                proj.write_overlay(&pid, inode, off, &chunk, ProjectionActor::new("alice", &[]))?;
            }
        }
        assert_eq!(
            live_overlay_receipt_ops(&pool, &branch_id, &pid, overwrite_inode)?.len(),
            span_count
        );

        let full = vec![0x5A; total_len as usize];
        proj.write_overlay(
            &pid,
            overwrite_inode,
            0,
            &full,
            ProjectionActor::new("alice", &[]),
        )?;
        assert_eq!(
            live_overlay_receipt_ops(&pool, &branch_id, &pid, overwrite_inode)?.len(),
            1
        );
        assert_eq!(read_all(&pool, &pid, overwrite_inode, total_len)?, full);
    }

    let pool = Pool::open(std::slice::from_ref(&img), limits)?;
    let proj = pool.projection_store();
    proj.unlink_overlay(&pid, ROOT_INODE, "unlink.bin", "alice", &[])?;
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, unlink_inode)?.is_empty());

    proj.rename_overlay(
        &pid,
        ROOT_INODE,
        "src.bin",
        ROOT_INODE,
        "replace.bin",
        ProjectionActor::new("alice", &[]),
    )?;
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, replace_inode)?.is_empty());
    let replaced = proj.lookup(&pid, ROOT_INODE, "replace.bin", "alice", &[])?;
    assert_eq!(read_all(&pool, &pid, replaced.inode, 8)?, b"new-body");
    Ok(())
}

#[test]
fn partial_overwrite_keeps_split_receipt_live_until_last_span_is_replaced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("split-span.img"),
        64 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store();
    let pid = ProjectionId::parse("split-span")?;
    let branch_id = BranchId::parse("split-span-b1")?;
    proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "split.bin", 0o644, "alice", &[])?
        .inode;

    proj.write_overlay(
        &pid,
        inode,
        0,
        &[b'A'; 100],
        ProjectionActor::new("alice", &[]),
    )?;
    let op1 = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?[0];

    // Splits op1 into [0..20) and [40..100).
    proj.write_overlay(
        &pid,
        inode,
        20,
        &[b'B'; 20],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_split: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_split.len(), 2);
    assert!(ops_after_split.contains(&op1));

    // Drops [0..20) of op1 and trims op2 to [30..40), but [40..100) still references op1.
    proj.write_overlay(
        &pid,
        inode,
        0,
        &[b'C'; 30],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_prefix: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_prefix.len(), 3);
    assert!(ops_after_prefix.contains(&op1));

    // Drops the final [40..100) span of op1 -> op1 must now be retired.
    proj.write_overlay(
        &pid,
        inode,
        40,
        &[b'D'; 60],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_suffix: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_suffix.len(), 3);
    assert!(!ops_after_suffix.contains(&op1));
    assert!(!branch_gc_root_ops(&pool)?.contains(&op1));

    let mut expected = Vec::with_capacity(100);
    expected.extend_from_slice(&[b'C'; 30]);
    expected.extend_from_slice(&[b'B'; 10]);
    expected.extend_from_slice(&[b'D'; 60]);
    assert_eq!(read_all(&pool, &pid, inode, 100)?, expected);
    Ok(())
}

#[test]
fn child_branch_preserves_historical_overlay_receipt_roots_across_parent_overwrites() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pool = Pool::create_image(dir.path().join("child-history.img"), 64 << 20, limits)?;
    let proj = pool.projection_store();
    let pid = ProjectionId::parse("child-history")?;
    let parent_branch = BranchId::parse("parent-b")?;
    let child_branch = BranchId::parse("child-b")?;
    proj.create_projection(&cow_projection_req(pid.as_str(), parent_branch.as_str())?)?;

    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "history.bin", 0o644, "alice", &[])?
        .inode;
    proj.write_overlay(
        &pid,
        inode,
        0,
        b"version-one-data",
        ProjectionActor::new("alice", &[]),
    )?;
    let historical_op = live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?[0];

    BranchStore::new(pool.raw_store()).create_branch(&CreateBranchReq {
        branch_id: child_branch.clone(),
        parent_branch: Some(parent_branch.clone()),
        scope: BranchScope::Namespace("history".into()),
        as_of: None,
    })?;

    for round in 0u8..16 {
        proj.write_overlay(
            &pid,
            inode,
            0,
            &[round; 16],
            ProjectionActor::new("alice", &[]),
        )?;
    }

    let parent_ops = live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?;
    assert_eq!(parent_ops.len(), 1);
    assert_ne!(parent_ops[0], historical_op);

    let child_ops = live_overlay_receipt_ops(&pool, &child_branch, &pid, inode)?;
    assert_eq!(child_ops, vec![historical_op]);

    let gc_roots = branch_gc_root_ops(&pool)?;
    assert!(gc_roots.contains(&historical_op));
    assert!(gc_roots.contains(&parent_ops[0]));

    proj.unlink_overlay(&pid, ROOT_INODE, "history.bin", "alice", &[])?;
    assert!(live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?.is_empty());
    assert_eq!(
        live_overlay_receipt_ops(&pool, &child_branch, &pid, inode)?,
        vec![historical_op]
    );
    assert!(branch_gc_root_ops(&pool)?.contains(&historical_op));
    Ok(())
}
