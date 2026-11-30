#![forbid(unsafe_code)]
//! Virtual POSIX metadata lookup, `readdir`, and `CowBranchOverlay` mutation isolation.

mod read;
mod write;

use model::{Error, Result};

pub(super) const MAX_MERGED_SCAN: usize = 4096;

pub(super) use read::{list_dir, list_dir_page, load_inode, lookup_child};
pub(super) use write::{
    OverlayRename, OverlayWriteContext, create_entry_overlay, rename_entry_overlay,
    unlink_entry_overlay, write_file_overlay,
};

pub(super) fn decode_inode_id(bytes: &[u8]) -> Result<u64> {
    model::binary::read_u64_be(bytes)
        .map_err(|_| Error::Corruption("invalid projected inode id".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pool;
    use contracts::{
        BlobPort,
        branch::BranchId,
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectedChunkSpan, ProjectedInodeKind,
            ProjectedSourceObject, ProjectionId, ProjectionMode, ProjectionRbacScope,
            ProjectionSource,
        },
    };
    use model::{CommittedObject, DatasetId, OperationDecision, OperationId};
    use std::io::Cursor;
    use volume::Limits;

    fn test_rbac() -> ProjectionRbacScope {
        ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        }
    }

    #[test]
    fn projection_reader_unifies_readonly_and_cow_branch_listing_and_lookup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("proj-reader.img"),
            64 << 20,
            Limits::default(),
        )?;
        let proj = pool.projection_store();
        let store = pool.raw_store();

        let receipt =
            pool.blob()
                .prepare(DatasetId(1), OperationId(7001), &mut Cursor::new(b"hello"))?;
        pool.blob()
            .apply_decision(&OperationDecision::Committed(CommittedObject {
                dataset_id: DatasetId(1),
                key: "seed/hello".into(),
                generation: 1,
                receipt: receipt.clone(),
            }))?;
        let span = ProjectedChunkSpan::from_receipt(0, 5, &receipt);

        let total_files = volume::tree::MAX_SCAN + 12; // 140 entries: spans >1 ReadOnly MAX_SCAN batch.
        let entries: Vec<ProjectedSourceObject> = (0..total_files)
            .map(|i| ProjectedSourceObject {
                logical_path: format!("dir/file-{i:04}.txt"),
                size_bytes: 5,
                chunks: vec![span.clone()],
            })
            .collect();

        // 1. ReadOnly projection: verify lookup_child, full list_dir, and paginated list_dir_page.
        let ro_id = ProjectionId::parse("ro-reader-test")?;
        let ro_ref = proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ro_id.clone(),
            export_path: "/ro".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "p/".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: test_rbac(),
            entries: entries.clone(),
        }))?;
        let ro_dir = lookup_child(&store, &ro_ref, 1, "dir")?;
        assert_eq!(ro_dir.kind, ProjectedInodeKind::Directory);

        let all_ro = list_dir(&store, &ro_ref, ro_dir.inode)?;
        assert_eq!(all_ro.len(), total_files);
        assert_eq!(all_ro[0].name, "file-0000.txt");
        assert_eq!(
            all_ro[total_files - 1].name,
            format!("file-{:04}.txt", total_files - 1)
        );

        let page1 = list_dir_page(&store, &ro_ref, ro_dir.inode, None, 100)?;
        assert_eq!(page1.entries.len(), 100);
        assert!(!page1.eof);
        let page2 = list_dir_page(
            &store,
            &ro_ref,
            ro_dir.inode,
            Some(&page1.entries[99].name),
            100,
        )?;
        assert_eq!(page2.entries.len(), total_files - 100);
        assert!(page2.eof);
        assert_eq!(store.activity().read_views, 0);

        // 2. CowBranchOverlay projection: verify overlay mutations + unified listing/pagination.
        let branch_id = BranchId::parse("proj-overlay-b1")?;
        let cow_id = ProjectionId::parse("cow-reader-test")?;
        let cow_ref = proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: cow_id,
            export_path: "/cow".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "p/".into(),
            },
            mode: ProjectionMode::CowBranchOverlay { branch_id },
            rbac: test_rbac(),
            entries,
        }))?;

        let cow_dir = lookup_child(&store, &cow_ref, 1, "dir")?;
        let created = create_entry_overlay(
            &store,
            &cow_ref,
            cow_dir.inode,
            "zzz-extra.txt",
            ProjectedInodeKind::File,
            0o644,
            100,
        )?;
        assert_eq!(
            lookup_child(&store, &cow_ref, cow_dir.inode, "zzz-extra.txt")?.inode,
            created.inode
        );
        let all_cow = list_dir(&store, &cow_ref, cow_dir.inode)?;
        assert_eq!(all_cow.len(), total_files + 1);
        assert_eq!(all_cow[total_files].name, "zzz-extra.txt");

        let exact_page = list_dir_page(&store, &cow_ref, cow_dir.inode, None, total_files)?;
        assert_eq!(exact_page.entries.len(), total_files);
        assert!(!exact_page.eof);
        let tail_page = list_dir_page(
            &store,
            &cow_ref,
            cow_dir.inode,
            Some(&exact_page.entries[total_files - 1].name),
            10,
        )?;
        assert_eq!(tail_page.entries.len(), 1);
        assert_eq!(tail_page.entries[0].name, "zzz-extra.txt");
        assert!(tail_page.eof);
        assert_eq!(store.activity().read_views, 0);
        Ok(())
    }
}
