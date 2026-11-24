#[cfg(test)]
mod tests {
    use contracts::files::{
        EntryCondition, FileKind, FileProperty, FileSetAttributes, FilesError, FilesPort,
        PropertyChange, TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteGroupError, WriteOp,
        WritePrecondition,
    };
    use model::DatasetId;
    use std::{io::Cursor, sync::atomic::AtomicBool};

    #[test]
    fn pool_files_implements_files_port_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::Pool::create_image(
            dir.path().join("files-port.img"),
            256 * 1024 * 1024,
            volume::Limits::default(),
        )
        .unwrap();
        let port = pool.files_port(DatasetId(11), true).unwrap();

        let info = port.export_info().unwrap();
        assert_eq!(info.dataset_id(), DatasetId(11));
        assert_eq!(info.root, 1);
        assert!(info.write_batch_limit.is_some());

        // Create file + write_group with authoritative precondition check.
        let file_inode = port
            .create(
                info.root,
                "alpha.bin",
                FileKind::File,
                &FileSetAttributes {
                    mode: Some(0o600),
                    uid: Some(1000),
                    gid: Some(1000),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let attrs = port.getattr(file_inode).unwrap();
        assert_eq!(attrs.kind, FileKind::File);

        let block_a = vec![0x11u8; filesystem::BLOCK_BYTES];
        let block_b = vec![0x22u8; filesystem::BLOCK_BYTES];
        // Rejected when unauthorized user attempts write_group.
        let denied = port
            .write_group(&[
                WriteOp {
                    inode: file_inode,
                    offset: 0,
                    data: block_a.clone(),
                    precondition: Some(WritePrecondition {
                        expected_generation: Some(attrs.generation),
                        require_regular_file: true,
                        caller_uid: Some(2000),
                        caller_gids: vec![2000],
                    }),
                },
                WriteOp {
                    inode: file_inode,
                    offset: filesystem::BLOCK_BYTES as u64,
                    data: block_b.clone(),
                    precondition: Some(WritePrecondition {
                        expected_generation: Some(attrs.generation),
                        require_regular_file: true,
                        caller_uid: Some(2000),
                        caller_gids: vec![2000],
                    }),
                },
            ])
            .unwrap_err();
        assert_eq!(
            denied,
            WriteGroupError::Rejected {
                inode: file_inode,
                error: FilesError::Access,
            }
        );

        // Authorized owner succeeds atomically.
        let counts = port
            .write_group(&[
                WriteOp {
                    inode: file_inode,
                    offset: 0,
                    data: block_a.clone(),
                    precondition: Some(WritePrecondition {
                        expected_generation: Some(attrs.generation),
                        require_regular_file: true,
                        caller_uid: Some(1000),
                        caller_gids: vec![1000],
                    }),
                },
                WriteOp {
                    inode: file_inode,
                    offset: filesystem::BLOCK_BYTES as u64,
                    data: block_b.clone(),
                    precondition: Some(WritePrecondition {
                        expected_generation: Some(attrs.generation),
                        require_regular_file: true,
                        caller_uid: Some(1000),
                        caller_gids: vec![1000],
                    }),
                },
            ])
            .unwrap();
        assert_eq!(counts, vec![filesystem::BLOCK_BYTES; 2]);

        let mut streamed = Vec::new();
        let copied = port
            .read_stream(
                file_inode,
                None,
                0,
                (filesystem::BLOCK_BYTES * 2) as u64,
                &mut streamed,
            )
            .unwrap();
        assert_eq!(copied, (filesystem::BLOCK_BYTES * 2) as u64);
        assert_eq!(&streamed[..filesystem::BLOCK_BYTES], block_a.as_slice());
        assert_eq!(&streamed[filesystem::BLOCK_BYTES..], block_b.as_slice());

        // Properties get/patch + replace_file + metadata_for_version + tree_edit copy.
        let updated = port.getattr(file_inode).unwrap();
        let patched = port
            .properties_patch(
                info.root,
                "alpha.bin",
                EntryCondition::Version {
                    inode: updated.inode,
                    generation: updated.generation,
                    change: updated.change,
                },
                &[PropertyChange {
                    set: true,
                    property: FileProperty {
                        namespace: "DAV:".into(),
                        name: "author".into(),
                        value: b"gamja".to_vec(),
                    },
                }],
            )
            .unwrap();
        assert_eq!(port.properties_get(patched.inode).unwrap().len(), 1);

        let mut payload = Cursor::new(b"hello-remote-files".to_vec());
        let replaced = port
            .replace_file(
                info.root,
                "beta.txt",
                EntryCondition::Missing,
                b"text/plain",
                None,
                &mut payload,
            )
            .unwrap();
        assert_eq!(replaced.size, 18);
        let (digest, meta) = port
            .metadata_for_version(replaced.inode, replaced.generation, replaced.change)
            .unwrap();
        assert!(digest.is_some());
        assert_eq!(meta, b"text/plain");

        let dir_inode = port
            .create(
                info.root,
                "src",
                FileKind::Directory,
                &FileSetAttributes {
                    mode: Some(0o755),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let src_attrs = port.getattr(dir_inode).unwrap();
        let epoch = port.tree_epoch().unwrap();
        let copied_dir = port
            .tree_edit(
                &TreeEditRequest {
                    kind: TreeEditKind::CopyTree,
                    source: TreeEntrySpec {
                        parent: info.root,
                        name: "src".into(),
                        condition: EntryCondition::Version {
                            inode: src_attrs.inode,
                            generation: src_attrs.generation,
                            change: src_attrs.change,
                        },
                    },
                    target: TreeEntrySpec {
                        parent: info.root,
                        name: "dst".into(),
                        condition: EntryCondition::Missing,
                    },
                    epoch,
                    recursive: true,
                },
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(copied_dir.kind, FileKind::Directory);
        assert_eq!(port.parent(copied_dir.inode).unwrap(), info.root);
    }
}
