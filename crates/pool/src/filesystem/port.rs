#[cfg(test)]
mod tests {
    use contracts::files::{
        EntryCondition, FileKind, FileProperty, FileSetAttributes, FilesError, PropertyChange,
        TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteGroupError, WriteOp, WritePrecondition,
    };
    use model::DatasetId;
    use std::{io::Cursor, sync::atomic::AtomicBool};

    #[test]
    fn pool_files_implements_files_port_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::Pool::create_image(
            dir.path().join("files-port.img"),
            256 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let port = pool.files_port(DatasetId(11), true).unwrap();
        let info = port.export_info().unwrap();
        assert_eq!(
            (
                info.dataset_id(),
                info.root,
                info.write_batch_limit.is_some()
            ),
            (DatasetId(11), 1, true)
        );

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

        let (block_a, block_b) = (
            vec![0x11u8; filesystem::BLOCK_BYTES],
            vec![0x22u8; filesystem::BLOCK_BYTES],
        );
        let make_ops = |uid: u32| {
            let pre = Some(WritePrecondition {
                expected_generation: Some(attrs.generation),
                require_regular_file: true,
                caller_uid: Some(uid),
                caller_gids: vec![uid],
            });
            vec![
                WriteOp {
                    inode: file_inode,
                    offset: 0,
                    data: block_a.clone(),
                    precondition: pre.clone(),
                },
                WriteOp {
                    inode: file_inode,
                    offset: filesystem::BLOCK_BYTES as u64,
                    data: block_b.clone(),
                    precondition: pre,
                },
            ]
        };
        assert_eq!(
            port.write_group(&make_ops(2000)).unwrap_err(),
            WriteGroupError::Rejected {
                inode: file_inode,
                error: FilesError::Access
            }
        );
        assert_eq!(
            port.write_group(&make_ops(1000)).unwrap(),
            vec![filesystem::BLOCK_BYTES; 2]
        );

        let mut streamed = Vec::new();
        assert_eq!(
            port.read_stream(
                file_inode,
                None,
                0,
                (filesystem::BLOCK_BYTES * 2) as u64,
                &mut streamed
            )
            .unwrap(),
            (filesystem::BLOCK_BYTES * 2) as u64
        );
        assert_eq!(
            (
                &streamed[..filesystem::BLOCK_BYTES],
                &streamed[filesystem::BLOCK_BYTES..]
            ),
            (block_a.as_slice(), block_b.as_slice())
        );

        let u = port.getattr(file_inode).unwrap();
        let patched = port
            .properties_patch(
                info.root,
                "alpha.bin",
                EntryCondition::Version {
                    inode: u.inode,
                    generation: u.generation,
                    change: u.change,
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

        let replaced = port
            .replace_file(
                info.root,
                "beta.txt",
                EntryCondition::Missing,
                b"text/plain",
                None,
                &mut Cursor::new(b"hello-remote-files".to_vec()),
            )
            .unwrap();
        let (digest, meta) = port
            .metadata_for_version(replaced.inode, replaced.generation, replaced.change)
            .unwrap();
        assert!(replaced.size == 18 && digest.is_some() && meta == b"text/plain");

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
        let src = port.getattr(dir_inode).unwrap();
        let epoch = port.tree_epoch().unwrap();
        let copied_dir = port
            .tree_edit(
                &TreeEditRequest {
                    kind: TreeEditKind::CopyTree,
                    source: TreeEntrySpec {
                        parent: info.root,
                        name: "src".into(),
                        condition: EntryCondition::Version {
                            inode: src.inode,
                            generation: src.generation,
                            change: src.change,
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
        assert_eq!(
            (copied_dir.kind, port.parent(copied_dir.inode).unwrap()),
            (FileKind::Directory, info.root)
        );
    }
}
