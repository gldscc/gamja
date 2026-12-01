use super::*;

fn sample_attrs(mode: u32) -> FileAttributes {
    let t = |seconds, nanos| FileTime { seconds, nanos };
    FileAttributes {
        inode: 7,
        generation: 3,
        kind: FileKind::File,
        size: 128,
        mode,
        uid: 1000,
        gid: 1000,
        nlink: 1,
        change: 9,
        atime: t(10, 1),
        mtime: t(20, 2),
        ctime: t(30, 3),
        exclusive_verifier: Some([1; 8]),
    }
}

#[test]
fn write_precondition_checks_generation_kind_and_posix_bits() {
    let attrs = sample_attrs(0o640);
    let pre = |generation, uid, gids: &[u32]| WritePrecondition {
        expected_generation: Some(generation),
        require_regular_file: true,
        caller_uid: Some(uid),
        caller_gids: gids.to_vec(),
    };
    assert_eq!(pre(3, 1000, &[1000]).check(&attrs), Ok(()));
    assert_eq!(pre(2, 1000, &[1000]).check(&attrs), Err(FilesError::Stale));
    assert_eq!(pre(3, 2000, &[1000]).check(&attrs), Err(FilesError::Access));
    assert_eq!(pre(3, 0, &[]).check(&sample_attrs(0o000)), Ok(()));
    let mut dir = attrs;
    dir.kind = FileKind::Directory;
    assert_eq!(
        pre(3, 1000, &[1000]).check(&dir),
        Err(FilesError::IsDirectory)
    );
}

#[test]
fn files_subports_compose_into_object_safe_files_port_and_arc_blanket() {
    struct StubPort;
    impl FilesMetaPort for StubPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [1; 16],
                root: 1,
                dataset: 7,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, _: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o644))
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename_checked(
            &self,
            _: u64,
            _: &str,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }
    impl FilesIoPort for StubPort {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Ok(())
        }
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn replace_file(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[u8],
            _: Option<&[FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(vec![])
        }
    }
    impl FilesPropertyPort for StubPort {
        fn properties_get(&self, _: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(vec![])
        }
        fn properties_patch(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn metadata_for_version(
            &self,
            _: u64,
            _: u64,
            _: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Ok((None, vec![]))
        }
    }
    impl FilesTreePort for StubPort {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(42)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
    }

    let port: Arc<dyn FilesPort> = Arc::new(StubPort);
    let wrapped = Arc::new(port.clone());
    assert_eq!(
        (&*port as &dyn FilesMetaPort)
            .export_info()
            .unwrap()
            .dataset,
        7
    );
    assert_eq!(
        (&*port as &dyn FilesIoPort)
            .read(7, 0, &mut [0; 4])
            .unwrap(),
        0
    );
    assert!(
        (&*port as &dyn FilesPropertyPort)
            .properties_get(7)
            .unwrap()
            .is_empty()
    );
    assert_eq!((&*port as &dyn FilesTreePort).tree_epoch().unwrap(), 42);
    assert_eq!(wrapped.tree_epoch().unwrap(), 42);
}
