use super::*;

fn sample_attrs(mode: u32) -> FileAttributes {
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
        atime: FileTime {
            seconds: 10,
            nanos: 1,
        },
        mtime: FileTime {
            seconds: 20,
            nanos: 2,
        },
        ctime: FileTime {
            seconds: 30,
            nanos: 3,
        },
        exclusive_verifier: Some([1; 8]),
    }
}

#[test]
fn write_precondition_checks_generation_kind_and_posix_bits() {
    let attrs = sample_attrs(0o640);
    let owner_ok = WritePrecondition {
        expected_generation: Some(3),
        require_regular_file: true,
        caller_uid: Some(1000),
        caller_gids: vec![1000],
    };
    assert_eq!(owner_ok.check(&attrs), Ok(()));

    let stale = WritePrecondition {
        expected_generation: Some(2),
        ..owner_ok.clone()
    };
    assert_eq!(stale.check(&attrs), Err(FilesError::Stale));

    let group_denied = WritePrecondition {
        expected_generation: Some(3),
        require_regular_file: true,
        caller_uid: Some(2000),
        caller_gids: vec![1000],
    };
    assert_eq!(group_denied.check(&attrs), Err(FilesError::Access));

    let root_ok = WritePrecondition {
        expected_generation: Some(3),
        require_regular_file: true,
        caller_uid: Some(0),
        caller_gids: vec![],
    };
    assert_eq!(root_ok.check(&sample_attrs(0o000)), Ok(()));

    let mut dir = attrs;
    dir.kind = FileKind::Directory;
    assert_eq!(owner_ok.check(&dir), Err(FilesError::IsDirectory));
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
        fn getattr(&self, _inode: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o644))
        }
        fn lookup(&self, _directory: u64, _name: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(
            &self,
            _directory: u64,
            _after_cookie: u64,
            _limit: usize,
        ) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }
        fn readdir_names(
            &self,
            _directory: u64,
            _after_name: Option<&str>,
            _limit: usize,
        ) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }
        fn create(
            &self,
            _directory: u64,
            _name: &str,
            _kind: FileKind,
            _attributes: &FileSetAttributes,
            _exclusive_verifier: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _directory: u64, _name: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(
            &self,
            _directory: u64,
            _name: &str,
            _condition: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _sd: u64, _s: &str, _td: u64, _t: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename_checked(
            &self,
            _sd: u64,
            _s: &str,
            _td: u64,
            _t: &str,
            _sc: EntryCondition,
            _tc: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn setattr(&self, _inode: u64, _attributes: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn readlink(&self, _inode: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
        fn link(&self, _inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn open(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesIoPort for StubPort {
        fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
            Ok(())
        }
        fn read(&self, _inode: u64, _offset: u64, _output: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
        fn read_version(
            &self,
            _inode: u64,
            _generation: u64,
            _change: u64,
            _offset: u64,
            _output: &mut [u8],
        ) -> FilesResult<usize> {
            Ok(0)
        }
        fn write(&self, _inode: u64, _offset: u64, _input: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(
            &self,
            _inode: u64,
            _generation: u64,
            _change: u64,
            _offset: u64,
            _input: &[u8],
        ) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn replace_file(
            &self,
            _parent: u64,
            _name: &str,
            _condition: EntryCondition,
            _application_metadata: &[u8],
            _properties: Option<&[FileProperty]>,
            _input: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(
            &self,
            _ops: &[WriteOp],
        ) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(Vec::new())
        }
    }

    impl FilesPropertyPort for StubPort {
        fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(Vec::new())
        }
        fn properties_patch(
            &self,
            _parent: u64,
            _name: &str,
            _condition: EntryCondition,
            _changes: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn metadata_for_version(
            &self,
            _inode: u64,
            _generation: u64,
            _change: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Ok((None, Vec::new()))
        }
    }

    impl FilesTreePort for StubPort {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(42)
        }
        fn tree_edit(
            &self,
            _request: &TreeEditRequest,
            _cancel: &AtomicBool,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
    }

    let concrete: Arc<StubPort> = Arc::new(StubPort);
    let port: Arc<dyn FilesPort> = concrete.clone();
    let wrapped: Arc<Arc<dyn FilesPort>> = Arc::new(port.clone());
    let meta: &dyn FilesMetaPort = &*port;
    let io: &dyn FilesIoPort = &*port;
    let props: &dyn FilesPropertyPort = &*port;
    let tree: &dyn FilesTreePort = &*port;

    assert_eq!(meta.export_info().unwrap().dataset, 7);
    assert_eq!(io.read(7, 0, &mut [0u8; 4]).unwrap(), 0);
    assert!(props.properties_get(7).unwrap().is_empty());
    assert_eq!(tree.tree_epoch().unwrap(), 42);
    assert_eq!(wrapped.tree_epoch().unwrap(), 42);
}
