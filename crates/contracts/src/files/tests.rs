use super::{
    ports::{
        ComposedFilesPort, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesReadOnlyPort, FilesWriteIoPort, SegregatedFilesPort,
    },
    *,
};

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
fn file_set_attributes_preserves_serde_wire_compatibility() {
    let empty = FileSetAttributes::default();
    assert!(empty.is_empty());
    let empty_json = serde_json::to_string(&empty).unwrap();
    assert_eq!(empty_json, r#"{"atime_now":false,"mtime_now":false}"#);
    assert_eq!(
        serde_json::from_str::<FileSetAttributes>("{}").unwrap(),
        empty
    );

    let full = FileSetAttributes {
        size: Some(4096),
        mode: Some(0o750),
        uid: Some(1000),
        gid: Some(2000),
        atime: Some(FileTime {
            seconds: 1_700_000_000,
            nanos: 123_456_789,
        }),
        mtime: Some(FileTime {
            seconds: 1_700_000_100,
            nanos: 987_654_321,
        }),
        atime_now: true,
        mtime_now: true,
        symlink_target: Some("/target/path".to_owned()),
    };
    assert!(!full.is_empty());
    let encoded = serde_json::to_string(&full).unwrap();
    assert_eq!(
        serde_json::from_str::<FileSetAttributes>(&encoded).unwrap(),
        full
    );
    assert!(serde_json::from_str::<FileSetAttributes>(r#"{"unknown":true}"#).is_err());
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

    // Fine-grained Level-2 ISP sub-ports automatically satisfied via blanket impls.
    let seg: Arc<dyn SegregatedFilesPort> = Arc::new(StubPort);
    assert_eq!(
        (&*seg as &dyn FilesNamespaceReadPort)
            .export_info()
            .unwrap()
            .dataset,
        7
    );
    assert!(
        (&*seg as &dyn FilesNamespaceWritePort)
            .remove(1, "x")
            .is_err()
    );
    assert!((&*seg as &dyn FilesHandlePort).open(7).is_ok());
    assert_eq!(
        (&*seg as &dyn FilesReadIoPort)
            .read(7, 0, &mut [0; 4])
            .unwrap(),
        0
    );
    assert!((&*seg as &dyn FilesWriteIoPort).commit(7, 0, 0).is_ok());
}

#[test]
fn read_only_files_port_and_composed_segregated_port_work_with_delegation_macros() {
    struct ReadOnlyFiles;

    impl FilesNamespaceReadPort for ReadOnlyFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [2; 16],
                root: 1,
                dataset: 11,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, _: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o444))
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Ok(7)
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
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Ok("target".into())
        }
    }

    impl FilesReadIoPort for ReadOnlyFiles {
        fn read(&self, _: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
            let data = b"hello";
            let start = (offset as usize).min(data.len());
            let n = (data.len() - start).min(output.len());
            output[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        }
        fn read_version(
            &self,
            inode: u64,
            _: u64,
            _: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize> {
            self.read(inode, offset, output)
        }
    }

    struct GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: bool,
    }
    impl GuardedReadOnly {
        fn check(&self) -> FilesResult<()> {
            if self.allow {
                Ok(())
            } else {
                Err(FilesError::Access)
            }
        }
    }
    impl FilesNamespaceReadPort for GuardedReadOnly {
        crate::delegate_files_namespace_read_port!(self => guard self.check() => self.inner; all);
    }
    impl FilesReadIoPort for GuardedReadOnly {
        crate::delegate_files_read_io_port!(self => guard self.check() => self.inner; all);
    }

    fn inspect_ro(port: &dyn FilesReadOnlyPort) -> (u64, Vec<u8>) {
        let ds = port.export_info().unwrap().dataset;
        let mut out = Vec::new();
        port.read_stream(7, None, 0, 5, &mut out).unwrap();
        (ds, out)
    }

    let ro = GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: true,
    };
    assert_eq!(inspect_ro(&ro), (11, b"hello".to_vec()));
    let denied = GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: false,
    };
    assert_eq!(denied.export_info(), Err(FilesError::Access));

    // Full 7-subport segregated implementation bridged into FilesPort via ComposedFilesPort.
    struct SegregatedImpl(ReadOnlyFiles);
    impl FilesNamespaceReadPort for SegregatedImpl {
        crate::delegate_files_namespace_read_port!(self => self.0; all);
    }
    impl FilesNamespaceWritePort for SegregatedImpl {
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Ok(99)
        }
        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Ok(())
        }
        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Ok(())
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Ok(())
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
            Ok(())
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Ok(())
        }
        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Ok(())
        }
    }
    impl FilesHandlePort for SegregatedImpl {
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }
    impl FilesReadIoPort for SegregatedImpl {
        crate::delegate_files_read_io_port!(self => self.0; all);
    }
    impl FilesWriteIoPort for SegregatedImpl {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Ok(())
        }
        fn write(&self, _: u64, _: u64, input: &[u8]) -> FilesResult<usize> {
            Ok(input.len())
        }
        fn write_checked(
            &self,
            _: u64,
            _: u64,
            _: u64,
            _: u64,
            input: &[u8],
        ) -> FilesResult<usize> {
            Ok(input.len())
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
            Ok(sample_attrs(0o644))
        }
        fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(ops.iter().map(|op| op.data.len()).collect())
        }
    }
    impl FilesPropertyPort for SegregatedImpl {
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
            Ok(sample_attrs(0o644))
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
    impl FilesTreePort for SegregatedImpl {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(55)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o755))
        }
    }

    struct WrappedSegregated(SegregatedImpl);
    impl FilesNamespaceReadPort for WrappedSegregated {
        crate::delegate_files_namespace_read_port!(self => self.0; all);
    }
    impl FilesNamespaceWritePort for WrappedSegregated {
        crate::delegate_files_namespace_write_port!(self => self.0; all);
    }
    impl FilesHandlePort for WrappedSegregated {
        crate::delegate_files_handle_port!(self => self.0; all);
    }
    impl FilesReadIoPort for WrappedSegregated {
        crate::delegate_files_read_io_port!(self => self.0; all);
    }
    impl FilesWriteIoPort for WrappedSegregated {
        crate::delegate_files_write_io_port!(self => self.0; all);
    }
    impl FilesPropertyPort for WrappedSegregated {
        crate::delegate_files_property_port!(self => self.0; all);
    }
    impl FilesTreePort for WrappedSegregated {
        crate::delegate_files_tree_port!(self => self.0; all);
    }

    let bridged: Arc<dyn FilesPort> = Arc::new(ComposedFilesPort::new(WrappedSegregated(
        SegregatedImpl(ReadOnlyFiles),
    )));
    assert_eq!(FilesMetaPort::export_info(&*bridged).unwrap().dataset, 11);
    assert_eq!(FilesIoPort::write(&*bridged, 7, 0, b"xyz").unwrap(), 3);
    assert_eq!(
        FilesIoPort::write_group_slices(
            &*bridged,
            &[WriteSlice {
                inode: 7,
                offset: 0,
                data: b"ab",
                precondition: None,
            }]
        )
        .unwrap(),
        vec![2]
    );
    assert_eq!(FilesTreePort::tree_epoch(&*bridged).unwrap(), 55);
}
