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
