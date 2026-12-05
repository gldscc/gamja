use super::meta::dispatch;
use crate::wire::{Decoder, files as files_wire};
use contracts::files::{
    DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
    FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort,
    FilesResult, FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
};
use std::{
    io::Read,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

fn sample_attrs(inode: u64) -> FileAttributes {
    FileAttributes {
        inode,
        generation: 1,
        kind: FileKind::File,
        size: 256,
        mode: 0o644,
        uid: 1000,
        gid: 1000,
        nlink: 1,
        change: 2,
        atime: FileTime::default(),
        mtime: FileTime::default(),
        ctime: FileTime::default(),
        exclusive_verifier: None,
    }
}

#[derive(Default)]
struct CountingReaddirPort {
    readdir_calls: AtomicUsize,
    readdir_plus_calls: AtomicUsize,
}

impl FilesMetaPort for CountingReaddirPort {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: [1; 16],
            root: 1,
            dataset: 1,
            write_batch_limit: None,
        })
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        Ok(sample_attrs(inode))
    }
    fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
        Err(FilesError::NotFound)
    }
    fn parent(&self, _: u64) -> FilesResult<u64> {
        Ok(1)
    }
    fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
        self.readdir_calls.fetch_add(1, Ordering::Relaxed);
        Ok(DirPage {
            entries: vec![DirEntry {
                cookie: 1,
                name: "item.txt".into(),
                inode: 42,
                attrs: None,
            }],
            eof: true,
        })
    }
    fn readdir_plus(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
        self.readdir_plus_calls.fetch_add(1, Ordering::Relaxed);
        Ok(DirPage {
            entries: vec![DirEntry {
                cookie: 1,
                name: "item.txt".into(),
                inode: 42,
                attrs: Some(sample_attrs(42)),
            }],
            eof: true,
        })
    }
    fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<DirPage> {
        Ok(DirPage::default())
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

impl FilesIoPort for CountingReaddirPort {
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

impl FilesPropertyPort for CountingReaddirPort {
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

impl FilesTreePort for CountingReaddirPort {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
        Err(FilesError::ReadOnly)
    }
}

#[test]
fn cmd_readdir_wire_round_trip_and_dispatch_include_attrs() {
    let port = CountingReaddirPort::default();

    // Round-trip wire request + server dispatch for include_attrs = false and true.
    for include_attrs in [false, true] {
        let req = files_wire::ReaddirReq {
            directory: 1,
            after_cookie: Some(0),
            after_name: None,
            limit: 128,
            include_attrs,
        };
        let encoded = files_wire::encode_json_request(files_wire::CMD_READDIR, &req)
            .unwrap()
            .finish()
            .unwrap();

        // Verify raw wire decode round-trip.
        let (cmd, mut dec) = Decoder::request(&encoded).unwrap();
        assert_eq!(cmd, files_wire::CMD_READDIR);
        let decoded: files_wire::ReaddirReq = files_wire::decode_json_payload(&mut dec).unwrap();
        dec.finish().unwrap();
        assert_eq!(decoded, req);

        // Verify server dispatch routes to readdir vs readdir_plus and preserves attrs.
        let reply_bytes = dispatch(&port, &encoded).unwrap();
        let mut reply_dec = Decoder::response(&reply_bytes).unwrap();
        let page: DirPage = files_wire::decode_files_result(&mut reply_dec)
            .unwrap()
            .unwrap();
        reply_dec.finish().unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].inode, 42);
        if include_attrs {
            assert_eq!(page.entries[0].attrs, Some(sample_attrs(42)));
        } else {
            assert_eq!(page.entries[0].attrs, None);
        }
    }
    assert_eq!(port.readdir_calls.load(Ordering::Relaxed), 1);
    assert_eq!(port.readdir_plus_calls.load(Ordering::Relaxed), 1);

    // Legacy wire payload omitting `include_attrs` defaults to `false`.
    let legacy: files_wire::ReaddirReq =
        serde_json::from_str(r#"{"directory":1,"after_cookie":0,"after_name":null,"limit":64}"#)
            .unwrap();
    assert!(!legacy.include_attrs);
}
