//! Server handlers for `/v1/files`, `/v1/files/read`, and `/v1/files/write`
//! (`contracts::files::FilesPort`, commands `60..=79`).

use super::{ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error, work};
use crate::wire::{self, Decoder, files as files_wire};
use contracts::files::{FilesError, FilesPort, MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS, WriteOp};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{
    io::{self, Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

pub(super) async fn call(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Nfs, move |bytes| {
        let _lease = lease;
        dispatch(port.as_ref(), bytes)
    })
    .await
}

fn dispatch(port: &dyn FilesPort, bytes: &[u8]) -> Result<Vec<u8>> {
    let (cmd, d) = Decoder::request(bytes)?;
    match cmd {
        files_wire::CMD_GETATTR
        | files_wire::CMD_PARENT
        | files_wire::CMD_READLINK
        | files_wire::CMD_OPEN
        | files_wire::CMD_CLOSE
        | files_wire::CMD_PROPERTIES_GET => dispatch_inode_op(port, cmd, d),
        files_wire::CMD_LOOKUP
        | files_wire::CMD_READDIR
        | files_wire::CMD_CREATE
        | files_wire::CMD_REMOVE
        | files_wire::CMD_RENAME
        | files_wire::CMD_LINK => dispatch_directory_op(port, cmd, d),
        files_wire::CMD_EXPORT_INFO
        | files_wire::CMD_SETATTR
        | files_wire::CMD_COMMIT
        | files_wire::CMD_PROPERTIES_PATCH
        | files_wire::CMD_TREE_COPY_MOVE => dispatch_meta_and_tree_op(port, cmd, d),
        _ => Err(Error::InvalidArgument("unknown files RPC command".into())),
    }
}

fn dispatch_inode_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    let inode = d.u64()?;
    d.finish()?;
    match cmd {
        files_wire::CMD_GETATTR => files_wire::encode_files_result(port.getattr(inode)),
        files_wire::CMD_PARENT => files_wire::encode_files_result(port.parent(inode)),
        files_wire::CMD_READLINK => files_wire::encode_files_result(port.readlink(inode)),
        files_wire::CMD_OPEN => files_wire::encode_files_result(port.open(inode)),
        files_wire::CMD_CLOSE => files_wire::encode_files_result(port.close(inode)),
        files_wire::CMD_PROPERTIES_GET => {
            files_wire::encode_files_result(port.properties_get(inode))
        }
        _ => unreachable!(),
    }
}

fn dispatch_directory_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    match cmd {
        files_wire::CMD_LOOKUP => {
            let req: files_wire::LookupReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.lookup(req.directory, &req.name))
        }
        files_wire::CMD_READDIR => {
            let req: files_wire::ReaddirReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            if req.limit == 0 || req.limit > MAX_DIR_PAGE_LIMIT {
                return Err(Error::InvalidArgument("invalid files readdir limit".into()));
            }
            let res = if let Some(after_cookie) = req.after_cookie {
                if req.include_attrs {
                    port.readdir_plus(req.directory, after_cookie, req.limit)
                } else {
                    port.readdir(req.directory, after_cookie, req.limit)
                }
            } else {
                port.readdir_names(req.directory, req.after_name.as_deref(), req.limit)
            };
            files_wire::encode_files_result(res)
        }
        files_wire::CMD_CREATE => {
            let req: files_wire::CreateReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.create(
                req.directory,
                &req.name,
                req.kind,
                &req.attributes,
                req.exclusive_verifier,
            ))
        }
        files_wire::CMD_REMOVE => {
            let req: files_wire::RemoveReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            let res = match req.condition {
                None => port.remove(req.directory, &req.name),
                Some(cond) => port.remove_checked(req.directory, &req.name, cond),
            };
            files_wire::encode_files_result(res)
        }
        files_wire::CMD_RENAME => {
            let req: files_wire::RenameReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            let res = match req.conditions {
                None => port.rename(
                    req.source_directory,
                    &req.source,
                    req.target_directory,
                    &req.target,
                ),
                Some((src_cond, dst_cond)) => port.rename_checked(
                    req.source_directory,
                    &req.source,
                    req.target_directory,
                    &req.target,
                    src_cond,
                    dst_cond,
                ),
            };
            files_wire::encode_files_result(res)
        }
        files_wire::CMD_LINK => {
            let req: files_wire::LinkReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.link(req.inode, req.directory, &req.name))
        }
        _ => unreachable!(),
    }
}

fn dispatch_meta_and_tree_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    match cmd {
        files_wire::CMD_EXPORT_INFO => {
            d.finish()?;
            files_wire::encode_files_result(port.export_info())
        }
        files_wire::CMD_SETATTR => {
            let req: files_wire::SetattrReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.setattr(req.inode, &req.attributes))
        }
        files_wire::CMD_COMMIT => {
            let req: files_wire::CommitReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.commit(req.inode, req.offset, req.count))
        }
        files_wire::CMD_PROPERTIES_PATCH => {
            let req: files_wire::PropertiesPatchReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.properties_patch(
                req.parent,
                &req.name,
                req.condition,
                &req.changes,
            ))
        }
        files_wire::CMD_TREE_COPY_MOVE => {
            let req: files_wire::TreeOpReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            dispatch_tree_op(port, req)
        }
        _ => unreachable!(),
    }
}

fn dispatch_tree_op(port: &dyn FilesPort, req: files_wire::TreeOpReq) -> Result<Vec<u8>> {
    match req {
        files_wire::TreeOpReq::TreeEpoch => files_wire::encode_files_result(port.tree_epoch()),
        files_wire::TreeOpReq::TreeEdit(edit) => {
            let cancel = AtomicBool::new(false);
            files_wire::encode_files_result(port.tree_edit(&edit, &cancel))
        }
        files_wire::TreeOpReq::MetadataForVersion {
            inode,
            generation,
            change,
        } => {
            let res = port
                .metadata_for_version(inode, generation, change)
                .map(|(digest, metadata)| files_wire::MetadataForVersionReply { digest, metadata });
            files_wire::encode_files_result(res)
        }
    }
}

/// Streams file data framed with a leading `[0u8]` (Ok) or `[1u8][u32 len][json(FilesError)]`
/// so exact [`FilesError`] variants survive over `/v1/files/read` with O(64 KiB) server RAM.
struct FilesReadStreamWriter<'a> {
    inner: &'a mut dyn Write,
    started_data: bool,
}

impl<'a> FilesReadStreamWriter<'a> {
    fn new(inner: &'a mut dyn Write) -> Self {
        Self {
            inner,
            started_data: false,
        }
    }

    fn finish_ok(&mut self) -> io::Result<()> {
        if !self.started_data {
            self.inner.write_all(&[0u8])?;
            self.started_data = true;
        }
        Ok(())
    }

    fn finish_error(&mut self, error: FilesError) -> Result<()> {
        if self.started_data {
            return Err(error.into());
        }
        let json = serde_json::to_vec(&error).map_err(Error::backend)?;
        let json_len = model::binary::checked_u32_len(json.len(), "files stream error JSON")?;
        self.inner.write_all(&[1u8])?;
        self.inner.write_all(&json_len.to_le_bytes())?;
        self.inner.write_all(&json)?;
        Ok(())
    }
}

impl Write for FilesReadStreamWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.started_data {
            self.inner.write_all(&[0u8])?;
            self.started_data = true;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(super) async fn read(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Nfs, 4 * wire::FRAME_BYTES).await {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    let req = match (|| {
        let (cmd, mut d) = Decoder::request(&bytes)?;
        if cmd != files_wire::CMD_READ {
            return Err(Error::InvalidArgument("invalid files read command".into()));
        }
        let req: files_wire::ReadReq = files_wire::decode_json_payload(&mut d)?;
        d.finish()?;
        if req.length > state.config.max_stream_bytes
            || req.offset.checked_add(req.length).is_none()
        {
            return Err(Error::InvalidArgument("invalid files read range".into()));
        }
        Ok(req)
    })() {
        Ok(req) => req,
        Err(e) => return reply_error(e),
    };
    let max_stream_bytes = req
        .length
        .saturating_add(wire::MAX_ERROR as u64 + 64)
        .min(u64::MAX - 64);
    work::stream_bounded(permit, max_stream_bytes, move |output| {
        let _lease = lease;
        let mut writer = FilesReadStreamWriter::new(output);
        match port.read_stream(req.inode, req.version, req.offset, req.length, &mut writer) {
            Ok(_) => {
                writer.finish_ok()?;
                Ok(())
            }
            Err(files_err) => writer.finish_error(files_err),
        }
    })
}

pub(super) async fn write(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let max_stream = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        state,
        Class::Nfs,
        4 + files_wire::MAX_WRITE_HEADER_BYTES,
        move |input| {
            let _lease = lease;
            handle_files_write(port.as_ref(), input, max_stream, memory_reserve.as_deref())
        },
    )
    .await
}

fn handle_files_write(
    port: &dyn FilesPort,
    input: &mut dyn Read,
    max_stream: u64,
    memory_reserve: Option<&super::MemoryReserve>,
) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    input.read_exact(&mut len_buf)?;
    let hdr_len = u32::from_le_bytes(len_buf) as usize;
    if hdr_len == 0 || hdr_len > files_wire::MAX_WRITE_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "oversized files write RPC header".into(),
        ));
    }
    let mut hdr_bytes = vec![0u8; hdr_len];
    input.read_exact(&mut hdr_bytes)?;
    let (cmd, mut d) = Decoder::request(&hdr_bytes)?;
    match cmd {
        files_wire::CMD_WRITE => {
            let hdr: files_wire::WriteHeader = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            handle_write_command(port, hdr, input, max_stream, memory_reserve)
        }
        files_wire::CMD_WRITE_GROUP => {
            let headers: Vec<files_wire::WriteGroupItemHeader> =
                files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            handle_write_group_command(port, headers, input, max_stream, memory_reserve)
        }
        _ => Err(Error::InvalidArgument(
            "unknown files write RPC command".into(),
        )),
    }
}

type ReservedWritePayload = (Vec<u8>, Option<Box<dyn Send + Sync>>);

fn read_bounded_write_payload(
    input: &mut dyn Read,
    length: usize,
    max_stream: u64,
    memory_reserve: Option<&super::MemoryReserve>,
    limit_message: &str,
) -> Result<ReservedWritePayload> {
    if length > files_wire::MAX_SINGLE_WRITE_BYTES || length as u64 > max_stream {
        return Err(Error::ResourceExhausted(limit_message.to_owned().into()));
    }
    let mem = if length > 0 {
        memory_reserve.map(|r| r(length)).transpose()?
    } else {
        None
    };
    let mut data = vec![0u8; length];
    if length > 0 {
        input.read_exact(&mut data)?;
    }
    ensure_eof(input)?;
    Ok((data, mem))
}

fn handle_write_command(
    port: &dyn FilesPort,
    hdr: files_wire::WriteHeader,
    input: &mut dyn Read,
    max_stream: u64,
    memory_reserve: Option<&super::MemoryReserve>,
) -> Result<Vec<u8>> {
    match hdr {
        files_wire::WriteHeader::Write {
            inode,
            offset,
            length,
        } => {
            let (data, _mem) = read_bounded_write_payload(
                input,
                length,
                max_stream,
                memory_reserve,
                "files write exceeds RPC server limit",
            )?;
            let res = port.write(inode, offset, &data).map(|n| n as u64);
            files_wire::encode_files_result(res)
        }
        files_wire::WriteHeader::WriteChecked {
            inode,
            generation,
            change,
            offset,
            length,
        } => {
            let (data, _mem) = read_bounded_write_payload(
                input,
                length,
                max_stream,
                memory_reserve,
                "files write_checked exceeds RPC server limit",
            )?;
            let res = port
                .write_checked(inode, generation, change, offset, &data)
                .map(|n| n as u64);
            files_wire::encode_files_result(res)
        }
        files_wire::WriteHeader::ReplaceFile {
            parent,
            name,
            condition,
            application_metadata,
            properties,
        } => {
            files_wire::validate_replace_header(&application_metadata, properties.as_deref())?;
            let mut bounded = wire::input::BoundedInput::new(input, max_stream);
            let res = port.replace_file(
                parent,
                &name,
                condition,
                &application_metadata,
                properties.as_deref(),
                &mut bounded,
            );
            files_wire::write_result_from_attributes(res)
        }
    }
}

fn handle_write_group_command(
    port: &dyn FilesPort,
    headers: Vec<files_wire::WriteGroupItemHeader>,
    input: &mut dyn Read,
    max_stream: u64,
    memory_reserve: Option<&super::MemoryReserve>,
) -> Result<Vec<u8>> {
    if headers.len() > MAX_WRITE_GROUP_OPS {
        return Err(Error::InvalidArgument(
            "write_group exceeds MAX_WRITE_GROUP_OPS".into(),
        ));
    }
    let mut total = 0usize;
    for item in &headers {
        total = total
            .checked_add(item.length)
            .ok_or(Error::InvalidArgument(
                "write_group byte length overflow".into(),
            ))?;
    }
    if total > files_wire::MAX_WRITE_GROUP_BYTES || total as u64 > max_stream {
        return Err(Error::ResourceExhausted(
            "write_group payload exceeds RPC server limit".into(),
        ));
    }
    let mut mem_leases = Vec::with_capacity(headers.len());
    let mut ops = Vec::with_capacity(headers.len());
    for item in headers {
        if item.length > 0
            && let Some(reserve) = memory_reserve
        {
            mem_leases.push(reserve(item.length)?);
        }
        let mut data = vec![0u8; item.length];
        if item.length > 0 {
            input.read_exact(&mut data)?;
        }
        ops.push(WriteOp {
            inode: item.inode,
            offset: item.offset,
            data,
            precondition: item.precondition,
        });
    }
    ensure_eof(input)?;
    let reply = match port.write_group(&ops) {
        Ok(counts) => files_wire::WireWriteGroupResult::Ok { counts },
        Err(error) => files_wire::WireWriteGroupResult::Err { error },
    };
    drop(ops);
    drop(mem_leases);
    files_wire::encode_json_response(&reply)
}

fn ensure_eof(input: &mut dyn Read) -> Result<()> {
    let mut extra = [0u8; 1];
    if input.read(&mut extra)? != 0 {
        return Err(Error::InvalidArgument(
            "trailing bytes in files write RPC".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty,
        FileSetAttributes, FileTime, FilesExportInfo, FilesIoPort, FilesMetaPort,
        FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
        WriteGroupError,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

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
            let decoded: files_wire::ReaddirReq =
                files_wire::decode_json_payload(&mut dec).unwrap();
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
        let legacy: files_wire::ReaddirReq = serde_json::from_str(
            r#"{"directory":1,"after_cookie":0,"after_name":null,"limit":64}"#,
        )
        .unwrap();
        assert!(!legacy.include_attrs);
    }
}
