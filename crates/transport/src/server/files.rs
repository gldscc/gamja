//! Server handlers for `/v1/files`, `/v1/files/read`, and `/v1/files/write`
//! (`contracts::files::FilesPort`, commands `60..=79`).

use super::{ResponseBody, ServerState, limits, reply_error, work};
use crate::wire::{self, Decoder, files as files_wire};
use contracts::files::{FilesError, FilesPort, MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS, WriteOp};
use hyper::{Request, Response, body::Incoming};
use model::{Error, Result, io::Class};
use std::{
    io::{self, Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

pub(super) async fn call(
    request: Request<Incoming>,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), &state, Class::Nfs, move |bytes| {
        let _lease = lease;
        dispatch(port.as_ref(), bytes)
    })
    .await
}

fn dispatch(port: &dyn FilesPort, bytes: &[u8]) -> Result<Vec<u8>> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    match cmd {
        files_wire::CMD_EXPORT_INFO => {
            d.finish()?;
            files_wire::encode_files_result(port.export_info())
        }
        files_wire::CMD_GETATTR => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.getattr(inode))
        }
        files_wire::CMD_LOOKUP => {
            let req: files_wire::LookupReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.lookup(req.directory, &req.name))
        }
        files_wire::CMD_PARENT => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.parent(inode))
        }
        files_wire::CMD_READDIR => {
            let req: files_wire::ReaddirReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            if req.limit == 0 || req.limit > MAX_DIR_PAGE_LIMIT {
                return Err(Error::InvalidArgument("invalid files readdir limit"));
            }
            let res = if let Some(after_cookie) = req.after_cookie {
                port.readdir(req.directory, after_cookie, req.limit)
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
        files_wire::CMD_READLINK => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.readlink(inode))
        }
        files_wire::CMD_LINK => {
            let req: files_wire::LinkReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.link(req.inode, req.directory, &req.name))
        }
        files_wire::CMD_OPEN => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.open(inode))
        }
        files_wire::CMD_CLOSE => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.close(inode))
        }
        files_wire::CMD_PROPERTIES_GET => {
            let inode = d.u64()?;
            d.finish()?;
            files_wire::encode_files_result(port.properties_get(inode))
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
            match req {
                files_wire::TreeOpReq::TreeEpoch => {
                    files_wire::encode_files_result(port.tree_epoch())
                }
                files_wire::TreeOpReq::TreeEdit(edit) => {
                    let cancel = AtomicBool::new(false);
                    files_wire::encode_files_result(port.tree_edit(&edit, &cancel))
                }
                files_wire::TreeOpReq::MetadataForVersion {
                    inode,
                    generation,
                    change,
                } => {
                    let res = port.metadata_for_version(inode, generation, change).map(
                        |(digest, metadata)| files_wire::MetadataForVersionReply {
                            digest,
                            metadata,
                        },
                    );
                    files_wire::encode_files_result(res)
                }
            }
        }
        _ => Err(Error::InvalidArgument("unknown files RPC command")),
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
            return Err(error.into_model_error());
        }
        let json = serde_json::to_vec(&error).map_err(|e| Error::Backend(Box::new(e)))?;
        self.inner.write_all(&[1u8])?;
        self.inner.write_all(&(json.len() as u32).to_le_bytes())?;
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
    request: Request<Incoming>,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(&state, Class::Nfs, 4 * wire::FRAME_BYTES).await {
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
            return Err(Error::InvalidArgument("invalid files read command"));
        }
        let req: files_wire::ReadReq = files_wire::decode_json_payload(&mut d)?;
        d.finish()?;
        if req.length > state.config.max_stream_bytes
            || req.offset.checked_add(req.length).is_none()
        {
            return Err(Error::InvalidArgument("invalid files read range"));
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
    request: Request<Incoming>,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let max_stream = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        &state,
        Class::Nfs,
        4 + files_wire::MAX_WRITE_HEADER_BYTES,
        move |input| {
            let _lease = lease;
            let mut len_buf = [0u8; 4];
            input.read_exact(&mut len_buf)?;
            let hdr_len = u32::from_le_bytes(len_buf) as usize;
            if hdr_len == 0 || hdr_len > files_wire::MAX_WRITE_HEADER_BYTES {
                return Err(Error::InvalidArgument("oversized files write RPC header"));
            }
            let mut hdr_bytes = vec![0u8; hdr_len];
            input.read_exact(&mut hdr_bytes)?;
            let (cmd, mut d) = Decoder::request(&hdr_bytes)?;
            match cmd {
                files_wire::CMD_WRITE => {
                    let hdr: files_wire::WriteHeader = files_wire::decode_json_payload(&mut d)?;
                    d.finish()?;
                    match hdr {
                        files_wire::WriteHeader::Write {
                            inode,
                            offset,
                            length,
                        } => {
                            if length > files_wire::MAX_SINGLE_WRITE_BYTES
                                || length as u64 > max_stream
                            {
                                return Err(Error::ResourceExhausted(
                                    "files write exceeds RPC server limit".into(),
                                ));
                            }
                            let _mem = if length > 0 {
                                memory_reserve.as_ref().map(|r| r(length)).transpose()?
                            } else {
                                None
                            };
                            let mut data = vec![0u8; length];
                            if length > 0 {
                                input.read_exact(&mut data)?;
                            }
                            ensure_eof(input)?;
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
                            if length > files_wire::MAX_SINGLE_WRITE_BYTES
                                || length as u64 > max_stream
                            {
                                return Err(Error::ResourceExhausted(
                                    "files write_checked exceeds RPC server limit".into(),
                                ));
                            }
                            let _mem = if length > 0 {
                                memory_reserve.as_ref().map(|r| r(length)).transpose()?
                            } else {
                                None
                            };
                            let mut data = vec![0u8; length];
                            if length > 0 {
                                input.read_exact(&mut data)?;
                            }
                            ensure_eof(input)?;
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
                            files_wire::validate_replace_header(
                                &application_metadata,
                                properties.as_deref(),
                            )?;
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
                files_wire::CMD_WRITE_GROUP => {
                    let headers: Vec<files_wire::WriteGroupItemHeader> =
                        files_wire::decode_json_payload(&mut d)?;
                    d.finish()?;
                    if headers.len() > MAX_WRITE_GROUP_OPS {
                        return Err(Error::InvalidArgument(
                            "write_group exceeds MAX_WRITE_GROUP_OPS",
                        ));
                    }
                    let mut total = 0usize;
                    for item in &headers {
                        total = total
                            .checked_add(item.length)
                            .ok_or(Error::InvalidArgument("write_group byte length overflow"))?;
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
                            && let Some(reserve) = &memory_reserve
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
                _ => Err(Error::InvalidArgument("unknown files write RPC command")),
            }
        },
    )
    .await
}

fn ensure_eof(input: &mut dyn Read) -> Result<()> {
    let mut extra = [0u8; 1];
    if input.read(&mut extra)? != 0 {
        return Err(Error::InvalidArgument("trailing bytes in files write RPC"));
    }
    Ok(())
}
