//! Remote `contracts::files::FilesPort` client over `/v1/files`, `/v1/files/read`, and `/v1/files/write`.

use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder, files as files_wire};
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesPort, FilesResult, MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS,
    PropertyChange, TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
};
use model::{DatasetId, Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Cursor, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone)]
pub struct FilesClient {
    connection: Connection,
}

impl FilesClient {
    pub fn with_config(config: ClientConfig, dataset: Option<DatasetId>) -> Result<Self> {
        Self::with_tls_config(config, dataset, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, dataset, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        tls: Option<ureq::tls::TlsConfig>,
    ) -> Result<Self> {
        let mut connection = Connection::peer(config, tls)?;
        connection.files_dataset = dataset.map(|d| d.0.into());
        Ok(Self { connection })
    }

    /// Return a lightweight cloned client scoped to `dataset` (`x-gamja-dataset`).
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        let mut cloned = self.clone();
        cloned.connection.files_dataset = Some(dataset.0.into());
        cloned
    }

    fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        cmd: u8,
        req: &Req,
    ) -> FilesResult<Resp> {
        let enc = files_wire::encode_json_request(cmd, req).map_err(FilesError::from)?;
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }

    fn call_u64<Resp: DeserializeOwned>(&self, cmd: u8, value: u64) -> FilesResult<Resp> {
        let mut enc = Encoder::request(cmd);
        enc.u64(value);
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }

    fn call_empty<Resp: DeserializeOwned>(&self, cmd: u8) -> FilesResult<Resp> {
        let enc = Encoder::request(cmd);
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }
}

impl FilesPort for FilesClient {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.call_empty(files_wire::CMD_EXPORT_INFO)
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.call_u64(files_wire::CMD_GETATTR, inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_LOOKUP,
            &files_wire::LookupReq {
                directory,
                name: name.to_owned(),
            },
        )
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.call_u64(files_wire::CMD_PARENT, inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie: Some(after_cookie),
                after_name: None,
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
            },
        )
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie: None,
                after_name: after_name.map(str::to_owned),
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
            },
        )
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_CREATE,
            &files_wire::CreateReq {
                directory,
                name: name.to_owned(),
                kind,
                attributes: attributes.clone(),
                exclusive_verifier,
            },
        )
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_REMOVE,
            &files_wire::RemoveReq {
                directory,
                name: name.to_owned(),
                condition: None,
            },
        )
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_REMOVE,
            &files_wire::RemoveReq {
                directory,
                name: name.to_owned(),
                condition: Some(condition),
            },
        )
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_RENAME,
            &files_wire::RenameReq {
                source_directory,
                source: source.to_owned(),
                target_directory,
                target: target.to_owned(),
                conditions: None,
            },
        )
    }

    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_RENAME,
            &files_wire::RenameReq {
                source_directory,
                source: source.to_owned(),
                target_directory,
                target: target.to_owned(),
                conditions: Some((source_condition, target_condition)),
            },
        )
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_SETATTR,
            &files_wire::SetattrReq {
                inode,
                attributes: attributes.clone(),
            },
        )
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_COMMIT,
            &files_wire::CommitReq {
                inode,
                offset,
                count,
            },
        )
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.call_u64(files_wire::CMD_READLINK, inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_LINK,
            &files_wire::LinkReq {
                inode,
                directory,
                name: name.to_owned(),
            },
        )
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        self.call_u64(files_wire::CMD_OPEN, inode)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.call_u64(files_wire::CMD_CLOSE, inode)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let mut cursor = Cursor::new(output);
        let copied = self.read_stream(
            inode,
            None,
            offset,
            cursor.get_ref().len() as u64,
            &mut cursor,
        )?;
        Ok(copied as usize)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        let mut cursor = Cursor::new(output);
        let copied = self.read_stream(
            inode,
            Some((generation, change)),
            offset,
            cursor.get_ref().len() as u64,
            &mut cursor,
        )?;
        Ok(copied as usize)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        if length > self.connection.max_stream_bytes() || offset.checked_add(length).is_none() {
            return Err(FilesError::invalid("invalid files read range"));
        }
        let enc = files_wire::encode_json_request(
            files_wire::CMD_READ,
            &files_wire::ReadReq {
                inode,
                version,
                offset,
                length,
            },
        )
        .map_err(FilesError::from)?;
        let body = enc.finish().map_err(FilesError::from)?;
        let response = self
            .connection
            .post(files_wire::PATH_READ, body)
            .map_err(FilesError::from)?;
        if !response.status().is_success() {
            return self
                .connection
                .decode(response, |_| {
                    Err(Error::Corruption(
                        "unexpected files read error reply".into(),
                    ))
                })
                .map_err(FilesError::from);
        }

        let max_bytes = length.saturating_add(wire::MAX_ERROR as u64 + 64);
        let mut tag: Option<u8> = None;
        let mut copied = 0u64;
        let mut err_buf = Vec::new();
        wire::stream::decode_bounded(
            &mut response.into_body().into_reader(),
            max_bytes,
            |mut chunk| {
                if tag.is_none() {
                    if chunk.is_empty() {
                        return Ok(());
                    }
                    tag = Some(chunk[0]);
                    chunk = &chunk[1..];
                    if !matches!(tag, Some(0 | 1)) {
                        return Err(Error::Corruption("invalid files read stream tag".into()));
                    }
                }
                if tag == Some(0) {
                    if !chunk.is_empty() {
                        let next = copied.checked_add(chunk.len() as u64).ok_or_else(|| {
                            Error::Corruption("files read length overflow".into())
                        })?;
                        if next > length {
                            return Err(Error::Corruption(
                                "files read stream exceeded requested length".into(),
                            ));
                        }
                        output.write_all(chunk)?;
                        copied = next;
                    }
                } else {
                    if err_buf.len() + chunk.len() > wire::MAX_ERROR + 64 {
                        return Err(Error::Corruption("files read error exceeds bound".into()));
                    }
                    err_buf.extend_from_slice(chunk);
                }
                Ok(())
            },
        )
        .map_err(FilesError::from)?;

        match tag {
            Some(0) => Ok(copied),
            Some(1) => {
                if err_buf.len() < 4 {
                    return Err(FilesError::io("truncated remote files read error"));
                }
                let elen = u32::from_le_bytes(err_buf[..4].try_into().unwrap()) as usize;
                if err_buf.len() != 4 + elen {
                    return Err(FilesError::io("malformed remote files read error length"));
                }
                let err: FilesError = serde_json::from_slice(&err_buf[4..])
                    .map_err(|_| FilesError::io("malformed remote files read error JSON"))?;
                Err(err)
            }
            _ => Err(FilesError::io("empty files read stream")),
        }
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        if input.len() > files_wire::MAX_SINGLE_WRITE_BYTES {
            return Err(FilesError::resource("files write exceeds single RPC limit"));
        }
        let prefix = files_wire::write_upload_prefix(
            files_wire::CMD_WRITE,
            &files_wire::WriteHeader::Write {
                inode,
                offset,
                length: input.len(),
            },
        )
        .map_err(FilesError::from)?;
        let (response, _, _) = self
            .connection
            .upload_bytes(files_wire::PATH_WRITE, prefix, input)
            .map_err(FilesError::from)?;
        let written: u64 = self
            .connection
            .decode(response, files_wire::decode_files_result)
            .map_err(FilesError::from)??;
        Ok(written as usize)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        if input.len() > files_wire::MAX_SINGLE_WRITE_BYTES {
            return Err(FilesError::resource(
                "files write_checked exceeds single RPC limit",
            ));
        }
        let prefix = files_wire::write_upload_prefix(
            files_wire::CMD_WRITE,
            &files_wire::WriteHeader::WriteChecked {
                inode,
                generation,
                change,
                offset,
                length: input.len(),
            },
        )
        .map_err(FilesError::from)?;
        let (response, _, _) = self
            .connection
            .upload_bytes(files_wire::PATH_WRITE, prefix, input)
            .map_err(FilesError::from)?;
        let written: u64 = self
            .connection
            .decode(response, files_wire::decode_files_result)
            .map_err(FilesError::from)??;
        Ok(written as usize)
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        files_wire::validate_replace_header(application_metadata, properties)
            .map_err(FilesError::from)?;
        let prefix = files_wire::write_upload_prefix(
            files_wire::CMD_WRITE,
            &files_wire::WriteHeader::ReplaceFile {
                parent,
                name: name.to_owned(),
                condition,
                application_metadata: application_metadata.to_vec(),
                properties: properties.map(|p| p.to_vec()),
            },
        )
        .map_err(FilesError::from)?;
        let (response, _, _) = self
            .connection
            .upload(files_wire::PATH_WRITE, prefix, input)
            .map_err(FilesError::from)?;
        self.connection
            .decode(response, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write_group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        let mut slices = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, op) in slices.iter_mut().zip(ops) {
            *dst = WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            };
        }
        self.write_group_slices(&slices[..ops.len()])
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write_group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        let mut headers = Vec::with_capacity(ops.len());
        let mut total_payload = 0usize;
        for op in ops {
            total_payload = total_payload.checked_add(op.data.len()).ok_or_else(|| {
                WriteGroupError::Failed {
                    error: FilesError::invalid("write_group payload overflow"),
                }
            })?;
            headers.push(files_wire::WriteGroupItemHeader {
                inode: op.inode,
                offset: op.offset,
                length: op.data.len(),
                precondition: op.precondition.cloned(),
            });
        }
        if total_payload > files_wire::MAX_WRITE_GROUP_BYTES
            || total_payload as u64 > self.connection.max_stream_bytes()
        {
            return Err(WriteGroupError::Failed {
                error: FilesError::resource("write_group exceeds client byte bound"),
            });
        }
        let prefix = files_wire::write_upload_prefix(files_wire::CMD_WRITE_GROUP, &headers)
            .map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?;
        let total_len =
            prefix
                .len()
                .checked_add(total_payload)
                .ok_or_else(|| WriteGroupError::Failed {
                    error: FilesError::invalid("write_group content-length overflow"),
                })?;
        let mut body = Cursor::new(prefix).chain(WriteGroupPayloadReader {
            ops,
            index: 0,
            offset: 0,
        });
        let response = self
            .connection
            .post_body(
                files_wire::PATH_WRITE,
                ureq::SendBody::from_reader(&mut body),
                Some(total_len),
            )
            .map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?;
        self.connection
            .decode(response, files_wire::decode_write_group_result)
            .map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?
    }

    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.call_u64(files_wire::CMD_PROPERTIES_GET, inode)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.call_json(
            files_wire::CMD_PROPERTIES_PATCH,
            &files_wire::PropertiesPatchReq {
                parent,
                name: name.to_owned(),
                condition,
                changes: changes.to_vec(),
            },
        )
    }

    fn tree_epoch(&self) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::TreeEpoch,
        )
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        if cancel.load(Ordering::Acquire) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }
        self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::TreeEdit(request.clone()),
        )
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        let reply: files_wire::MetadataForVersionReply = self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::MetadataForVersion {
                inode,
                generation,
                change,
            },
        )?;
        Ok((reply.digest, reply.metadata))
    }
}

struct WriteGroupPayloadReader<'a, 'b> {
    ops: &'a [WriteSlice<'b>],
    index: usize,
    offset: usize,
}

impl Read for WriteGroupPayloadReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < buf.len() && self.index < self.ops.len() {
            let data = &self.ops[self.index].data[self.offset..];
            if data.is_empty() {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let n = data.len().min(buf.len() - written);
            buf[written..written + n].copy_from_slice(&data[..n]);
            self.offset += n;
            written += n;
            if self.offset == self.ops[self.index].data.len() {
                self.index += 1;
                self.offset = 0;
            }
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_group_payload_reader_streams_borrowed_slices_across_chunk_boundaries() {
        let first = b"hello ";
        let empty = b"";
        let second = b"zero-copy ";
        let third = b"world!";
        let ops = [
            WriteSlice {
                inode: 1,
                offset: 0,
                data: first,
                precondition: None,
            },
            WriteSlice {
                inode: 1,
                offset: 6,
                data: empty,
                precondition: None,
            },
            WriteSlice {
                inode: 2,
                offset: 0,
                data: second,
                precondition: None,
            },
            WriteSlice {
                inode: 3,
                offset: 10,
                data: third,
                precondition: None,
            },
        ];

        // Read in odd 5-byte chunks to span slice boundaries and empty entries.
        let mut reader = WriteGroupPayloadReader {
            ops: &ops,
            index: 0,
            offset: 0,
        };
        let mut out = Vec::new();
        let mut chunk = [0u8; 5];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"hello zero-copy world!");
    }
}
